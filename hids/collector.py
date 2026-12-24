"""Event sources: live Sysmon log, exported .evtx, and JSON fixtures.

Live/`.evtx` reading goes through `wevtutil` (built into Windows, no extra
install) rather than pywin32, so the only external setup this project needs
is Sysmon itself.
"""

from __future__ import annotations

import json
import re
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

from hids.events import Event

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SECURITY_CHANNEL = "Security"

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Raised by the collector for expected operational failures (channel missing,
# access denied, wevtutil unavailable) so the CLI can print a hint instead of
# a traceback.
class CollectorError(RuntimeError):
    pass


@dataclass
class CollectStats:
    """Filled in while events are read, so the CLI can report what was
    dropped instead of dropping it silently."""
    # Events wevtutil returned that could not be parsed and were skipped.
    skipped: int = 0


# Errors _parse_event_xml can raise on a malformed / partial event chunk,
# beyond ET.ParseError: a missing node makes `.find(...).text` an AttributeError,
# a missing attribute a KeyError, and a bad int/timestamp a ValueError.
_MALFORMED_EVENT_ERRORS = (ET.ParseError, AttributeError, KeyError, ValueError)


# Sysmon writes SystemTime with 9-digit (nanosecond) fractional seconds and a
# trailing "Z", e.g. "2026-08-20T10:00:00.123456789Z". datetime.fromisoformat
# on Python 3.10 only accepts 3- or 6-digit fractions, so normalize first.
_FRACTION_RE = re.compile(r"\.(\d+)")


def _parse_systemtime(value: str) -> datetime:
    value = value.replace("Z", "+00:00")
    value = _FRACTION_RE.sub(lambda m: "." + m.group(1)[:6], value, count=1)
    return datetime.fromisoformat(value)


def _parse_event_xml(xml_text: str) -> Event:
    root = ET.fromstring(xml_text)
    system = root.find("e:System", _NS)
    event_id = int(system.find("e:EventID", _NS).text)
    computer_el = system.find("e:Computer", _NS)
    computer = (computer_el.text if computer_el is not None else "") or ""
    time_text = system.find("e:TimeCreated", _NS).attrib["SystemTime"]
    timestamp = _parse_systemtime(time_text)

    data = {}
    event_data = root.find("e:EventData", _NS)
    if event_data is not None:
        for d in event_data.findall("e:Data", _NS):
            name = d.attrib.get("Name", "")
            data[name] = d.text or ""

    if event_id == 1:
        return Event(
            event_id=event_id,
            timestamp=timestamp,
            computer=computer,
            process_guid=data.get("ProcessGuid", ""),
            process_id=int(data.get("ProcessId", 0) or 0),
            image=data.get("Image", ""),
            command_line=data.get("CommandLine", ""),
            parent_process_guid=data.get("ParentProcessGuid", ""),
            parent_process_id=int(data.get("ParentProcessId", 0) or 0),
            parent_image=data.get("ParentImage", ""),
            parent_command_line=data.get("ParentCommandLine", ""),
            user=data.get("User", ""),
            extra=data,
        )

    return Event(event_id=event_id, timestamp=timestamp, computer=computer, extra=data)


def read_evtx_via_wevtutil(
    channel: str, max_events: int = 0, stats: CollectStats | None = None
) -> Iterator[Event]:
    """Read events (newest first) from a live/exported channel using `wevtutil qe`.

    `channel` can be a live channel name (e.g. SYSMON_CHANNEL) or a path to
    an exported .evtx file (wevtutil auto-detects and adds /lf for files).
    `max_events` caps how many of the newest events are read; 0 means no limit.
    Events that can't be parsed are skipped and counted in `stats.skipped`.
    """
    if max_events < 0:
        raise ValueError("max_events must be >= 0")
    is_file = channel.lower().endswith(".evtx")
    cmd = ["wevtutil", "qe", channel, "/rd:true", "/f:xml"]
    if max_events:
        cmd.append(f"/c:{max_events}")
    if is_file:
        cmd.append("/lf:true")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except FileNotFoundError as exc:
        raise CollectorError(
            "`wevtutil` was not found. Live/.evtx event reading requires Windows; "
            "on other platforms pass a JSON fixture path instead."
        ) from exc
    except subprocess.CalledProcessError as exc:
        detail = " ".join((exc.stderr or exc.stdout or "").split()).rstrip(".")
        raise CollectorError(
            f"`wevtutil` could not read {channel!r}: {detail or f'exit code {exc.returncode}'}. "
            "The channel may not exist (is Sysmon installed?) or reading it may require an "
            "elevated (Administrator) terminal."
        ) from exc

    # wevtutil concatenates raw <Event>...</Event> blocks with no wrapping
    # root element and no separators, so split on the closing tag.
    raw = result.stdout.strip()
    for chunk in raw.split("</Event>"):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            yield _parse_event_xml(chunk + "</Event>")
        except _MALFORMED_EVENT_ERRORS:
            if stats is not None:
                stats.skipped += 1
            continue


def load_json_fixture(path: str | Path) -> Iterator[Event]:
    """Load synthetic events from a JSON fixture (used by tests/benchmark).

    Fixture shape: a list of objects, each either matching Event's fields
    directly, or a raw Sysmon-style dict under "raw" with the same keys
    `_parse_event_xml` extracts (ProcessGuid, CommandLine, etc.) plus
    "EventID" and "TimeCreated".

    Raises CollectorError if the file is missing, unreadable, not JSON, or
    has a row that doesn't fit either shape.
    """
    payload = read_json(path)
    if not isinstance(payload, list):
        raise CollectorError(f"fixture {path} must be a JSON list of events")
    for i, item in enumerate(payload):
        try:
            event = _fixture_row_to_event(item)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise CollectorError(f"fixture {path}, row {i}: not a valid event ({type(exc).__name__}: {exc})") from exc
        yield event


def read_json(path: str | Path):
    """Read a JSON file, turning a missing/unreadable/invalid file into a
    CollectorError the CLI can print."""
    path = Path(path)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CollectorError(f"file not found: {path}") from exc
    except OSError as exc:
        raise CollectorError(f"could not read {path}: {exc.strerror or exc}") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CollectorError(f"{path} is not valid JSON: {exc}") from exc


def _fixture_row_to_event(item: dict) -> Event:
    if "raw" in item:
        raw = item["raw"]
        return Event(
            event_id=raw["EventID"],
            timestamp=datetime.fromisoformat(raw["TimeCreated"]),
            computer=raw.get("Computer", "TESTHOST"),
            process_guid=raw.get("ProcessGuid", ""),
            process_id=int(raw.get("ProcessId", 0) or 0),
            image=raw.get("Image", ""),
            command_line=raw.get("CommandLine", ""),
            parent_process_guid=raw.get("ParentProcessGuid", ""),
            parent_process_id=int(raw.get("ParentProcessId", 0) or 0),
            parent_image=raw.get("ParentImage", ""),
            parent_command_line=raw.get("ParentCommandLine", ""),
            user=raw.get("User", ""),
            extra=raw,
        )
    item = dict(item)
    item["timestamp"] = datetime.fromisoformat(item["timestamp"])
    return Event(**item)


def load_events(source: str, max_events: int = 0, stats: CollectStats | None = None) -> Iterable[Event]:
    """Dispatch on source type: live channel name, .evtx path, or .json fixture.

    `max_events` (0 = unlimited) applies to the wevtutil path only; JSON
    fixtures are always loaded whole. `stats`, if given, receives the count of
    unparseable events skipped.
    """
    lowered = source.lower()
    # Check files up front: for a missing .evtx, wevtutil's own error suggests
    # Sysmon isn't installed, which sends the user the wrong way.
    if lowered.endswith((".json", ".evtx")) and not Path(source).is_file():
        raise CollectorError(f"file not found: {source}")
    if lowered.endswith(".json"):
        return list(load_json_fixture(source))
    return list(read_evtx_via_wevtutil(source, max_events=max_events, stats=stats))

import subprocess
from datetime import timezone
from unittest.mock import patch

import pytest

from hids.collector import (
    CollectorError,
    CollectStats,
    _parse_event_xml,
    _parse_systemtime,
    load_events,
    read_evtx_via_wevtutil,
)

# A realistic Sysmon EventID 1 (process create) record as emitted by
# `wevtutil qe ... /f:xml` -- nanosecond SystemTime, namespaced, no wrapper root.
SYSMON_PROC_CREATE = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
    "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
    "<TimeCreated SystemTime='2026-08-20T10:00:00.123456789Z'/>"
    "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>TESTHOST</Computer>"
    "</System><EventData>"
    "<Data Name='ProcessGuid'>{aabbccdd}</Data><Data Name='ProcessId'>1001</Data>"
    "<Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data>"
    "<Data Name='OriginalFileName'>Cmd.Exe</Data>"
    "<Data Name='CommandLine'>cmd.exe /c whoami</Data>"
    "<Data Name='ParentImage'>C:\\Windows\\explorer.exe</Data>"
    "<Data Name='ParentProcessId'>500</Data>"
    "</EventData></Event>"
)

SYSMON_4698 = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
    "<System><EventID>4698</EventID>"
    "<TimeCreated SystemTime='2026-08-20T10:06:00.000000000Z'/>"
    "<Computer>TESTHOST</Computer></System>"
    "<EventData><Data Name='TaskName'>\\Evil\\Persist</Data></EventData></Event>"
)


def test_parse_systemtime_truncates_nanoseconds():
    """Windows timestamps have 9 fractional digits; Python allows 6. They're truncated
    rather than failing, and kept in UTC."""
    ts = _parse_systemtime("2026-08-20T10:00:00.123456789Z")
    assert ts.year == 2026 and ts.microsecond == 123456
    assert ts.tzinfo == timezone.utc


def test_parse_event_xml_process_create():
    """A Sysmon process-create record parses into Event fields (image, command line,
    parent, PID)."""
    event = _parse_event_xml(SYSMON_PROC_CREATE)
    assert event.event_id == 1
    assert event.image_name == "cmd.exe"
    assert event.command_line == "cmd.exe /c whoami"
    assert event.parent_image_name == "explorer.exe"
    assert event.process_id == 1001
    assert event.original_file_name == "cmd.exe"


def test_parse_event_xml_non_process_event_uses_extra_bag():
    """Non-process events (4698 task created) keep their fields in `extra`, with empty
    process fields."""
    event = _parse_event_xml(SYSMON_4698)
    assert event.event_id == 4698
    assert event.extra["TaskName"] == "\\Evil\\Persist"
    assert event.image == ""


def _fake_run(stdout):
    """Helper: a fake successful wevtutil run that printed `stdout`."""
    return subprocess.CompletedProcess(args=["wevtutil"], returncode=0, stdout=stdout, stderr="")


def test_read_evtx_skips_malformed_chunks_but_keeps_good_ones():
    """One corrupt record doesn't throw away the whole log; good records still come through."""
    # One valid record, one truncated/garbage record, concatenated as wevtutil does.
    blob = SYSMON_PROC_CREATE + "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>oops</EventID></System></Event>"
    stats = CollectStats()
    with patch("hids.collector.subprocess.run", return_value=_fake_run(blob)):
        events = list(read_evtx_via_wevtutil("Microsoft-Windows-Sysmon/Operational", stats=stats))
    assert len(events) == 1
    assert events[0].image_name == "cmd.exe"
    assert stats.skipped == 1, "the skipped record must be counted, not dropped silently"


@pytest.mark.parametrize("name", ["missing.json", "missing.evtx"])
def test_load_events_missing_file_raises_collector_error(tmp_path, name):
    """A file path that doesn't exist gives a plain "file not found", not a traceback
    or wevtutil's "is Sysmon installed?" hint."""
    with patch("hids.collector.subprocess.run") as run:
        with pytest.raises(CollectorError, match="file not found"):
            load_events(str(tmp_path / name))
    run.assert_not_called()


@pytest.mark.parametrize("content, message", [
    ("{not json", "not valid JSON"),
    ('{"events": []}', "must be a JSON list"),
    ('[{"raw": {"TimeCreated": "2026-08-20T10:00:00"}}]', "row 0"),
])
def test_load_events_bad_fixture_raises_collector_error(tmp_path, content, message):
    """A fixture that isn't JSON, isn't a list, or has a row missing a field raises
    CollectorError naming the problem."""
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(CollectorError, match=message):
        load_events(str(path))


def test_read_evtx_is_unlimited_by_default():
    """With no limit given, no `/c:` cap is passed, so no events are silently cut off."""
    with patch("hids.collector.subprocess.run", return_value=_fake_run("")) as run:
        list(read_evtx_via_wevtutil("Microsoft-Windows-Sysmon/Operational"))
    assert not any(arg.startswith("/c:") for arg in run.call_args.args[0])


def test_read_evtx_passes_max_events_to_wevtutil():
    """max_events becomes wevtutil's `/c:N` flag."""
    with patch("hids.collector.subprocess.run", return_value=_fake_run("")) as run:
        list(read_evtx_via_wevtutil("Microsoft-Windows-Sysmon/Operational", max_events=500))
    assert "/c:500" in run.call_args.args[0]


def test_read_evtx_raises_collector_error_when_wevtutil_missing():
    """No wevtutil (e.g. not on Windows) raises CollectorError, which the CLI reports cleanly."""
    with patch("hids.collector.subprocess.run", side_effect=FileNotFoundError()):
        with pytest.raises(CollectorError):
            list(read_evtx_via_wevtutil("Microsoft-Windows-Sysmon/Operational"))


def test_read_evtx_raises_collector_error_on_wevtutil_failure():
    """A wevtutil failure (e.g. Sysmon not installed) is raised with its stderr message."""
    err = subprocess.CalledProcessError(returncode=15007, cmd=["wevtutil"], stderr="The channel was not found.")
    with patch("hids.collector.subprocess.run", side_effect=err):
        with pytest.raises(CollectorError, match="channel"):
            list(read_evtx_via_wevtutil("Nope/Operational"))

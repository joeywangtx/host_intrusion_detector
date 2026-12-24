import re
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from hids.cli import main
from hids.collector import CollectorError
from hids.credaudit_bridge import CredentialFinding, CredauditNotFound
from hids.events import Event

FIXTURE = Path(__file__).parent / "fixtures" / "labeled_events.json"


def test_no_subcommand_exits_nonzero():
    """Running `hids` with no subcommand is a usage error."""
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code != 0


def test_benchmark_runs_and_reports(capsys):
    """`hids benchmark` on the labeled fixture prints precision and recall of 1.00."""
    assert main(["benchmark", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "Precision: 1.00" in out
    assert "Recall: 1.00" in out


def test_scan_fixture_prints_ranked_findings(capsys):
    """`hids scan` prints findings highest score first."""
    assert main(["scan", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "OFFICE_SPAWNED_SHELL" in out
    scores = [int(s) for s in re.findall(r"\[score (\d+)\]", out)]
    assert scores == sorted(scores, reverse=True)
    # The Office macro case (Word -> PowerShell download cradle) trips two rules
    # and must be the top line.
    assert scores[0] > scores[1]
    assert out.index("OFFICE_SPAWNED_SHELL") < out.index("[score", out.index("[score") + 1)


def _ps_event(guid, command_line):
    """Helper: a powershell.exe process-create event with the given ID and command line."""
    return Event(
        event_id=1,
        timestamp=datetime(2026, 10, 23, 10, 0, 0),
        computer="TESTHOST",
        process_guid=guid,
        image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        command_line=command_line,
    )


def test_scan_groups_identical_processes_and_truncates_long_commands(capsys):
    """Identical alerts are collapsed into one line ("x3 processes"), and huge command
    lines are cut short so the output stays readable."""
    blob = "A" * 5000
    events = [_ps_event(f"g{i}", f"powershell.exe -EncodedCommand {blob}") for i in range(3)]
    events.append(_ps_event("other", "powershell.exe -NoProfile -NonInteractive -File x.ps1"))
    with patch("hids.cli.load_events", return_value=events):
        assert main(["scan"]) == 0
    out = capsys.readouterr().out
    assert out.count("[score") == 2
    assert "x3 processes, e.g. process_guid=g0" in out
    assert "process_guid=other" in out
    assert blob not in out
    assert "more chars]" in out


def test_scan_with_allowlist_reports_what_it_suppressed(tmp_path, capsys):
    """--allowlist hides matching processes but lists what it hid and which entry did it,
    so suppression is never invisible."""
    allow = tmp_path / "allow.json"
    allow.write_text(
        '{"entries": [{"name": "noisy tool", "rule": "ENCODED_POWERSHELL", "command_line": ".* -NonInteractive .*"}]}',
        encoding="utf-8",
    )
    events = [_ps_event("g1", "powershell.exe -NonInteractive -File ok.ps1"), _ps_event("g2", "powershell.exe -enc AAAA")]
    with patch("hids.cli.load_events", return_value=events):
        assert main(["scan", "--allowlist", str(allow)]) == 0
    out = capsys.readouterr().out
    assert "process_guid=g2" in out
    assert "process_guid=g1" not in out
    assert "Suppressed by allowlist (1 findings):" in out
    assert "noisy tool" in out


def test_scan_bad_allowlist_exits_2(tmp_path, capsys):
    """An unreadable allowlist stops the scan with exit code 2 and a clear message."""
    allow = tmp_path / "allow.json"
    allow.write_text("{not json", encoding="utf-8")
    assert main(["scan", str(FIXTURE), "--allowlist", str(allow)]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_scan_reports_collector_error_as_exit_2(capsys):
    """If the event log can't be read (e.g. no wevtutil), the reason is printed and the
    exit code is 2."""
    with patch("hids.cli.load_events", side_effect=CollectorError("no wevtutil")):
        assert main(["scan"]) == 2
    assert "no wevtutil" in capsys.readouterr().err


def test_scan_missing_file_exits_2(tmp_path, capsys):
    """Scanning a file that doesn't exist exits 2 with a one-line message, not a traceback."""
    missing = tmp_path / "nope.evtx"
    assert main(["scan", str(missing)]) == 2
    assert f"file not found: {missing}" in capsys.readouterr().err


def test_benchmark_missing_fixture_exits_2(tmp_path, capsys):
    """`hids benchmark` with a fixture path that doesn't exist exits 2 with a message."""
    assert main(["benchmark", str(tmp_path / "nope.json")]) == 2
    assert "file not found" in capsys.readouterr().err


def test_scan_reports_event_count_and_skipped_events(capsys):
    """The report ends with how many events were scanned and how many unreadable ones
    were skipped."""
    def fake_load(source, max_events=0, stats=None):
        stats.skipped = 3
        return [_ps_event("g1", "powershell.exe -File ok.ps1")]

    with patch("hids.cli.load_events", side_effect=fake_load):
        assert main(["scan"]) == 0
    out = capsys.readouterr().out
    assert "Scanned 1 events; 3 could not be parsed and were skipped." in out


def test_scan_without_skips_reports_count_only(capsys):
    """With nothing skipped, the summary is just the event count."""
    assert main(["scan", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "Scanned 20 events." in out
    assert "skipped" not in out


def test_audit_credentials_missing_tool_exits_2(capsys):
    """audit-credentials without credaudit installed exits 2 and says so."""
    with patch("hids.cli.run_credaudit", side_effect=CredauditNotFound("not installed")):
        assert main(["audit-credentials"]) == 2
    assert "not installed" in capsys.readouterr().err


def test_audit_credentials_exit_1_on_high_severity():
    """A HIGH finding makes the exit code 1, so scripts and CI can gate on it."""
    high = CredentialFinding("extension_permission", "HIGH", "t", "d", "loc", "fix")
    with patch("hids.cli.run_credaudit", return_value=[high]):
        assert main(["audit-credentials"]) == 1


def test_audit_credentials_exit_0_when_only_low(capsys):
    """LOW findings alone don't fail the run (exit 0)."""
    low = CredentialFinding("risky_setting", "LOW", "t", "d", "loc", "fix")
    with patch("hids.cli.run_credaudit", return_value=[low]):
        assert main(["audit-credentials"]) == 0

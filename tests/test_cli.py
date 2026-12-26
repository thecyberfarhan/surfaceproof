"""The CLI: exit codes, static-only mode, and reproducing a run from a transcript."""
import json

from surfaceproof import cli
from surfaceproof.apk import open_apk
from surfaceproof.audit import Audit
from testbed import fake_device
from testbed.fake_device import FakeDevice


def _transcript_file(vuln_apk_path, tmp_path):
    fake = FakeDevice()
    Audit(open_apk(vuln_apk_path), transport=fake, allow_writes=True).run()
    path = tmp_path / "session.json"
    path.write_text(json.dumps(fake_device.transcript(fake)))
    return str(path)


def test_static_mode_exits_zero_and_confirms_nothing(vuln_apk_path, capsys):
    rc = cli.main(["--static", vuln_apk_path])
    out = capsys.readouterr().out
    assert rc == 0
    assert "static only" in out


def test_static_mode_fail_on_suspected_exits_one(vuln_apk_path):
    assert cli.main(["--static", "--fail-on", "suspected", vuln_apk_path]) == 1


def test_replay_reproduces_confirmed_findings(vuln_apk_path, tmp_path, capsys):
    transcript = _transcript_file(vuln_apk_path, tmp_path)
    rc = cli.main(["--replay", transcript, "--include-writes", vuln_apk_path])
    out = capsys.readouterr().out
    assert rc == 1                              # confirmed findings -> exit 1
    assert "CONFIRMED" in out and "replayed" in out


def test_replay_writes_all_three_report_files(vuln_apk_path, tmp_path):
    transcript = _transcript_file(vuln_apk_path, tmp_path)
    j, m, s = tmp_path / "r.json", tmp_path / "r.md", tmp_path / "r.sarif"
    cli.main(["--replay", transcript, "--include-writes",
              "--json", str(j), "--md", str(m), "--sarif", str(s), vuln_apk_path])
    assert json.loads(j.read_text())["findings"]
    assert "surfaceproof report" in m.read_text()
    assert json.loads(s.read_text())["version"] == "2.1.0"


def test_list_devices_exits_zero(capsys):
    assert cli.main(["--list-devices"]) == 0


def test_missing_apk_is_an_error(capsys):
    import pytest
    with pytest.raises(SystemExit):
        cli.main(["--static"])

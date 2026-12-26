"""Safe by default: a broadcast can change device state, so a receiver is only fired
with --include-writes. Without it the probe is NOT_TESTED, never a silent pass."""
from conftest import find


def test_receiver_is_skipped_without_include_writes(run):
    findings, _ = run(allow_writes=False)
    f = find(findings, ftype="RECEIVER", component_contains="CommandReceiver")
    assert f and f[0]["verdict"] == "NOT_TESTED"
    assert "include-writes" in " ".join(v for _, v in f[0]["evidence"])


def test_receiver_is_confirmed_with_include_writes(run):
    findings, _ = run(allow_writes=True)
    f = find(findings, ftype="RECEIVER", component_contains="CommandReceiver")
    assert f and f[0]["verdict"] == "CONFIRMED"


def test_guarded_receiver_denied_with_include_writes(run):
    findings, _ = run(allow_writes=True)
    f = find(findings, ftype="RECEIVER", component_contains="GuardedReceiver")
    assert f and f[0]["verdict"] == "NOT_EXPLOITABLE"


def test_reads_still_run_without_writes(run):
    """Activity and provider reads are safe and must still run when writes are off."""
    findings, _ = run(allow_writes=False)
    assert find(findings, ftype="PROVIDER", verdict="CONFIRMED")
    assert find(findings, ftype="ACTIVITY", verdict="CONFIRMED")

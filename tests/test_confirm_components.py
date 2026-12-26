"""Activity / service / receiver confirmation: a vulnerable component is CONFIRMED
with the attacker's own input as evidence, a signature-guarded sibling is denied."""
from conftest import find


def test_exported_activity_is_confirmed_with_reflected_input(run):
    findings, _ = run()
    f = find(findings, ftype="ACTIVITY", component_contains="ExportedTransfer", verdict="CONFIRMED")
    assert f, "the unguarded exported activity must be CONFIRMED"
    blob = " ".join(v for _, v in f[0]["evidence"])
    assert "attacker@evil.example" in blob or "999999" in blob


def test_signature_guarded_activity_is_not_exploitable(run):
    findings, _ = run()
    f = find(findings, ftype="ACTIVITY", component_contains="GuardedTransfer")
    assert f and f[0]["verdict"] == "NOT_EXPLOITABLE"
    assert "Permission Denial" in " ".join(v for _, v in f[0]["evidence"])


def test_exported_service_is_confirmed(run):
    findings, _ = run()
    f = find(findings, ftype="SERVICE", component_contains="ExportedSync", verdict="CONFIRMED")
    assert f


def test_guarded_service_is_not_exploitable(run):
    findings, _ = run()
    f = find(findings, ftype="SERVICE", component_contains="GuardedSync")
    assert f and f[0]["verdict"] == "NOT_EXPLOITABLE"


def test_probe_command_is_recorded_on_findings(run):
    findings, _ = run()
    f = find(findings, ftype="ACTIVITY", component_contains="ExportedTransfer")[0]
    assert f["probe"].startswith("am start -n com.example.vault.ExportedTransferActivity")

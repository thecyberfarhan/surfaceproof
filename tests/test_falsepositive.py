"""The point of the testbed: every vulnerable component is CONFIRMED with evidence,
and every correctly guarded sibling beside it stays NOT_EXPLOITABLE. This measures
the false-positive rate, not just that the tool produces output."""
from conftest import find, verdict_map

# component name -> the only verdict it should ever get.
EXPECTED = {
    ".ExportedTransferActivity": "CONFIRMED",
    ".GuardedTransferActivity": "NOT_EXPLOITABLE",
    ".DeepLinkActivity": "CONFIRMED",
    ".AppLinkActivity": "NOT_EXPLOITABLE",
    ".WebActivity": "CONFIRMED",
    ".VaultFilesProvider": "CONFIRMED",
    ".SafeFilesProvider": "NOT_EXPLOITABLE",
    ".CommandReceiver": "CONFIRMED",
    ".GuardedReceiver": "NOT_EXPLOITABLE",
    ".ExportedSyncService": "CONFIRMED",
    ".GuardedSyncService": "NOT_EXPLOITABLE",
}


def test_every_component_gets_its_expected_verdict(run):
    findings, _ = run()
    v = verdict_map(findings)
    for name, expected in EXPECTED.items():
        assert name in v, f"{name} was never probed"
        assert v[name] == {expected}, f"{name}: expected {{{expected}}}, got {v[name]}"


def test_no_guarded_sibling_is_ever_confirmed(run):
    findings, _ = run()
    confirmed = {f["component"] for f in find(findings, verdict="CONFIRMED")}
    for name, expected in EXPECTED.items():
        if expected == "NOT_EXPLOITABLE":
            assert name not in confirmed, f"false positive: {name} was CONFIRMED"


def test_every_confirmed_finding_carries_evidence(run):
    findings, _ = run()
    for f in find(findings, verdict="CONFIRMED"):
        assert f["evidence"], f"a CONFIRMED finding must print proof: {f['component']}"


def test_no_suspected_against_the_testbed(run):
    """With the simulated device every exposure is either proven or denied."""
    findings, _ = run()
    assert not find(findings, verdict="SUSPECTED")

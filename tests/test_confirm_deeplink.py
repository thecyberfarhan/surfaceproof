"""Deep-link confirmation: a handler that honours an attacker redirect is CONFIRMED;
one that validates it is NOT_EXPLOITABLE -- a logged refusal is never read as a bug."""
from conftest import find


def test_open_redirect_deeplink_is_confirmed(run):
    findings, _ = run()
    f = find(findings, ftype="DEEPLINK", component_contains="DeepLink", verdict="CONFIRMED")
    assert f, "the open-redirect deep link must be CONFIRMED"
    assert "evil.example" in " ".join(v for _, v in f[0]["evidence"])


def test_hostile_uri_is_the_probe(run):
    findings, _ = run()
    f = find(findings, ftype="DEEPLINK", component_contains="DeepLink")[0]
    assert "evil.example" in f["probe"] and f["probe"].startswith("am start -a VIEW -d")


def test_validated_app_link_is_not_exploitable(run):
    findings, _ = run()
    f = find(findings, ftype="DEEPLINK", component_contains="AppLink")
    assert f and f[0]["verdict"] == "NOT_EXPLOITABLE"


def test_a_refusal_is_not_mistaken_for_a_leak(run):
    findings, _ = run()
    f = find(findings, ftype="DEEPLINK", component_contains="AppLink")[0]
    # the attacker value appears in the app log, but in a refusal line
    assert "refused" in " ".join(k for k, _ in f["evidence"]).lower()

"""Content-provider confirmation: an exported provider leaks data (CONFIRMED with
the leaked content), a signature-guarded one is denied."""
from conftest import find


def test_exported_provider_leaks_file_content(run):
    findings, _ = run()
    f = find(findings, ftype="PROVIDER", component_contains="VaultFiles", verdict="CONFIRMED")
    assert f, "the exported provider must be CONFIRMED"
    assert "SECRET_TOKEN=cafebabe" in " ".join(v for _, v in f[0]["evidence"])


def test_traversal_uri_is_the_probe(run):
    findings, _ = run()
    f = find(findings, ftype="PROVIDER", component_contains="VaultFiles")[0]
    assert "content read --uri" in f["probe"] and "%2f" in f["probe"]


def test_signature_guarded_provider_is_not_exploitable(run):
    findings, _ = run()
    f = find(findings, ftype="PROVIDER", component_contains="SafeFiles")
    assert f and f[0]["verdict"] == "NOT_EXPLOITABLE"
    assert "Permission Denial" in " ".join(v for _, v in f[0]["evidence"])

"""Candidate enumeration and static reachability, against the built APK."""
from surfaceproof import manifest, static


def _cands(apk):
    return static.candidates(manifest.build(apk.manifest), apk.code)


def _by_component(cands):
    out = {}
    for c in cands:
        out.setdefault(c.component.split(".")[-1], []).append(c)
    return out


def test_every_exported_component_becomes_a_candidate(vuln_apk):
    names = {c.component for c in _cands(vuln_apk)}
    for n in ("com.example.vault.ExportedTransferActivity",
              "com.example.vault.ExportedSyncService",
              "com.example.vault.CommandReceiver",
              "com.example.vault.VaultFilesProvider"):
        assert n in names, f"{n} should be a candidate"


def test_launcher_activity_is_not_a_candidate(vuln_apk):
    names = {c.component for c in _cands(vuln_apk)}
    assert "com.example.vault.LauncherActivity" not in names


def test_non_exported_components_are_not_candidates(vuln_apk):
    names = {c.component for c in _cands(vuln_apk)}
    assert "com.example.vault.InternalReceiver" not in names
    assert "com.example.vault.PrivateSettingsActivity" not in names


def test_guarded_siblings_are_marked_guarded(vuln_apk):
    by = {c.component: c for c in _cands(vuln_apk)}
    assert by["com.example.vault.GuardedTransferActivity"].reachability == static.GUARDED
    assert by["com.example.vault.GuardedSyncService"].reachability == static.GUARDED


def test_exposed_components_are_marked_exposed(vuln_apk):
    by = {c.component: c for c in _cands(vuln_apk)}
    assert by["com.example.vault.ExportedTransferActivity"].reachability == static.EXPOSED


def test_webview_candidate_created_when_bridge_present(vuln_apk):
    cats = [c.category for c in _cands(vuln_apk)]
    assert static.WEBVIEW in cats


def test_webview_candidate_absent_without_bridge(hardened_apk_path):
    from surfaceproof.apk import open_apk
    apk = open_apk(hardened_apk_path)
    assert static.WEBVIEW not in [c.category for c in _cands(apk)]


def test_internal_components_counted_not_probed(vuln_apk):
    internal = static.internal_components(manifest.build(vuln_apk.manifest))
    names = {c.name for c in internal}
    assert "com.example.vault.InternalReceiver" in names

"""WebView-bridge confirmation, and the honesty line between static and device.

A referenced bridge is only SUSPECTED without a device (it is a code reference, not
a proven call); driving it through its deep link upgrades it to CONFIRMED; a build
with no bridge produces no WebView finding at all."""
from surfaceproof.apk import open_apk
from surfaceproof.audit import Audit
from conftest import find
from testbed.fake_device import FakeDevice


def test_bridge_is_confirmed_when_driven_on_device(run):
    findings, _ = run()
    f = find(findings, ftype="WEBVIEW", verdict="CONFIRMED")
    assert f, "the JS bridge must be CONFIRMED once driven through its deep link"
    assert any("JavascriptInterface" in v or "readFile" in v or "setAllowUniversal" in v
               for _, v in f[0]["evidence"])


def test_bridge_is_only_suspected_without_a_device(vuln_apk_path):
    findings, _ = Audit(open_apk(vuln_apk_path), transport=None).run()
    f = find(findings, ftype="WEBVIEW")
    assert f and f[0]["verdict"] == "SUSPECTED", "no device means nothing is CONFIRMED"


def test_hardened_build_has_no_webview_finding(hardened_apk_path):
    findings, _ = Audit(open_apk(hardened_apk_path), transport=FakeDevice()).run()
    assert not find(findings, ftype="WEBVIEW")

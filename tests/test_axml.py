"""The binary-manifest reader, exercised on real AXML bytes from the encoder."""
from surfaceproof import axml
from testbed.axml_encode import Node, encode


def _tree(root):
    return axml.parse(encode(root))


def test_round_trips_tags_and_string_attrs():
    t = _tree(Node("manifest", [("package", "com.x.y"), ("versionName", "2.3")],
                   [Node("application", [("label", "App")])]))
    assert t.tag == "manifest"
    assert t.get("package") == "com.x.y"
    assert t.get("versionName") == "2.3"
    assert t.findall("application")[0].get("label") == "App"


def test_decodes_boolean_and_int_values():
    t = _tree(Node("activity", [("exported", True), ("maxRecents", 3), ("enabled", False)]))
    assert t.get("exported") == "true"
    assert t.get("enabled") == "false"
    assert t.get("maxRecents") == "3"


def test_nested_intent_filter_structure():
    t = _tree(Node("activity", [("name", ".A")], [
        Node("intent-filter", [("autoVerify", True)], [
            Node("action", [("name", "android.intent.action.VIEW")]),
            Node("data", [("scheme", "myapp"), ("host", "h")]),
        ])]))
    f = t.findall("intent-filter")[0]
    assert f.get("autoVerify") == "true"
    assert f.findall("action")[0].get("name") == "android.intent.action.VIEW"
    assert f.findall("data")[0].get("scheme") == "myapp"


def test_iter_visits_every_element():
    t = _tree(Node("manifest", [], [Node("application", [], [Node("activity"), Node("service")])]))
    tags = sorted(e.tag for e in t.iter())
    assert tags == ["activity", "application", "manifest", "service"]


def test_rejects_non_axml_bytes():
    import pytest
    with pytest.raises(axml.AxmlError):
        axml.parse(b"not a manifest at all")


def test_reads_manifest_from_the_built_apk(vuln_apk):
    assert vuln_apk.manifest.get("package") == "com.example.vault"
    kinds = [e.tag for e in vuln_apk.manifest.iter()]
    assert "provider" in kinds and "receiver" in kinds and "service" in kinds

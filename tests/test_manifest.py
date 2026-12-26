"""The surface model: exported-ness, guard strength, providers, deep links."""
from surfaceproof import axml, manifest
from testbed.axml_encode import Node, encode


def _surface(app_children, extra=()):
    root = Node("manifest", [("package", "com.x")],
                list(extra) + [Node("application", [], app_children)])
    return manifest.build(axml.parse(encode(root)))


def _comp(s, name):
    return next(c for c in s.components if c.name == name)


def test_explicit_exported_flags_are_read():
    s = _surface([Node("activity", [("name", ".A"), ("exported", True)]),
                  Node("activity", [("name", ".B"), ("exported", False)])])
    assert _comp(s, "com.x.A").exported is True
    assert _comp(s, "com.x.B").exported is False


def test_activity_with_filter_is_implicitly_exported():
    s = _surface([Node("activity", [("name", ".A")], [
        Node("intent-filter", [], [Node("action", [("name", "android.intent.action.VIEW")])])])])
    a = _comp(s, "com.x.A")
    assert a.exported is True
    assert a.implicit_exported is True          # flagged: Android 12 needs it explicit


def test_activity_without_filter_defaults_not_exported():
    s = _surface([Node("activity", [("name", ".A")])])
    assert _comp(s, "com.x.A").exported is False


def test_provider_defaults_not_exported():
    s = _surface([Node("provider", [("name", ".P"), ("authorities", "com.x.p")])])
    assert _comp(s, "com.x.P").exported is False


def test_signature_permission_is_a_strong_guard():
    s = _surface([Node("activity", [("name", ".A"), ("exported", True),
                                     ("permission", "com.x.perm.SIG")])],
                 extra=[Node("permission", [("name", "com.x.perm.SIG"),
                                            ("protectionLevel", "signature")])])
    assert s.is_strong_guard("com.x.perm.SIG") is True


def test_normal_permission_is_not_a_strong_guard():
    s = _surface([Node("activity", [("name", ".A"), ("exported", True),
                                     ("permission", "com.x.perm.N")])],
                 extra=[Node("permission", [("name", "com.x.perm.N"),
                                            ("protectionLevel", "normal")])])
    assert s.is_strong_guard("com.x.perm.N") is False


def test_deep_links_are_extracted():
    s = _surface([Node("activity", [("name", ".A"), ("exported", True)], [
        Node("intent-filter", [], [
            Node("action", [("name", "android.intent.action.VIEW")]),
            Node("category", [("name", "android.intent.category.BROWSABLE")]),
            Node("data", [("scheme", "myapp"), ("host", "open"), ("pathPrefix", "/p")])])])])
    links = _comp(s, "com.x.A").deep_links()
    assert len(links) == 1 and links[0].scheme == "myapp" and links[0].host == "open"


def test_grant_uri_and_authorities_on_provider():
    s = _surface([Node("provider", [("name", ".P"), ("authorities", "a.one;a.two"),
                                     ("exported", True), ("grantUriPermissions", True)])])
    p = _comp(s, "com.x.P")
    assert p.grant_uri is True and p.authorities == ["a.one", "a.two"]

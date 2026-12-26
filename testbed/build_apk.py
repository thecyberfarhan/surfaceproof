"""Assemble the spec in :mod:`testbed.app_spec` into a real binary APK.

Writes a ZIP containing a genuine binary ``AndroidManifest.xml`` (via the AXML
encoder) and a ``classes.dex`` with the WebView/bridge references (via the DEX
emitter), so the shipped parser is tested against real compiled artifacts. Needs
no Android SDK. Not part of the shipped tool.
"""
import zipfile

from . import app_spec
from .axml_encode import Node, encode
from .dex_emit import emit


def _filter_node(f):
    kids = [Node("action", [("name", a)]) for a in f.get("actions", [])]
    kids += [Node("category", [("name", c)]) for c in f.get("categories", [])]
    for d in f.get("data", []):
        attrs = [(k, v) for k, v in d.items()]
        kids.append(Node("data", attrs))
    attrs = [("autoVerify", True)] if f.get("autoVerify") else []
    return Node("intent-filter", attrs, kids)


def _component_node(c):
    attrs = [("name", c["name"])]
    if c.get("exported") is not None:
        attrs.append(("exported", bool(c["exported"])))
    if c.get("permission"):
        attrs.append(("permission", c["permission"]))
    if c["kind"] == "provider":
        if c.get("authorities"):
            attrs.append(("authorities", ";".join(c["authorities"])))
        if c.get("grant_uri"):
            attrs.append(("grantUriPermissions", True))
        if c.get("read_permission"):
            attrs.append(("readPermission", c["read_permission"]))
        if c.get("write_permission"):
            attrs.append(("writePermission", c["write_permission"]))
    kids = [_filter_node(f) for f in c.get("filters", [])]
    return Node(c["kind"], attrs, kids)


def manifest_tree():
    children = [Node("uses-sdk", [("minSdkVersion", 21),
                                  ("targetSdkVersion", app_spec.TARGET_SDK)])]
    for name, level in app_spec.PERMISSIONS.items():
        children.append(Node("permission", [("name", name), ("protectionLevel", level)]))
    children.append(Node("uses-permission", [("name", "android.permission.INTERNET")]))
    app = Node("application", [("label", "Vault")],
               [_component_node(c) for c in app_spec.COMPONENTS])
    children.append(app)
    return Node("manifest", [("package", app_spec.PACKAGE),
                             ("versionCode", 1), ("versionName", "1.0")], children)


def build(path, hardened=False):
    """Write a vulnerable (or hardened) APK to `path`. Returns the path."""
    manifest = encode(manifest_tree())
    methods = app_spec.HARDENED_DEX_METHODS if hardened else app_spec.DEX_METHODS
    extras = [] if hardened else app_spec.DEX_EXTRA_STRINGS
    dex = emit(methods, extra_strings=extras)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", dex)
        z.writestr("resources.arsc", b"\x02\x00\x0c\x00\x0c\x00\x00\x00\x00\x00\x00\x00")
    return path


if __name__ == "__main__":
    import sys
    out = sys.argv[1] if len(sys.argv) > 1 else "vulnerable.apk"
    build(out)
    print("wrote", out)

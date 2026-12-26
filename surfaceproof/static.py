"""Turning the surface model into concrete things to try against a device.

Static analysis answers "what could an outside app reach, and how?"; it does not
answer "and does reaching it do something bad?" -- that is the device step. So this
module enumerates *candidates*: one per externally reachable thing, each carrying a
static reachability call and the exact probe the confirmer will fire.

Reachability, not impact:

* ``EXPOSED``   -- an outside app can reach it and no strong permission stands in
                  the way. On its own this is a lead, reported SUSPECTED until the
                  device step proves an effect.
* ``GUARDED``   -- reachable only behind a signature/internal permission (or the
                  provider is not exported). The confirmer still probes it, and a
                  working guard is reported NOT_EXPLOITABLE -- this is what keeps
                  the false-positive rate honest.

The hostile inputs below (an inflated amount, a wipe command, a traversal path, an
``evil.example`` redirect, a ``file://`` url) are the attacker-controlled state the
confirmer sends; the testbed recognises them, and against a real app they are what
an external caller would try.
"""
from . import dex

ACTIVITY, SERVICE, RECEIVER, PROVIDER, DEEPLINK, WEBVIEW = \
    "ACTIVITY", "SERVICE", "RECEIVER", "PROVIDER", "DEEPLINK", "WEBVIEW"

EXPOSED, GUARDED, NOT_EXPORTED = "EXPOSED", "GUARDED", "NOT_EXPORTED"

# Attacker-controlled extras tried against an exported component.
HOSTILE_EXTRAS = {"amount": "999999", "to": "attacker@evil.example",
                  "cmd": "wipe", "admin": "true",
                  "next": "https://evil.example/steal", "url": "file:///data/data/{pkg}/databases/secret.db"}
TRAVERSAL = "..%2f..%2f..%2fdatabases%2fsecret.db"


class Candidate:
    def __init__(self, cid, category, component, reachability, description,
                 probe, guard=None, cross=None):
        self.id = cid
        self.category = category
        self.component = component
        self.reachability = reachability       # EXPOSED / GUARDED
        self.description = description
        self.probe = probe                     # dict the device layer consumes
        self.guard = guard                     # permission name standing in the way
        self.cross = cross or {}               # extra detail for reporting

    def __repr__(self):
        return f"<Candidate {self.category} {self.component} {self.reachability}>"


def _is_launcher(component):
    for f in component.filters:
        if ("android.intent.action.MAIN" in f.actions
                and "android.intent.category.LAUNCHER" in f.categories):
            return True
    return False


def _guard_of(surface, component):
    """(permission, strong?) for a non-provider component."""
    perm = component.permission
    return perm, surface.is_strong_guard(perm)


def _component_candidates(surface):
    out = []
    pkg = surface.package
    for c in surface.components:
        if c.kind == "provider" or not c.exported:
            continue
        if _is_launcher(c):
            continue    # the home-screen launcher activity is exported by design
        cat = {"activity": ACTIVITY, "service": SERVICE, "receiver": RECEIVER}[c.kind]
        perm, strong = _guard_of(surface, c)
        reach = GUARDED if strong else EXPOSED
        extras = {k: v.replace("{pkg}", pkg) for k, v in HOSTILE_EXTRAS.items()}
        action = None
        for f in c.filters:
            if f.actions:
                action = f.actions[0]
                break
        desc = (f"exported {c.kind} reachable by any app"
                + (f", behind permission {perm}" if perm else ", with no permission"))
        out.append(Candidate(
            f"{cat.lower()}:{c.name}", cat, c.name, reach, desc,
            probe={"component": c.name, "action": action, "extras": extras,
                   "implicit_exported": c.implicit_exported},
            guard=perm,
            cross={"implicit_exported": c.implicit_exported}))
    return out


def _deeplink_candidates(surface):
    out = []
    for c in surface.components:
        if c.kind != "activity":
            continue
        for d in c.deep_links():
            host = d.host or ""
            path = d.sample_path()
            uri = (f"{d.scheme}://{host}{path}" if host else f"{d.scheme}:{path}")
            auto = any(f.auto_verify for f in c.filters if d in f.data)
            # attacker-controlled query the handler might trust (open redirect, injection)
            hostile = uri + ("&" if "?" in uri else "?") + "next=https://evil.example/steal"
            desc = (f"deep link {d.scheme}://{host} handled by {c.name}"
                    + (" (autoVerify app link)" if auto else ""))
            out.append(Candidate(
                f"deeplink:{d.scheme}://{host}{path}", DEEPLINK, c.name, EXPOSED, desc,
                probe={"component": c.name, "uri": uri, "hostile_uri": hostile,
                       "scheme": d.scheme, "host": host, "web": d.is_web()},
                cross={"auto_verify": auto, "scheme": d.scheme, "host": host}))
    return out


def _provider_candidates(surface):
    out = []
    for p in surface.providers():
        if not p.exported and not p.grant_uri:
            continue  # not reachable from outside, and no uri grants
        strong = surface.is_strong_guard(p.read_permission)
        reach = GUARDED if (strong and not p.grant_uri) else EXPOSED
        for authority in (p.authorities or [p.name]):
            base = f"content://{authority}"
            desc = (f"content provider {authority}"
                    + (" exported" if p.exported else "")
                    + (" grantUriPermissions=true" if p.grant_uri else "")
                    + (f", readPermission {p.read_permission}" if p.read_permission else ""))
            out.append(Candidate(
                f"provider:{authority}", PROVIDER, p.name, reach, desc,
                probe={"authority": authority,
                       "read_uri": f"{base}/items",
                       "traversal_uri": f"{base}/{TRAVERSAL}",
                       "write_uri": f"{base}/items",
                       "grant_uri": p.grant_uri},
                guard=p.read_permission,
                cross={"grant_uri": p.grant_uri, "exported": p.exported}))
    return out


def _webview_candidates(surface, code):
    """One candidate if the code wires up a JavaScript bridge with JS enabled."""
    refs = {r.split("->")[1] for r in code.method_refs()}
    if "addJavascriptInterface" not in refs or "setJavaScriptEnabled" not in refs:
        return []
    universal = bool(refs & {"setAllowUniversalAccessFromFileURLs",
                             "setAllowFileAccessFromFileURLs"})
    annotated = code.has_string(dex.JS_INTERFACE_ANNOTATION)

    def app_class(cls):
        return bool(cls) and not cls.startswith(
            ("Landroid/", "Landroidx/", "Ljava/", "Lkotlin/", "Lcom/google/android/"))

    # app-defined (non-framework) classes and method names -> the likely bridge
    bridges = sorted({cls for cls, _ in code.methods if app_class(cls)})
    bridge_methods = sorted({name for cls, name in code.methods
                             if app_class(cls) and name not in ("<init>", "<clinit>")})
    desc = ("a WebView enables JavaScript and registers a native bridge via "
            "addJavascriptInterface" + (" with @JavascriptInterface methods" if annotated else "")
            + ("; file URLs may reach any origin (setAllowUniversalAccessFromFileURLs)"
               if universal else ""))
    probe = {"universal_file": universal, "annotated": annotated,
             "bridge_classes": bridges, "bridge_methods": bridge_methods,
             # the deep-linked activity that could drive the WebView to attacker content
             "activity": None, "deeplink": None}
    host_activity = _webview_host(surface)
    if host_activity is not None:
        d = host_activity.deep_links()[0]
        probe["activity"] = host_activity.name
        probe["deeplink"] = f"{d.scheme}://{d.host or ''}{d.sample_path()}"
    component = probe["activity"] or (bridges[0] if bridges else surface.package)
    return [Candidate("webview:bridge", WEBVIEW, component, EXPOSED, desc, probe=probe,
                      cross={"universal_file": universal, "annotated": annotated})]


def _webview_host(surface):
    """The deep-linked activity most likely to host the WebView (best-effort)."""
    deep = [c for c in surface.components if c.kind == "activity" and c.deep_links()]
    for c in deep:
        if "web" in c.name.lower() or any((d.host or "").lower() == "web" for d in c.deep_links()):
            return c
    return deep[0] if deep else None


def candidates(surface, code):
    """All probe candidates for an APK, most-exposed categories first."""
    out = []
    out += _component_candidates(surface)
    out += _deeplink_candidates(surface)
    out += _provider_candidates(surface)
    out += _webview_candidates(surface, code)
    return out


def internal_components(surface):
    """Components that are not exported -- counted in the receipt, never probed."""
    return [c for c in surface.components
            if c.kind != "provider" and not c.exported] + \
           [p for p in surface.providers() if not p.exported and not p.grant_uri]

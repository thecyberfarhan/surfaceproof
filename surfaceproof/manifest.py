"""Reading the manifest tree into a model of the app's external surface.

The raw AXML tree says what is declared; this turns it into the questions that
matter for exposure: which components can another app reach, what intent filters
and deep links point at them, what permission (if any) stands in the way, and how
strong that permission is. Two rules carry most of the weight:

* **Exported.** A component is reachable from outside when ``android:exported`` is
  true, or -- when the attribute is absent -- when an activity, service or
  receiver declares any intent filter (their implicit default). Providers default
  to not-exported on modern SDKs. Since Android 12 an intent-filtered component
  must set the attribute explicitly, so an absent-but-filtered component is noted.
* **Guarded.** A ``permission`` (or a provider's read/write permission) only
  stops another app in proportion to its protection level. A *signature* or
  *internal* permission is a real barrier; a *normal* or *dangerous* one can be
  requested by any app, so it barely narrows the surface. The model records the
  permission and, when the app declares it, its protection level.
"""

COMPONENT_TAGS = {"activity": "activity", "activity-alias": "activity",
                  "service": "service", "receiver": "receiver", "provider": "provider"}
# Protection levels that actually keep another app out.
STRONG_LEVELS = {"signature", "signatureorsystem", "internal", "knownsigner"}


def _abs_name(package, name):
    if not name:
        return name
    if name.startswith("."):
        return package + name
    if "." not in name:
        return package + "." + name
    return name


def _is_true(v):
    return str(v).lower() == "true"


class DataSpec:
    __slots__ = ("scheme", "host", "port", "path", "path_prefix", "path_pattern", "mime_type")

    def __init__(self, el):
        self.scheme = el.get("scheme")
        self.host = el.get("host")
        self.port = el.get("port")
        self.path = el.get("path")
        self.path_prefix = el.get("pathPrefix")
        self.path_pattern = el.get("pathPattern")
        self.mime_type = el.get("mimeType")

    def is_web(self):
        return (self.scheme or "").lower() in ("http", "https")

    def sample_path(self):
        return self.path or self.path_prefix or (
            self.path_pattern.replace(".*", "/x") if self.path_pattern else "") or "/"

    def describe(self):
        if self.scheme and self.host:
            return f"{self.scheme}://{self.host}{self.sample_path()}"
        if self.scheme:
            return f"{self.scheme}://{self.sample_path()}"
        if self.mime_type:
            return f"mime:{self.mime_type}"
        return "(data)"


class IntentFilter:
    __slots__ = ("actions", "categories", "data", "auto_verify")

    def __init__(self, el):
        self.actions = [a.get("name") for a in el.findall("action") if a.get("name")]
        self.categories = [c.get("name") for c in el.findall("category") if c.get("name")]
        self.data = [DataSpec(d) for d in el.findall("data")]
        self.auto_verify = _is_true(el.get("autoVerify", "false"))

    def is_browsable_view(self):
        return ("android.intent.action.VIEW" in self.actions
                and "android.intent.category.BROWSABLE" in self.categories)

    def deep_links(self):
        """The (scheme,host,path) data specs reachable from a browser/link tap."""
        if not self.is_browsable_view():
            return []
        return [d for d in self.data if d.scheme]


class Component:
    def __init__(self, kind, el, package, default_export_filtered=True):
        self.kind = kind
        self.name = _abs_name(package, el.get("name"))
        self.permission = el.get("permission")
        self.filters = [IntentFilter(f) for f in el.findall("intent-filter")]
        raw = el.get("exported")
        self.exported_explicit = raw is not None
        if raw is not None:
            self.exported = _is_true(raw)
        elif kind == "provider":
            self.exported = False               # modern default
        else:
            self.exported = bool(self.filters) and default_export_filtered
        # provider-specific
        self.authorities = (el.get("authorities") or "").split(";") if kind == "provider" else []
        self.authorities = [a for a in self.authorities if a]
        self.read_permission = el.get("readPermission")
        self.write_permission = el.get("writePermission")
        self.grant_uri = _is_true(el.get("grantUriPermissions", "false")) if kind == "provider" else False
        self.path_permissions = [
            {"path": p.get("path"), "prefix": p.get("pathPrefix"), "pattern": p.get("pathPattern"),
             "permission": p.get("permission"),
             "read": p.get("readPermission"), "write": p.get("writePermission")}
            for p in el.findall("path-permission")]
        self.implicit_exported = self.exported and not self.exported_explicit and bool(self.filters)

    def deep_links(self):
        out = []
        for f in self.filters:
            out += f.deep_links()
        return out


class Surface:
    def __init__(self, package, target_sdk, components, declared_permissions, uses_permissions):
        self.package = package
        self.target_sdk = target_sdk
        self.components = components                 # list[Component]
        self.declared_permissions = declared_permissions   # name -> protectionLevel (lower)
        self.uses_permissions = uses_permissions     # list[str]

    def protection_level(self, permission):
        """'normal' / 'dangerous' / 'signature' / ... for a permission, or None."""
        if not permission:
            return None
        return self.declared_permissions.get(permission)

    def is_strong_guard(self, permission):
        """Does this permission actually keep another app out?"""
        if not permission:
            return False
        level = self.protection_level(permission)
        if level is None:
            # A platform signature permission we can't see the level of; treat the
            # well-known signature ones as strong, anything else as weak/unknown.
            return permission.endswith((".permission.SIGNATURE", ".permission.INTERNAL"))
        return any(level.startswith(s) for s in STRONG_LEVELS)

    def providers(self):
        return [c for c in self.components if c.kind == "provider"]


def build(root):
    """Build a :class:`Surface` from a parsed <manifest> element."""
    package = root.get("package") or ""
    target_sdk = None
    for u in root.findall("uses-sdk"):
        target_sdk = u.get("targetSdkVersion") or u.get("minSdkVersion")
    try:
        target_sdk = int(target_sdk) if target_sdk is not None else None
    except (TypeError, ValueError):
        target_sdk = None

    declared = {}
    for p in root.findall("permission"):
        name = p.get("name")
        if name:
            declared[name] = (p.get("protectionLevel") or "normal").lower()
    uses = [u.get("name") for u in root.findall("uses-permission") if u.get("name")]

    apps = root.findall("application")
    components = []
    if apps:
        app = apps[0]
        for el in app.children:
            kind = COMPONENT_TAGS.get(el.tag)
            if kind:
                components.append(Component(kind, el, package))
    return Surface(package, target_sdk, components, declared, uses)

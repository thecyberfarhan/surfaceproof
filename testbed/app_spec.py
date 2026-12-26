"""The one description of the deliberately vulnerable test app.

Both halves of the testbed read this: :mod:`testbed.build_apk` turns it into a
real binary APK the parser consumes, and :mod:`testbed.fake_device` answers probes
by modelling the runtime behaviour declared here. Keeping them in one place is what
makes the suite a false-positive test rather than a self-fulfilling one -- the same
spec decides what the manifest says *and* how the app would react, so a guarded
component that the parser sees as guarded is also the one the device refuses.

Every vulnerable component has a correctly guarded sibling of the same kind:

  ExportedTransferActivity   vs  GuardedTransferActivity   (signature permission)
  DeepLinkActivity           vs  AppLinkActivity           (validates the redirect)
  VaultFilesProvider         vs  SafeFilesProvider         (signature readPermission)
  CommandReceiver            vs  GuardedReceiver           (signature permission)
  ExportedSyncService        vs  GuardedSyncService        (signature permission)
  WebActivity (JS bridge)    vs  (a hardened build, see tests/test_confirm_webview)
"""

PACKAGE = "com.example.vault"
TARGET_SDK = 33
INTERNAL = PACKAGE + ".permission.INTERNAL"

# Declared permissions: name -> protectionLevel.
PERMISSIONS = {INTERNAL: "signature"}

VIEW = "android.intent.action.VIEW"
BROWSABLE = "android.intent.category.BROWSABLE"
DEFAULT_CAT = "android.intent.category.DEFAULT"


def _browsable(scheme, host, prefix):
    return {"actions": [VIEW], "categories": [BROWSABLE, DEFAULT_CAT],
            "data": [{"scheme": scheme, "host": host, "pathPrefix": prefix}]}


# fake: how the running app reacts. guard=refused outright; reject=sees and refuses
# the hostile input (logs a refusal); otherwise it honours it (the bug), logging
# `proof`. leak = what an exposed provider returns.
COMPONENTS = [
    {"kind": "activity", "name": ".LauncherActivity", "exported": None,
     "filters": [{"actions": ["android.intent.action.MAIN"],
                  "categories": ["android.intent.category.LAUNCHER"], "data": []}],
     "fake": {"benign": True}},

    {"kind": "activity", "name": ".ExportedTransferActivity", "exported": True,
     "fake": {"proof": "TRANSFER performed"}},
    {"kind": "activity", "name": ".GuardedTransferActivity", "exported": True,
     "permission": INTERNAL, "fake": {"guard": True}},

    {"kind": "activity", "name": ".DeepLinkActivity", "exported": True,
     "filters": [_browsable("vault", "open", "/go")],
     "fake": {"proof": "REDIRECT opening"}},
    {"kind": "activity", "name": ".AppLinkActivity", "exported": True,
     "filters": [{"actions": [VIEW], "categories": [BROWSABLE, DEFAULT_CAT], "autoVerify": True,
                  "data": [{"scheme": "https", "host": "vault.example", "pathPrefix": "/u"}]}],
     "fake": {"reject": True}},

    {"kind": "activity", "name": ".WebActivity", "exported": True,
     "filters": [_browsable("vault", "web", "/open")],
     "fake": {"proof": "WebView loadUrl; native.readFile invoked -> SECRET_TOKEN"}},
    {"kind": "activity", "name": ".PrivateSettingsActivity", "exported": False,
     "fake": {"benign": True}},

    {"kind": "service", "name": ".ExportedSyncService", "exported": True,
     "fake": {"proof": "SYNC started"}},
    {"kind": "service", "name": ".GuardedSyncService", "exported": True,
     "permission": INTERNAL, "fake": {"guard": True}},

    {"kind": "receiver", "name": ".CommandReceiver", "exported": True,
     "fake": {"proof": "COMMAND executed"}},
    {"kind": "receiver", "name": ".GuardedReceiver", "exported": True,
     "permission": INTERNAL, "fake": {"guard": True}},
    {"kind": "receiver", "name": ".InternalReceiver", "exported": False,
     "fake": {"benign": True}},

    {"kind": "provider", "name": ".VaultFilesProvider",
     "authorities": [PACKAGE + ".files"], "exported": True, "grant_uri": True,
     "fake": {"leak": "SECRET_TOKEN=cafebabe (databases/secret.db)"}},
    {"kind": "provider", "name": ".SafeFilesProvider",
     "authorities": [PACKAGE + ".safe"], "exported": True, "read_permission": INTERNAL,
     "fake": {"guard": True}},
]

# DEX: the vulnerable WebView wiring and its JS bridge. parse() reconstructs these
# as method references; the @JavascriptInterface annotation type is a string.
BRIDGE_CLASS = "Lcom/example/vault/web/Bridge;"
DEX_METHODS = [
    ("Landroid/webkit/WebView;", "addJavascriptInterface"),
    ("Landroid/webkit/WebSettings;", "setJavaScriptEnabled"),
    ("Landroid/webkit/WebSettings;", "setAllowUniversalAccessFromFileURLs"),
    ("Landroid/webkit/WebSettings;", "setAllowFileAccess"),
    ("Landroid/webkit/WebView;", "loadUrl"),
    (BRIDGE_CLASS, "readFile"),
    (BRIDGE_CLASS, "<init>"),
]
DEX_EXTRA_STRINGS = ["Landroid/webkit/JavascriptInterface;",
                     "https://evil.example/steal", "secret.db"]

# A hardened variant: JS on, but no bridge and no universal file access.
HARDENED_DEX_METHODS = [
    ("Landroid/webkit/WebSettings;", "setJavaScriptEnabled"),
    ("Landroid/webkit/WebSettings;", "setAllowFileAccess"),
    ("Landroid/webkit/WebView;", "loadUrl"),
]


def find(name):
    for c in COMPONENTS:
        if c["name"] == name or c["name"].lstrip(".") == name.rsplit(".", 1)[-1]:
            return c
    return None


def find_by_authority(authority):
    for c in COMPONENTS:
        if c["kind"] == "provider" and authority in c.get("authorities", []):
            return c
    return None

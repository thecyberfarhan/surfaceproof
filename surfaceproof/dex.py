"""A thin reader for Dalvik executable (DEX) files, enough to see which APIs
the app's code references.

WebView risk does not live in the manifest; it lives in the code: whether
``setJavaScriptEnabled(true)`` was called, whether a JavaScript bridge was added
with ``addJavascriptInterface``, whether file access was widened with
``setAllowUniversalAccessFromFileURLs``, and whether any method carries the
``@JavascriptInterface`` annotation that makes it reachable from page script. A
DEX keeps every method and type it references in flat tables, so without running
the app we can read those tables and see which of these APIs the code links
against.

This is a reference scan -- the same class of signal MobSF and apkleaks use. It
shows that an API is linked, not that a given code path runs with attacker input;
that is what the device confirm step is for, and the tool is careful never to
call a bare reference a confirmed bug. The reader parses the string pool and, so
a finding can name the class, reconstructs method references
(``Lcom/app/WebView;->addJavascriptInterface``) from the type and method tables.
"""
import struct

DEX_MAGIC = b"dex\n"
JS_INTERFACE_ANNOTATION = "Landroid/webkit/JavascriptInterface;"

# Method names and type descriptors that signal WebView attack surface.
WEBVIEW_METHODS = {
    "addJavascriptInterface": "a JavaScript-to-native bridge is registered",
    "setJavaScriptEnabled": "JavaScript is enabled in a WebView",
    "setAllowFileAccess": "file access is configured on a WebView",
    "setAllowUniversalAccessFromFileURLs": "a file:// page may read any origin",
    "setAllowFileAccessFromFileURLs": "a file:// page may read other file URLs",
    "setJavaScriptCanOpenWindowsAutomatically": "page script may open windows",
    "loadUrl": "a WebView loads a URL",
    "loadDataWithBaseURL": "a WebView loads data with a base URL",
}


class DexError(ValueError):
    """The bytes are not a DEX this reader understands."""


def _uleb128(buf, p):
    result, shift = 0, 0
    while True:
        b = buf[p]
        p += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, p


def _read_string(buf, off):
    _nchars, p = _uleb128(buf, off)
    end = buf.index(b"\x00", p)
    return buf[p:end].decode("utf-8", "replace")


class Dex:
    """Parsed string, type and method tables of one DEX file."""

    def __init__(self, strings, type_descriptors, methods):
        self.strings = strings                      # list[str]
        self.type_descriptors = type_descriptors    # list[str]
        self.methods = methods                      # list[(class_descriptor, name)]

    def has_string(self, s):
        return s in self._string_set

    @property
    def _string_set(self):
        cached = getattr(self, "_sset", None)
        if cached is None:
            cached = self._sset = set(self.strings)
        return cached

    def method_refs(self):
        """'Lsome/Class;->methodName' for every method reference in the file."""
        return [f"{cls}->{name}" for cls, name in self.methods]


def parse(buf):
    if len(buf) < 112 or buf[:4] != DEX_MAGIC:
        raise DexError("not a DEX file (bad magic)")
    (string_ids_size, string_ids_off) = struct.unpack_from("<II", buf, 56)
    (type_ids_size, type_ids_off) = struct.unpack_from("<II", buf, 64)
    (method_ids_size, method_ids_off) = struct.unpack_from("<II", buf, 88)

    strings = []
    for i in range(string_ids_size):
        off = struct.unpack_from("<I", buf, string_ids_off + 4 * i)[0]
        strings.append(_read_string(buf, off))

    type_descriptors = []
    for i in range(type_ids_size):
        idx = struct.unpack_from("<I", buf, type_ids_off + 4 * i)[0]
        type_descriptors.append(strings[idx] if idx < len(strings) else "")

    methods = []
    for i in range(method_ids_size):
        class_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", buf, method_ids_off + 8 * i)
        cls = type_descriptors[class_idx] if class_idx < len(type_descriptors) else ""
        name = strings[name_idx] if name_idx < len(strings) else ""
        methods.append((cls, name))
    return Dex(strings, type_descriptors, methods)


def parse_all(dex_blobs):
    """Parse several classesN.dex blobs and merge their tables into one Dex."""
    strings, types, methods = [], [], []
    for blob in dex_blobs:
        try:
            d = parse(blob)
        except DexError:
            continue
        strings += d.strings
        types += d.type_descriptors
        methods += d.methods
    return Dex(strings, types, methods)

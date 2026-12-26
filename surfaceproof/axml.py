"""A small reader for Android's binary XML (AXML), used for AndroidManifest.xml.

An APK does not ship its manifest as text; aapt compiles it to a binary chunk
format (a string pool followed by a stream of start/end-element nodes). To know
what a component declares -- is it exported, what intent filters guard it, what
permission it demands -- we have to read that format directly. This parser turns
the compiled manifest back into a tiny tree of elements and attributes; nothing
here talks to a device.

Only the parts a manifest uses are handled: the string pool (both the UTF-8 and
UTF-16 layouts aapt emits), the optional resource-map chunk, and the element and
namespace nodes. Attribute names are read from the string pool when aapt kept
them; when it blanked them (some toolchains do, leaving only the resource id),
the resource id is mapped back through a small table of the public `android:`
attributes this tool cares about. Values are decoded for the few types a
manifest carries: strings, integers and booleans.
"""
import struct

# Chunk types in the AXML stream.
RES_STRING_POOL = 0x0001
RES_XML_RESOURCE_MAP = 0x0180
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104

# Res_value typed-data types we decode.
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

UTF8_FLAG = 1 << 8

# A few stable public `android:` attribute resource ids, for the case where aapt
# blanked the attribute name and left only the id. Names are the primary path;
# this is only a fallback so real-world manifests that drop names still read.
RES_ID_TO_NAME = {
    0x01010003: "name",
    0x01010006: "permission",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x0101001e: "readPermission",
    0x0101001f: "writePermission",
    0x01010020: "grantUriPermissions",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002a: "path",
    0x0101002b: "pathPrefix",
    0x0101002c: "pathPattern",
    0x010103d6: "autoVerify",
    0x0101054a: "mimeType",
}

ANDROID_NS = "http://schemas.android.com/apk/res/android"


class AxmlError(ValueError):
    """The bytes are not a manifest this reader understands."""


class Element:
    """One XML element: its tag, attributes (plain names) and child elements."""

    __slots__ = ("tag", "attrs", "children")

    def __init__(self, tag):
        self.tag = tag
        self.attrs = {}        # local attribute name -> decoded value (str)
        self.children = []

    def get(self, name, default=None):
        return self.attrs.get(name, default)

    def findall(self, tag):
        return [c for c in self.children if c.tag == tag]

    def iter(self):
        yield self
        for c in self.children:
            yield from c.iter()

    def __repr__(self):
        return f"<{self.tag} {self.attrs}>"


def _read_string_pool(buf, off):
    """Decode a RES_STRING_POOL chunk at `off`; return (list_of_str, end_off)."""
    _type, header_size, size = struct.unpack_from("<HHI", buf, off)
    count, _style_count, flags, strings_start = struct.unpack_from("<IIII", buf, off + 8)
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets = struct.unpack_from("<%dI" % count, buf, off + header_size)
    data = off + strings_start
    out = []
    for o in offsets:
        out.append(_decode_string(buf, data + o, is_utf8))
    return out, off + size


def _decode_len_utf16(buf, p):
    """UTF-16 pool length: one u16, or two when the high bit of the first is set."""
    v = struct.unpack_from("<H", buf, p)[0]
    p += 2
    if v & 0x8000:
        v2 = struct.unpack_from("<H", buf, p)[0]
        p += 2
        v = ((v & 0x7FFF) << 16) | v2
    return v, p


def _decode_len_utf8(buf, p):
    """UTF-8 pool length: one byte, or two when the high bit of the first is set."""
    v = buf[p]
    p += 1
    if v & 0x80:
        v = ((v & 0x7F) << 8) | buf[p]
        p += 1
    return v, p


def _decode_string(buf, p, is_utf8):
    if is_utf8:
        _nchars, p = _decode_len_utf8(buf, p)   # character count (unused)
        nbytes, p = _decode_len_utf8(buf, p)
        return buf[p:p + nbytes].decode("utf-8", "replace")
    nchars, p = _decode_len_utf16(buf, p)
    return buf[p:p + nchars * 2].decode("utf-16-le", "replace")


def _decode_value(strings, data_type, data, raw_ref):
    """A Res_value -> a Python string for the manifest's purposes."""
    if raw_ref != 0xFFFFFFFF and raw_ref < len(strings):
        return strings[raw_ref]
    if data_type == TYPE_INT_BOOLEAN:
        return "true" if data else "false"
    if data_type in (TYPE_INT_DEC, TYPE_INT_HEX):
        return str(data)
    return str(data)


def parse(buf):
    """Parse a binary AndroidManifest.xml; return the root Element.

    Raises AxmlError if the bytes are not AXML or the structure is malformed in a
    way that would make the result untrustworthy.
    """
    if len(buf) < 8:
        raise AxmlError("file too short to be AXML")
    magic = struct.unpack_from("<H", buf, 0)[0]
    if magic != 0x0003:
        raise AxmlError("not a binary XML chunk (bad magic)")
    _ftype, header_size, total = struct.unpack_from("<HHI", buf, 0)
    if total > len(buf):
        total = len(buf)

    strings, resource_ids = [], []
    off = header_size
    # The string pool and (optional) resource map come before the node stream.
    while off + 8 <= total:
        ctype, chdr, csize = struct.unpack_from("<HHI", buf, off)
        if csize <= 0 or off + csize > total:
            break
        if ctype == RES_STRING_POOL:
            strings, _ = _read_string_pool(buf, off)
        elif ctype == RES_XML_RESOURCE_MAP:
            n = (csize - chdr) // 4
            resource_ids = list(struct.unpack_from("<%dI" % n, buf, off + chdr))
        else:
            break
        off += csize

    def name_for(name_ref):
        s = strings[name_ref] if 0 <= name_ref < len(strings) else ""
        if s:
            return s
        if 0 <= name_ref < len(resource_ids):
            return RES_ID_TO_NAME.get(resource_ids[name_ref], "")
        return ""

    root, stack = None, []
    while off + 8 <= total:
        ctype, chdr, csize = struct.unpack_from("<HHI", buf, off)
        if csize <= 0 or off + csize > total:
            break
        if ctype == RES_XML_START_ELEMENT:
            el = _read_start_element(buf, off, chdr, strings, name_for)
            if stack:
                stack[-1].children.append(el)
            else:
                root = el
            stack.append(el)
        elif ctype == RES_XML_END_ELEMENT:
            if stack:
                stack.pop()
        off += csize
    if root is None:
        raise AxmlError("no elements found in manifest")
    return root


def _read_start_element(buf, off, chdr, strings, name_for):
    body = off + chdr
    _ns, name_ref = struct.unpack_from("<iI", buf, body)
    attr_start, _attr_size, attr_count = struct.unpack_from("<HHH", buf, body + 8)
    el = Element(name_for(name_ref))
    ap = body + attr_start
    for _ in range(attr_count):
        a_ns, a_name, a_raw = struct.unpack_from("<iiI", buf, ap)
        _vsize, _res0, a_type, a_data = struct.unpack_from("<HBBI", buf, ap + 12)
        local = name_for(a_name)
        if local:
            el.attrs[local] = _decode_value(strings, a_type, a_data, a_raw)
        ap += 20
    return el

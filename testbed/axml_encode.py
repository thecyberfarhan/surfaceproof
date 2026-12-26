"""Encode a small XML tree into Android's binary XML (AXML) format.

This is a *test fixture generator*, not part of the shipped tool: it lets the
testbed write a real binary AndroidManifest.xml so the parser in
``surfaceproof.axml`` is exercised against genuine AXML bytes rather than a stub.
It emits the UTF-8 string-pool layout with attribute names kept, which is the
layout the parser's primary (name-based) path reads.

Build a tree with :class:`Node` and call :func:`encode`.
"""
import struct

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_BOOLEAN = 0x12
UTF8_FLAG = 1 << 8
ANDROID_NS = "http://schemas.android.com/apk/res/android"


class Node:
    def __init__(self, tag, attrs=None, children=None):
        self.tag = tag
        # attrs: list of (name, value); value is str / bool / int
        self.attrs = list(attrs or [])
        self.children = list(children or [])


class _Pool:
    def __init__(self):
        self._index = {}
        self.items = []

    def ref(self, s):
        if s is None:
            return 0xFFFFFFFF
        if s not in self._index:
            self._index[s] = len(self.items)
            self.items.append(s)
        return self._index[s]

    def to_bytes(self):
        offsets, data = [], bytearray()
        for s in self.items:
            offsets.append(len(data))
            data += _utf8_string(s)
        while len(data) % 4:
            data.append(0)
        header_size = 28
        strings_start = header_size + 4 * len(self.items)
        size = strings_start + len(data)
        out = bytearray()
        out += struct.pack("<HHI", 0x0001, header_size, size)
        out += struct.pack("<IIII", len(self.items), 0, UTF8_FLAG, strings_start)
        out += struct.pack("<I", 0)  # stylesStart
        for o in offsets:
            out += struct.pack("<I", o)
        out += data
        return bytes(out)


def _enc_len_utf8(n):
    if n > 0x7F:
        return bytes([(n >> 8) | 0x80, n & 0xFF])
    return bytes([n])


def _utf8_string(s):
    raw = s.encode("utf-8")
    return _enc_len_utf8(len(s)) + _enc_len_utf8(len(raw)) + raw + b"\x00"


def _node_header(ctype, body):
    # ResChunk_header(8) + ResXMLTree_node(lineNumber, comment) = headerSize 16
    header_size = 16
    size = header_size + len(body)
    head = struct.pack("<HHI", ctype, header_size, size)
    head += struct.pack("<iI", 1, 0xFFFFFFFF)  # lineNumber, comment=-1
    return head + body


def _attr_bytes(pool, name, value):
    ns_ref = pool.ref(ANDROID_NS)
    name_ref = pool.ref(name)
    if isinstance(value, bool):
        data_type, data, raw = TYPE_INT_BOOLEAN, (0xFFFFFFFF if value else 0), 0xFFFFFFFF
    elif isinstance(value, int):
        data_type, data, raw = TYPE_INT_DEC, value & 0xFFFFFFFF, 0xFFFFFFFF
    else:
        ref = pool.ref(str(value))
        data_type, data, raw = TYPE_STRING, ref, ref
    out = struct.pack("<iiI", ns_ref, name_ref, raw)
    out += struct.pack("<HBBI", 8, 0, data_type, data)
    return out


def _element_bytes(pool, node):
    out = bytearray()
    attr_bodies = b"".join(_attr_bytes(pool, n, v) for n, v in node.attrs)
    body = struct.pack("<II", 0xFFFFFFFF, pool.ref(node.tag))      # ns, name
    body += struct.pack("<HHH", 20, 20, len(node.attrs))          # attrStart, attrSize, count
    body += struct.pack("<HHH", 0, 0, 0)                          # id/class/style index
    body += attr_bodies
    out += _node_header(0x0102, body)
    for child in node.children:
        out += _element_bytes(pool, child)
    end = struct.pack("<II", 0xFFFFFFFF, pool.ref(node.tag))
    out += _node_header(0x0103, end)
    return bytes(out)


def encode(root):
    """Encode a :class:`Node` tree to binary AXML bytes."""
    pool = _Pool()
    pool.ref("android")
    pool.ref(ANDROID_NS)
    nodes = bytearray()
    ns_body = struct.pack("<iI", pool.ref("android"), pool.ref(ANDROID_NS))
    nodes += _node_header(0x0100, ns_body)      # start namespace
    nodes += _element_bytes(pool, root)
    nodes += _node_header(0x0101, ns_body)      # end namespace

    pool_bytes = pool.to_bytes()
    total = 8 + len(pool_bytes) + len(nodes)
    out = bytearray()
    out += struct.pack("<HHI", 0x0003, 8, total)
    out += pool_bytes
    out += nodes
    return bytes(out)

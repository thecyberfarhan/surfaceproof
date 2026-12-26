"""Emit a minimal DEX file with chosen string, type and method tables.

A test fixture generator, not part of the shipped tool. It produces a real DEX
header plus the string_ids / type_ids / method_ids tables (with a correct Adler-32
checksum and SHA-1 signature) so that ``surfaceproof.dex`` is exercised against a
genuine DEX layout -- string-pool decode and method-reference reconstruction --
rather than a hand-fed object. The proto table is left empty (the reader does not
use it), so the result is a reading fixture, not a loadable executable.
"""
import hashlib
import struct
import zlib

DEX_HEADER = b"dex\n035\x00"


def _uleb128(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _string_data(s):
    raw = s.encode("utf-8")
    return _uleb128(len(s)) + raw + b"\x00"


def emit(methods, extra_strings=()):
    """Build DEX bytes.

    methods: iterable of (class_descriptor, method_name), e.g.
             ("Lcom/app/web/Bridge;", "addJavascriptInterface").
    extra_strings: further strings to place in the pool (annotation types, URLs).
    """
    methods = list(methods)
    classes = {c for c, _ in methods}
    names = {n for _, n in methods}
    all_strings = sorted(set(classes) | names | set(extra_strings))
    sidx = {s: i for i, s in enumerate(all_strings)}

    types = sorted(classes, key=lambda c: sidx[c])
    tidx = {t: i for i, t in enumerate(types)}

    n_strings, n_types, n_methods = len(all_strings), len(types), len(methods)
    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * n_strings
    method_ids_off = type_ids_off + 4 * n_types
    data_off = method_ids_off + 8 * n_methods

    data = bytearray()
    string_data_offs = []
    for s in all_strings:
        string_data_offs.append(data_off + len(data))
        data += _string_data(s)

    body = bytearray()
    for o in string_data_offs:
        body += struct.pack("<I", o)
    for t in types:
        body += struct.pack("<I", sidx[t])
    for cls, name in methods:
        body += struct.pack("<HHI", tidx[cls], 0, sidx[name])
    body += data

    file_size = header_size + len(body)
    header = bytearray(header_size)
    header[0:8] = DEX_HEADER
    struct.pack_into("<I", header, 32, file_size)
    struct.pack_into("<I", header, 36, header_size)
    struct.pack_into("<I", header, 40, 0x12345678)       # endian tag
    struct.pack_into("<II", header, 52, 0, 0)            # map_off (unused here)
    struct.pack_into("<II", header, 56, n_strings, string_ids_off)
    struct.pack_into("<II", header, 64, n_types, type_ids_off)
    struct.pack_into("<II", header, 72, 0, 0)            # proto_ids
    struct.pack_into("<II", header, 80, 0, 0)            # field_ids
    struct.pack_into("<II", header, 88, n_methods, method_ids_off)
    struct.pack_into("<II", header, 96, 0, 0)            # class_defs
    struct.pack_into("<II", header, 104, len(data), data_off)

    blob = bytes(header) + bytes(body)
    blob = _sign(blob)
    return blob


def _sign(blob):
    b = bytearray(blob)
    sig = hashlib.sha1(b[32:]).digest()       # signature covers everything after it
    b[12:32] = sig
    checksum = zlib.adler32(b[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", b, 8, checksum)
    return bytes(b)

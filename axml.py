#!/usr/bin/env python3
"""
axml.py - Dependency-free Android binary XML (AXML) decoder.

Parses the compiled AndroidManifest.xml format (magic 0x00080003) that ships
inside every APK, without apktool, aapt or any third-party library. Pure stdlib.

Only the read path needed for manifest analysis is implemented:
string pool, resource map, start/end element and their attributes.

Reference: AOSP ResourceTypes.h (ResChunk_header, ResStringPool_header,
ResXMLTree_node, ResXMLTree_attrExt, Res_value).
"""
import struct

_MAGIC = 0x00080003
_RES_STRING_POOL = 0x0001
_RES_XML_RESOURCE_MAP = 0x0180
_RES_XML_START_ELEMENT = 0x0102
_RES_XML_END_ELEMENT = 0x0103
_UTF8_FLAG = 0x0100

# Res_value data types we care about.
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_BOOL = 0x12

# Well-known android:* attribute resource IDs. In a compiled manifest the
# attribute *name* string is empty for framework attributes; the real identity
# is the resource id found via the resource-map chunk. This table maps the
# ones relevant to attack-surface analysis.
ANDROID_ATTRS = {
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x0101000e: "enabled",
    0x01010010: "exported",
    0x0101001d: "label",
    0x0101001f: "grantUriPermissions",
    0x01010024: "process",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002a: "path",
    0x0101002b: "pathPrefix",
    0x0101002c: "pathPattern",
    0x01010202: "targetActivity",
    0x010104ee: "autoVerify",
    0x0101052c: "pathSuffix",
    0x010105ce: "pathAdvancedPattern",
    0x01010025: "authorities",
    0x0101054c: "mimeGroup",
}

ANDROID_NS = "http://schemas.android.com/apk/res/android"


class AXMLError(Exception):
    pass


def _u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


class _StringPool:
    def __init__(self, buf, off):
        chunk_size = _u32(buf, off + 4)
        count = _u32(buf, off + 8)
        flags = _u32(buf, off + 16)
        strings_start = _u32(buf, off + 20)
        self.utf8 = bool(flags & _UTF8_FLAG)
        self.strings = []
        offsets_at = off + 28
        data_at = off + strings_start
        for i in range(count):
            rel = _u32(buf, offsets_at + i * 4)
            self.strings.append(self._decode_at(buf, data_at + rel))
        self.end = off + chunk_size

    def _decode_at(self, buf, p):
        try:
            if self.utf8:
                # char length (may be 2 bytes), then byte length (may be 2 bytes)
                n = buf[p]
                p += 1
                if n & 0x80:
                    p += 1
                blen = buf[p]
                p += 1
                if blen & 0x80:
                    blen = ((blen & 0x7F) << 8) | buf[p]
                    p += 1
                return buf[p:p + blen].decode("utf-8", "replace")
            n = _u16(buf, p)
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | _u16(buf, p)
                p += 2
            return buf[p:p + n * 2].decode("utf-16-le", "replace")
        except Exception:
            return ""

    def get(self, idx):
        if idx == 0xFFFFFFFF or idx < 0 or idx >= len(self.strings):
            return None
        return self.strings[idx]


class Element:
    __slots__ = ("name", "attrs", "children", "parent")

    def __init__(self, name, attrs, parent):
        self.name = name
        self.attrs = attrs            # dict: local-name -> value (last wins)
        self.children = []
        self.parent = parent

    def get(self, key, default=None):
        return self.attrs.get(key, default)

    def iter(self, name):
        for c in self.children:
            if c.name == name:
                yield c

    def findall(self, name):
        return [c for c in self.children if c.name == name]


def parse(buf):
    """Decode binary AXML bytes into a tree of Element. Returns the root."""
    if len(buf) < 8 or _u32(buf, 0) != _MAGIC:
        raise AXMLError("not a binary AndroidManifest.xml (bad magic)")
    if _u16(buf, 8) != _RES_STRING_POOL:
        raise AXMLError("expected string pool as first chunk")

    pool = _StringPool(buf, 8)
    off = pool.end
    resmap = []

    if off + 8 <= len(buf) and _u16(buf, off) == _RES_XML_RESOURCE_MAP:
        size = _u32(buf, off + 4)
        for i in range((size - 8) // 4):
            resmap.append(_u32(buf, off + 8 + i * 4))
        off += size

    def attr_name(idx):
        s = pool.get(idx)
        if s:
            return s
        if 0 <= idx < len(resmap):
            rid = resmap[idx]
            return ANDROID_ATTRS.get(rid, "res_0x%08x" % rid)
        return "unknown"

    def attr_value(buf, ao):
        raw = _u32(buf, ao + 8)
        v = pool.get(raw)
        if v is not None:
            return v
        dtype = buf[ao + 15]
        data = _u32(buf, ao + 16)
        if dtype == _TYPE_BOOL:
            return "true" if data == 0xFFFFFFFF else "false"
        if dtype == _TYPE_INT_DEC:
            return str(struct.unpack("<i", struct.pack("<I", data))[0])
        if dtype == _TYPE_INT_HEX:
            return "0x%x" % data
        if dtype == _TYPE_STRING:
            return pool.get(data)
        return "@0x%08x" % data

    root = Element("~root", {}, None)
    cur = root
    n = len(buf)

    while off + 8 <= n:
        ctype = _u16(buf, off)
        csize = _u32(buf, off + 4)
        if csize < 8 or off + csize > n + 4:
            break
        if ctype == _RES_XML_START_ELEMENT:
            name = pool.get(_u32(buf, off + 20)) or "?"
            attr_start = _u16(buf, off + 24)
            attr_count = _u16(buf, off + 28)
            attrs = {}
            ao = off + 16 + attr_start
            for _ in range(attr_count):
                nm = attr_name(_u32(buf, ao + 4))
                attrs[nm] = attr_value(buf, ao)
                ao += 20
            el = Element(name, attrs, cur)
            cur.children.append(el)
            cur = el
        elif ctype == _RES_XML_END_ELEMENT:
            if cur.parent is not None:
                cur = cur.parent
        off += csize

    # The real document root is the single child of our synthetic ~root.
    tops = [c for c in root.children]
    return tops[0] if len(tops) == 1 else root

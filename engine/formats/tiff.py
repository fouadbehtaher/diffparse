"""Structural view of a TIFF: header + first IFD entries."""
import struct

TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}


class TiffError(ValueError):
    pass


class Tiff:
    def __init__(self, data):
        self.data = bytearray(data)
        if len(data) < 8:
            raise TiffError("short")
        if data[:2] == b"II":
            self.e = "<"
        elif data[:2] == b"MM":
            self.e = ">"
        else:
            raise TiffError("bad endian mark")
        magic, self.ifd_off = struct.unpack_from(self.e + "HI", data, 2)
        if magic != 42:
            raise TiffError("bad magic")
        if self.ifd_off + 2 > len(data):
            raise TiffError("ifd out of file")
        self.count_off = self.ifd_off
        self.count = struct.unpack_from(self.e + "H", data, self.ifd_off)[0]
        if self.count > 4096 or self.ifd_off + 2 + 12 * self.count > len(data):
            raise TiffError("ifd truncated")
        self.entries = []
        for i in range(self.count):
            off = self.ifd_off + 2 + 12 * i
            tag, typ, cnt = struct.unpack_from(self.e + "HHI", data, off)
            self.entries.append(dict(off=off, tag=tag, type=typ, count=cnt,
                                     value_off=off + 8))
        self.next_off = self.ifd_off + 2 + 12 * self.count

    def get(self, tag):
        for e in self.entries:
            if e["tag"] == tag:
                return e
        return None

    def value(self, ent):
        size = TYPES.get(ent["type"], 1) * ent["count"]
        o = ent["value_off"]
        if size <= 4:
            raw = bytes(self.data[o:o + size])
        else:
            ptr = struct.unpack_from(self.e + "I", self.data, o)[0]
            raw = bytes(self.data[ptr:ptr + size])
        if ent["type"] == 3 and len(raw) >= 2:
            return struct.unpack_from(self.e + "H", raw, 0)[0]
        if ent["type"] == 4 and len(raw) >= 4:
            return struct.unpack_from(self.e + "I", raw, 0)[0]
        return None

    def set_value(self, ent, v):
        if ent["type"] == 3:
            struct.pack_into(self.e + "H", self.data, ent["value_off"], v & 0xFFFF)
        elif ent["type"] == 4:
            struct.pack_into(self.e + "I", self.data, ent["value_off"], v & 0xFFFFFFFF)
        else:
            raise TiffError("value type %d not settable" % ent["type"])

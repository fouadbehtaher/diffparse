"""Structural view of a PNG: IHDR fields and the chunk list."""
import struct

SIG = b"\x89PNG\r\n\x1a\n"


class PngError(ValueError):
    pass


class Png:
    def __init__(self, data):
        self.data = bytearray(data)
        if data[:8] != SIG:
            raise PngError("bad signature")
        self.chunks = []
        p = 8
        while p + 12 <= len(data):
            ln = struct.unpack_from(">I", data, p)[0]
            typ = bytes(data[p + 4:p + 8])
            if p + 12 + ln > len(data):
                break
            self.chunks.append(dict(off=p, len=ln, type=typ, data_off=p + 8, crc_off=p + 8 + ln))
            p += 12 + ln
            if typ == b"IEND":
                break
        if not self.chunks or self.chunks[0]["type"] != b"IHDR" or self.chunks[0]["len"] != 13:
            raise PngError("no IHDR")
        ih = self.chunks[0]
        (self.width, self.height, self.depth, self.color,
         self.compression, self.filter, self.interlace) = struct.unpack_from(">IIBBBBB", data, ih["data_off"])
        self.ihdr = ih

    def set_u32(self, off, v):
        struct.pack_into(">I", self.data, off, v & 0xFFFFFFFF)

    def set_byte(self, off, v):
        self.data[off] = v & 0xFF

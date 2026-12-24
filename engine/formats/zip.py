"""Structural view of a zip archive: EOCD, central directory, local headers."""
import struct

SIG_EOCD = b"PK\x05\x06"
SIG_CD = b"PK\x01\x02"
SIG_LOCAL = b"PK\x03\x04"


class ZipError(ValueError):
    pass


def find_eocd(data):
    lo = max(0, len(data) - 65557)
    for i in range(len(data) - 22, lo - 1, -1):
        if data[i:i + 4] == SIG_EOCD:
            return i
    return -1


class Zip:
    def __init__(self, data):
        self.data = bytearray(data)
        e = find_eocd(data)
        if e < 0:
            raise ZipError("no eocd")
        self.eocd = e
        (self.disk, self.cd_disk, self.n_disk, self.n_total,
         self.cd_size, self.cd_off, self.comment_len) = struct.unpack_from("<HHHHIIH", data, e + 4)
        if self.cd_off >= len(data):
            raise ZipError("cd offset out of file")
        self.entries = []
        p = self.cd_off
        for _ in range(min(self.n_total, 4096)):
            if data[p:p + 4] != SIG_CD or p + 46 > len(data):
                break
            (_vm, _vn, flags, method, _mt, _md, crc, csize, usize, nlen, elen, clen,
             _disk, _iattr, _eattr, lho) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, p + 4)
            name = bytes(data[p + 46:p + 46 + nlen])
            self.entries.append(dict(off=p, name=name, nlen=nlen, elen=elen, clen=clen,
                                     crc=crc, csize=csize, usize=usize, method=method,
                                     flags=flags, lho=lho, data_off=p + 46 + nlen + elen + clen))
            p += 46 + nlen + elen + clen
        if not self.entries:
            raise ZipError("no central entries")

    def set_u32(self, off, value):
        struct.pack_into("<I", self.data, off, value & 0xFFFFFFFF)

    def set_u16(self, off, value):
        struct.pack_into("<H", self.data, off, value & 0xFFFF)

    def local(self, ent):
        o = ent["lho"]
        if o + 30 > len(self.data) or self.data[o:o + 4] != SIG_LOCAL:
            return None
        nlen, elen = struct.unpack_from("<HH", self.data, o + 26)
        return dict(off=o, nlen=nlen, elen=elen, data_off=o + 30 + nlen + elen)

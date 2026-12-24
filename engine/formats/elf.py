"""Structural view of an ELF file: header fields, section and program headers."""
import struct


class ElfError(ValueError):
    pass


class Elf:
    def __init__(self, data):
        self.data = bytearray(data)
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ElfError("not elf")
        self.cls = data[4]           # 1 = 32-bit, 2 = 64-bit
        self.e = "<" if data[5] == 1 else ">"
        if self.cls == 2:
            (self.e_phoff, self.e_shoff) = struct.unpack_from(self.e + "QQ", data, 32)
            (self.e_ehsize, self.e_phentsize, self.e_phnum,
             self.e_shentsize, self.e_shnum, self.e_shstrndx) = struct.unpack_from(self.e + "HHHHHH", data, 52)
            self.hdr = dict(phoff=32, shoff=40, phentsize=54, phnum=56,
                            shentsize=58, shnum=60, shstrndx=62)
            self.shsz, self.phsz = 64, 56
        elif self.cls == 1:
            (self.e_phoff, self.e_shoff) = struct.unpack_from(self.e + "II", data, 28)
            (self.e_ehsize, self.e_phentsize, self.e_phnum,
             self.e_shentsize, self.e_shnum, self.e_shstrndx) = struct.unpack_from(self.e + "HHHHHH", data, 40)
            self.hdr = dict(phoff=28, shoff=32, phentsize=42, phnum=44,
                            shentsize=46, shnum=48, shstrndx=50)
            self.shsz, self.phsz = 40, 32
        else:
            raise ElfError("bad class")
        if self.e_shnum == 0 or self.e_shoff + self.e_shnum * self.shsz > len(data):
            raise ElfError("section headers out of file")
        self.sections = []
        for i in range(min(self.e_shnum, 8192)):
            o = self.e_shoff + i * self.shsz
            if self.cls == 2:
                name, typ, flags, _addr, off, size = struct.unpack_from(self.e + "IIQQQQ", data, o)
            else:
                name, typ, flags, _addr, off, size = struct.unpack_from(self.e + "IIIIII", data, o)
            self.sections.append(dict(i=i, off_hdr=o, name_off=o, type_off=o + 4,
                                      flags_off=o + 8, size_off=o + 32 if self.cls == 2 else o + 20,
                                      data_off=o + 24 if self.cls == 2 else o + 16,
                                      entsize_off=o + 56 if self.cls == 2 else o + 36,
                                      name=name, type=typ, flags=flags, off=off, size=size))
        self.phdrs = []
        if self.e_phoff and self.e_phnum and self.e_phoff + self.e_phnum * self.phsz <= len(data):
            for i in range(min(self.e_phnum, 512)):
                o = self.e_phoff + i * self.phsz
                if self.cls == 2:
                    typ, _fl, off, _va, _pa, filesz = struct.unpack_from(self.e + "IIQQQQ", data, o)
                else:
                    typ, off, _va, _pa, filesz = struct.unpack_from(self.e + "IIIII", data, o)
                self.phdrs.append(dict(i=i, off_hdr=o, type_off=o, off_off=o + 8 if self.cls == 2 else o + 4,
                                       filesz_off=o + 32 if self.cls == 2 else o + 16,
                                       type=typ, off=off, filesz=filesz))

    def set_u16(self, off, v):
        struct.pack_into(self.e + "H", self.data, off, v & 0xFFFF)

    def set_u32(self, off, v):
        struct.pack_into(self.e + "I", self.data, off, v & 0xFFFFFFFF)

    def set_u64(self, off, v):
        struct.pack_into(self.e + "Q", self.data, off, v & 0xFFFFFFFFFFFFFFFF)

    def set_ptr(self, off, v):
        (self.set_u64 if self.cls == 2 else self.set_u32)(off, v)

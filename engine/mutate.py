"""Structural mutation rules, one registry per format family.

Every rule takes (bytes, rng) and returns new bytes, or None when the rule
does not apply to this input. Rules edit structure a parser actually reads
(offsets, sizes, counts, types, tags) instead of spraying random bytes, so
each mutant exercises a decision the two implementations can disagree about.
Adding a parser means choosing a family and a rule list, not writing code.
"""
import struct

from .formats.elf import Elf, ElfError
from .formats.tiff import Tiff, TiffError
from .formats.zip import Zip, ZipError


def _u32(data, off, v, e="<"):
    b = bytearray(data)
    if off + 4 <= len(b):
        struct.pack_into(e + "I", b, off, v & 0xFFFFFFFF)
    return bytes(b)


# --------------------------------------------------------------------- zip
def z_cd_declared_size(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    v = rng.choice([0, 1, ent["usize"] + 1, ent["usize"] - 1 if ent["usize"] else 7,
                    rng.below(1 << 31), 0xFFFFFFFF])
    return _u32(z.data, ent["off"] + 24, v)


def z_cd_declared_size_comp(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    v = rng.choice([0, ent["csize"] + 1, ent["csize"] - 1 if ent["csize"] else 3, 0xFFFFFFFF])
    return _u32(z.data, ent["off"] + 20, v)


def z_cd_crc(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    return _u32(z.data, ent["off"] + 16, ent["crc"] ^ rng.u32())


def z_local_size_mismatch(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    loc = z.local(ent)
    if not loc:
        return None
    b = bytearray(z.data)
    if rng.chance(1, 2):
        struct.pack_into("<I", b, loc["off"] + 22, (ent["usize"] + rng.between(1, 9)) & 0xFFFFFFFF)
    else:
        struct.pack_into("<I", b, loc["off"] + 18, (ent["csize"] + rng.between(1, 9)) & 0xFFFFFFFF)
    return bytes(b)


def z_zip64_marker(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    b = bytearray(z.data)
    struct.pack_into("<I", b, ent["off"] + 24, 0xFFFFFFFF)
    if rng.chance(1, 2):
        struct.pack_into("<I", b, ent["off"] + 20, 0xFFFFFFFF)
    return bytes(b)


def z_name_dotdot(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    name = bytes(ent["name"])
    if not name:
        return None
    new = b"../" + name if rng.chance(1, 2) else name.replace(b"/", b"//", 1)
    if len(new) > ent["nlen"]:
        return None
    b = bytearray(z.data)
    b[ent["off"] + 46:ent["off"] + 46 + len(new)] = new
    b[ent["off"] + 46 + len(new):ent["off"] + 46 + ent["nlen"]] = b"\x00" * (ent["nlen"] - len(new))
    return bytes(b)


def z_name_nul(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    if ent["nlen"] < 2:
        return None
    b = bytearray(z.data)
    b[ent["off"] + 46 + rng.below(ent["nlen"])] = 0
    return bytes(b)


def z_extra_len_overflow(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    b = bytearray(z.data)
    struct.pack_into("<H", b, ent["off"] + 30, min(0xFFFF, ent["elen"] + rng.between(1, 64)))
    return bytes(b)


def z_flag_data_descriptor(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    b = bytearray(z.data)
    struct.pack_into("<H", b, ent["off"] + 8, ent["flags"] ^ 0x0008)
    return bytes(b)


def z_eocd_count(data, rng):
    z = Zip(data)
    b = bytearray(z.data)
    v = rng.choice([0, z.n_total + 1, z.n_total - 1, 0xFFFF])
    struct.pack_into("<H", b, z.eocd + 10, v & 0xFFFF)
    if rng.chance(1, 2):
        struct.pack_into("<H", b, z.eocd + 8, v & 0xFFFF)
    return bytes(b)


def z_cd_offset_shift(data, rng):
    z = Zip(data)
    b = bytearray(z.data)
    struct.pack_into("<I", b, z.eocd + 16, (z.cd_off + rng.between(1, 16)) & 0xFFFFFFFF)
    return bytes(b)


def z_truncate_tail(data, rng):
    if len(data) < 64:
        return None
    cut = rng.between(8, min(len(data) - 1, 512))
    return data[:len(data) - cut]


def z_truncate_member(data, rng):
    z = Zip(data)
    ent = rng.choice(z.entries)
    loc = z.local(ent)
    if not loc or loc["data_off"] >= len(data):
        return None
    return data[:loc["data_off"] + rng.below(max(1, len(data) - loc["data_off"]))]


# -------------------------------------------------------------------- tiff
def t_ifd_offset_oob(data, rng):
    t = Tiff(data)
    b = bytearray(t.data)
    struct.pack_into(t.e + "I", b, 4, rng.choice([len(data) + 16, len(data) - 2, 0xFFFFFFF0]))
    return bytes(b)


def t_tag_count_delta(data, rng):
    t = Tiff(data)
    b = bytearray(t.data)
    struct.pack_into(t.e + "H", b, t.count_off, rng.choice([t.count + 1, max(0, t.count - 1), 0xFFFF]))
    return bytes(b)


def t_strip_offset_oob(data, rng):
    t = Tiff(data)
    ent = t.get(273)
    if not ent or ent["type"] != 4:
        return None
    t.set_value(ent, rng.choice([len(data) + 64, 0xFFFFFFF0, len(data) - 1, 0]))
    return bytes(t.data)


def t_strip_bytecount(data, rng):
    t = Tiff(data)
    ent = t.get(279)
    if not ent:
        return None
    cur = t.value(ent) or 0
    t.set_value(ent, rng.choice([0, 1, cur + 1, max(0, cur - 1), 0x7FFFFFFF]))
    return bytes(t.data)


def t_compression_switch(data, rng):
    t = Tiff(data)
    ent = t.get(259)
    if not ent:
        return None
    t.set_value(ent, rng.choice([1, 5, 8, 32946, 32773, 7, 34712]))
    return bytes(t.data)


def t_bits_per_sample(data, rng):
    t = Tiff(data)
    ent = t.get(258)
    if not ent:
        return None
    t.set_value(ent, rng.choice([1, 2, 4, 8, 16, 32, 64]))
    return bytes(t.data)


def t_dims(data, rng):
    t = Tiff(data)
    ent = t.get(256) if rng.chance(1, 2) else t.get(257)
    if not ent:
        return None
    cur = t.value(ent) or 1
    t.set_value(ent, rng.choice([0, 1, cur + 1, cur * 2, 0x7FFFFFFF]))
    return bytes(t.data)


def t_type_change(data, rng):
    t = Tiff(data)
    ent = rng.choice(t.entries)
    b = bytearray(t.data)
    struct.pack_into(t.e + "H", b, ent["off"] + 2, rng.choice([1, 2, 3, 4, 5, 6, 7, 8, 11, 12]))
    return bytes(b)


def t_duplicate_tag(data, rng):
    t = Tiff(data)
    if t.count < 2:
        return None
    src = t.entries[rng.below(t.count)]
    dst = t.entries[rng.below(t.count)]
    b = bytearray(t.data)
    b[dst["off"] + 2:dst["off"] + 4] = bytes(b[src["off"] + 2:src["off"] + 4])
    return bytes(b)


def t_next_ifd(data, rng):
    t = Tiff(data)
    b = bytearray(t.data)
    struct.pack_into(t.e + "I", b, t.next_off, rng.choice([t.ifd_off, len(data) + 8, len(data) // 2]))
    return bytes(b)


def t_truncate_payload(data, rng):
    if len(data) < 64:
        return None
    return data[:rng.between(8, len(data) - 1)]


# --------------------------------------------------------------------- elf
def e_sh_offset_oob(data, rng):
    e = Elf(data)
    sec = rng.choice(e.sections[1:] or e.sections)
    e.set_ptr(sec["data_off"], rng.choice([len(data) + 16, len(data) - 1, 0, 0xFFFFFFF0]))
    return bytes(e.data)


def e_sh_size_huge(data, rng):
    e = Elf(data)
    sec = rng.choice(e.sections[1:] or e.sections)
    e.set_ptr(sec["size_off"], rng.choice([0, 1, sec["size"] + 1, 0x7FFFFFFF, 1 << 40]))
    return bytes(e.data)


def e_sh_type_flip(data, rng):
    e = Elf(data)
    sec = rng.choice(e.sections[1:] or e.sections)
    e.set_u32(sec["type_off"], rng.choice([0, 1, 2, 3, 4, 6, 8, 9, 11, 0x6FFFFFF6]))
    return bytes(e.data)


def e_sh_entsize(data, rng):
    e = Elf(data)
    sec = rng.choice(e.sections[1:] or e.sections)
    e.set_ptr(sec["entsize_off"], rng.choice([0, 1, 7, 24, 1 << 20]))
    return bytes(e.data)


def e_shstrndx(data, rng):
    e = Elf(data)
    e.set_u16(e.hdr["shstrndx"], rng.choice([0, e.e_shnum, e.e_shnum + 3, 0xFFFF]))
    return bytes(e.data)


def e_shnum(data, rng):
    e = Elf(data)
    e.set_u16(e.hdr["shnum"], rng.choice([0, 1, e.e_shnum + 1, max(0, e.e_shnum - 1), 0xFFFF]))
    return bytes(e.data)


def e_phoff(data, rng):
    e = Elf(data)
    e.set_ptr(e.hdr["phoff"], rng.choice([0, len(data) + 8, e.e_phoff + 8, 0xFFFFFFF0]))
    return bytes(e.data)


def e_shentsize(data, rng):
    e = Elf(data)
    e.set_u16(e.hdr["shentsize"], rng.choice([0, 1, e.shsz + 1, max(0, e.shsz - 1), 0xFFFF]))
    return bytes(e.data)


def e_sh_offset_into_ehdr(data, rng):
    e = Elf(data)
    sec = rng.choice(e.sections[1:] or e.sections)
    e.set_ptr(sec["data_off"], rng.below(16))
    return bytes(e.data)


def e_truncate_tail(data, rng):
    if len(data) < 128:
        return None
    return data[:rng.between(64, len(data) - 1)]


RULES = {
    "zip": {
        "cd_declared_size": z_cd_declared_size,
        "cd_declared_size_comp": z_cd_declared_size_comp,
        "cd_crc": z_cd_crc,
        "local_size_mismatch": z_local_size_mismatch,
        "zip64_marker": z_zip64_marker,
        "name_dotdot": z_name_dotdot,
        "name_nul": z_name_nul,
        "extra_len_overflow": z_extra_len_overflow,
        "flag_data_descriptor": z_flag_data_descriptor,
        "eocd_count": z_eocd_count,
        "cd_offset_shift": z_cd_offset_shift,
        "truncate_tail": z_truncate_tail,
        "truncate_member": z_truncate_member,
    },
    "tiff": {
        "ifd_offset_oob": t_ifd_offset_oob,
        "tag_count_delta": t_tag_count_delta,
        "strip_offset_oob": t_strip_offset_oob,
        "strip_bytecount": t_strip_bytecount,
        "compression_switch": t_compression_switch,
        "bits_per_sample": t_bits_per_sample,
        "dims": t_dims,
        "type_change": t_type_change,
        "duplicate_tag": t_duplicate_tag,
        "next_ifd": t_next_ifd,
        "truncate_payload": t_truncate_payload,
    },
    "elf": {
        "sh_offset_oob": e_sh_offset_oob,
        "sh_size_huge": e_sh_size_huge,
        "sh_type_flip": e_sh_type_flip,
        "sh_entsize": e_sh_entsize,
        "shstrndx": e_shstrndx,
        "shnum": e_shnum,
        "phoff": e_phoff,
        "shentsize": e_shentsize,
        "sh_offset_into_ehdr": e_sh_offset_into_ehdr,
        "truncate_tail": e_truncate_tail,
    },
}

ERRORS = (ZipError, TiffError, ElfError, ValueError, struct.error, IndexError)


def mutate(data, family, rules, rng, max_ops=2):
    """Apply 1..max_ops rules. Returns (bytes, [rule names])."""
    ops = []
    for _ in range(max_ops):
        name = rng.choice(rules)
        fn = RULES[family][name]
        try:
            out = fn(data, rng)
        except ERRORS:
            continue
        if out is None or out == data:
            continue
        data = out
        ops.append(name)
    return data, ops


# --------------------------------------------------------------------- png
def p_ihdr_field(data, rng):
    from .formats.png import Png
    g = Png(data)
    field = rng.choice([0, 1, 2, 3, 6])
    base = g.ihdr["data_off"]
    if field == 0:
        g.set_u32(base, rng.choice([0, 1, g.width + 1, g.width * 3, 0x7FFFFFFF]))
    elif field == 1:
        g.set_u32(base + 4, rng.choice([0, 1, g.height + 1, g.height * 3, 0x7FFFFFFF]))
    elif field == 2:
        g.set_byte(base + 8, rng.choice([0, 1, 2, 3, 4, 8, 16, 32]))
    elif field == 3:
        g.set_byte(base + 9, rng.choice([0, 1, 2, 3, 4, 6, 7]))
    else:
        g.set_byte(base + 12, rng.choice([0, 1, 2, 0xFF]))
    return bytes(g.data)


def p_chunk_len_overflow(data, rng):
    from .formats.png import Png
    g = Png(data)
    ch = rng.choice(g.chunks)
    g.set_u32(ch["off"], rng.choice([0x7FFFFFFF, ch["len"] + 1, ch["len"] + 4096, 0xFFFFFFFF]))
    return bytes(g.data)


def p_crc_flip(data, rng):
    from .formats.png import Png
    g = Png(data)
    ch = rng.choice([c for c in g.chunks if c["type"] in (b"IDAT", b"IHDR", b"PLTE")] or g.chunks)
    off = ch["crc_off"]
    if off + 4 > len(data):
        return None
    g.set_u32(off, int.from_bytes(bytes(g.data[off:off + 4]), "big") ^ (1 << rng.below(32)))
    return bytes(g.data)


def p_truncate_idat(data, rng):
    from .formats.png import Png
    g = Png(data)
    idat = [c for c in g.chunks if c["type"] == b"IDAT"]
    if not idat:
        return None
    ch = idat[-1]
    cut = ch["data_off"] + rng.below(max(1, ch["len"]))
    return data[:cut]


def p_chunk_type_swap(data, rng):
    from .formats.png import Png
    g = Png(data)
    ch = rng.choice([c for c in g.chunks if c["type"] == b"IDAT"] or g.chunks)
    b = bytearray(g.data)
    b[ch["off"] + 4:ch["off"] + 8] = rng.choice([b"iTXt", b"IDAT", b"PLTE", b"IHDR", b"zzzz"])
    return bytes(b)


def p_duplicate_ihdr(data, rng):
    from .formats.png import Png
    g = Png(data)
    ih = g.ihdr
    chunk = bytes(g.data[ih["off"]:ih["off"] + 12 + ih["len"]])
    at = g.chunks[rng.below(len(g.chunks))]["off"]
    return bytes(g.data[:at]) + chunk + bytes(g.data[at:])


def p_drop_iend(data, rng):
    from .formats.png import Png
    g = Png(data)
    iend = [c for c in g.chunks if c["type"] == b"IEND"]
    if not iend:
        return None
    return data[:iend[0]["off"]]


def p_truncate_tail(data, rng):
    if len(data) < 64:
        return None
    return data[:rng.between(16, len(data) - 1)]


RULES["png"] = {
    "ihdr_field": p_ihdr_field,
    "chunk_len_overflow": p_chunk_len_overflow,
    "crc_flip": p_crc_flip,
    "truncate_idat": p_truncate_idat,
    "chunk_type_swap": p_chunk_type_swap,
    "duplicate_ihdr": p_duplicate_ihdr,
    "drop_iend": p_drop_iend,
    "truncate_tail": p_truncate_tail,
}

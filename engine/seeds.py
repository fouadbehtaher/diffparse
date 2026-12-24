"""Seed corpora. Deterministic: same bytes on every run and machine.

zip  : small archives written by CPython's zipfile (deflate and stored).
tiff : minimal uncompressed little-endian TIFFs written by hand here.
elf  : tiny objects/executables compiled locally with the recorded command,
       plus a copy of a system shared library, so the corpus is real input.
"""
import io
import os
import shutil
import struct
import subprocess
import warnings
import zipfile


def zip_seeds(outdir):
    warnings.filterwarnings("ignore", message="Duplicate name")
    os.makedirs(outdir, exist_ok=True)
    made = []

    def save(name, fn):
        p = os.path.join(outdir, name)
        with zipfile.ZipFile(p, "w") as z:
            fn(z)
        made.append(p)

    save("z_small_deflate.zip", lambda z: (
        z.writestr("a.txt", "hello world\n" * 40),
        z.writestr("dir/b.bin", bytes(range(256)) * 8)))
    save("z_stored.zip", lambda z: z.writestr("plain.txt", "x" * 500, zipfile.ZIP_STORED))
    save("z_mixed.zip", lambda z: (
        z.writestr(zipfile.ZipInfo("empty.txt"), b""),
        z.writestr("deep/nest/leaf.dat", b"\x00\x01\x02" * 300),
        z.writestr("dup/name.txt", b"first"),
        z.writestr("dup/name.txt", b"second")))
    save("z_unicode.zip", lambda z: z.writestr("m\u0644\u0641.txt", "arabic name\n".encode()))
    return made


def _tiff(width, height, spp, bps, photometric, payload, extra=b""):
    """One-strip, little-endian, uncompressed TIFF."""
    tags = [(256, 3, 1, width), (257, 3, 1, height), (258, 3, spp, None),
            (259, 3, 1, 1), (262, 3, 1, photometric), (273, 4, 1, 0),
            (277, 3, 1, spp), (278, 3, 1, height), (279, 4, 1, len(payload)),
            (284, 3, 1, 1)]
    n = len(tags)
    ifd_off = 8
    ifd_len = 2 + 12 * n + 4
    bits_off = ifd_off + ifd_len
    bits = struct.pack("<%dH" % spp, *([bps] * spp)) if spp > 1 else b""
    data_off = bits_off + len(bits)
    body = struct.pack("<H", n)
    for tag, typ, cnt, val in tags:
        if tag == 258:
            if spp > 1:
                body += struct.pack("<HHII", tag, typ, cnt, bits_off)
            else:
                body += struct.pack("<HHII", tag, typ, cnt, bps)
        elif tag == 273:
            body += struct.pack("<HHII", tag, typ, cnt, data_off)
        else:
            body += struct.pack("<HHII", tag, typ, cnt, val)
    body += struct.pack("<I", 0)
    out = b"II" + struct.pack("<HI", 42, ifd_off) + body + bits + payload + extra
    return out


def tiff_seeds(outdir):
    os.makedirs(outdir, exist_ok=True)
    made = []
    w, h = 16, 12
    rgb = bytes((x * 7 + y * 11) & 0xFF for y in range(h) for x in range(w) for _ in range(3))
    made.append(_write(outdir, "t_rgb8.tif", _tiff(w, h, 3, 8, 2, rgb)))
    gray = bytes((x * 13 + y * 5) & 0xFF for y in range(h) for x in range(w))
    made.append(_write(outdir, "t_gray8.tif", _tiff(w, h, 1, 8, 1, gray)))
    gray4 = bytes(((x + y) & 0x0F) | (((x * 2) & 0x0F) << 4) for y in range(h) for x in range(w // 2))
    made.append(_write(outdir, "t_gray4.tif", _tiff(w, h, 1, 4, 1, gray4)))
    big = bytes((i * 31) & 0xFF for i in range(64 * 64 * 3))
    made.append(_write(outdir, "t_rgb8_64.tif", _tiff(64, 64, 3, 8, 2, big)))
    return made


def _write(outdir, name, data):
    p = os.path.join(outdir, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


ELF_SRC = r"""
#include <stdio.h>
int helper(int x) { return x * 3 + 1; }
int main(void) { printf("%d\n", helper(7)); return 0; }
"""


def elf_seeds(outdir, workdir):
    os.makedirs(outdir, exist_ok=True)
    src = os.path.join(workdir, "seeds", "_seed.c")
    os.makedirs(os.path.dirname(src), exist_ok=True)
    with open(src, "w", encoding="utf-8") as f:
        f.write(ELF_SRC)
    made = []
    cmds = [
        (["gcc", "-g", "-O0", "-o", os.path.join(outdir, "e_exec_dbg"), src], "e_exec_dbg"),
        (["gcc", "-O2", "-o", os.path.join(outdir, "e_exec_opt"), src], "e_exec_opt"),
        (["gcc", "-c", "-g", "-o", os.path.join(outdir, "e_obj.o"), src], "e_obj.o"),
        (["gcc", "-shared", "-fPIC", "-o", os.path.join(outdir, "e_lib.so"), src], "e_lib.so"),
    ]
    for argv, name in cmds:
        p = os.path.join(outdir, name)
        subprocess.run(argv, check=True, capture_output=True)
        made.append(p)
    for sysf in ("/bin/true", "/lib/x86_64-linux-gnu/libz.so.1"):
        if os.path.exists(sysf):
            dst = os.path.join(outdir, "e_sys_" + os.path.basename(sysf))
            shutil.copyfile(sysf, dst)
            made.append(dst)
    return made


def _png(width, height, depth, color, rows, palette=None, trns=None):
    import struct as _s, zlib as _z
    def chunk(typ, payload):
        return (_s.pack(">I", len(payload)) + typ + payload
                + _s.pack(">I", _z.crc32(typ + payload) & 0xFFFFFFFF))
    ihdr = _s.pack(">IIBBBBB", width, height, depth, color, 0, 0, 0)
    raw = b"".join(b"\x00" + r for r in rows)
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
    if palette:
        out += chunk(b"PLTE", palette)
    if trns:
        out += chunk(b"tRNS", trns)
    out += chunk(b"IDAT", _z.compress(raw, 6)) + chunk(b"IEND", b"")
    return out


def png_seeds(outdir):
    os.makedirs(outdir, exist_ok=True)
    made = []
    w, h = 32, 24
    gray = bytes((x * 7 + y * 3) & 0xFF for y in range(h) for x in range(w))
    made.append(_write(outdir, "p_gray8.png", _png(w, h, 8, 0, [gray[y * w:(y + 1) * w] for y in range(h)])))
    rgb = bytes((x * 5) & 0xFF for y in range(h) for x in range(w) for _ in range(3))
    made.append(_write(outdir, "p_rgb8.png", _png(w, h, 8, 2, [rgb[y * w * 3:(y + 1) * w * 3] for y in range(h)])))
    rgba = bytes((x * 3 + y) & 0xFF for y in range(h) for x in range(w) for _ in range(4))
    made.append(_write(outdir, "p_rgba8.png", _png(w, h, 8, 6, [rgba[y * w * 4:(y + 1) * w * 4] for y in range(h)])))
    pal = bytes(v for i in range(16) for v in (i * 16, 255 - i * 16, (i * 37) & 0xFF))
    idx = bytes(((x + y) % 16) for y in range(16) for x in range(16))
    made.append(_write(outdir, "p_pal4.png", _png(16, 16, 4, 3, [idx[y * 8:(y + 1) * 8] for y in range(16)], pal)))
    return made


def build(pair, workdir):
    out = os.path.join(workdir, "seeds", pair.id)
    if pair.family == "zip":
        return zip_seeds(out)
    if pair.family == "tiff":
        return tiff_seeds(out)
    if pair.family == "elf":
        return elf_seeds(out, workdir)
    if pair.family == "png":
        return png_seeds(out)
    raise ValueError(pair.family)

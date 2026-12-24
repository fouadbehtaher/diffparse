#!/usr/bin/env python3
"""Independent oracle for the zip family: CPython's zipfile, pure Python.

Does not link libzip. Digest is the engine's canonical form:
per entry in central-directory order: name \\0 usize \\0 crc8hex \\0 data \\x01
datalen \\x02, FNV-1a 64 over the concatenation.
"""
import json
import os
import sys
import zipfile

MASK = (1 << 64) - 1
OFFSET = 1469598103934665603


class Fnv:
    def __init__(self):
        self.h = OFFSET

    def feed(self, b):
        h = self.h
        for byte in b:
            h = ((h ^ byte) * 1099511628211) & MASK
        self.h = h

    def u64(self, v):
        self.feed(str(v).encode())

    def sep(self, c):
        self.feed(bytes([c]))


def limit(name, dflt):
    try:
        v = int(os.environ.get(name, ""))
        return v if v > 0 else dflt
    except ValueError:
        return dflt


def emit(status, reason, objects, digest="", detail=None):
    print(json.dumps({"status": status, "reason": reason, "objects": objects,
                      "digest": digest, "detail": detail or {}}))
    return 0


def main(argv):
    if len(argv) != 2:
        return emit("reject", "usage", 0)
    max_entry = limit("DIFF_MAX_ENTRY_BYTES", 64 << 20)
    max_total = limit("DIFF_MAX_TOTAL_BYTES", 256 << 20)
    try:
        z = zipfile.ZipFile(argv[1], "r")
    except (zipfile.BadZipFile, OSError, ValueError) as e:
        return emit("reject", "open-error", 0, detail={"err": str(e)[:120]})
    f = Fnv()
    total = 0
    try:
        infos = z.infolist()
    except Exception as e:  # noqa: BLE001 - any failure here is a rejection
        z.close()
        return emit("reject", "directory-error", 0, detail={"err": str(e)[:120]})
    for info in infos:
        try:
            data = z.read(info)
        except (zipfile.BadZipFile, RuntimeError, EOFError, OSError, ValueError, NotImplementedError) as e:
            z.close()
            return emit("reject", "read-error", len(infos), detail={"err": str(e)[:120]})
        if len(data) > max_entry or total + len(data) > max_total:
            z.close()
            return emit("unsupported", "over-limit", len(infos))
        total += len(data)
        f.feed(info.filename.encode("utf-8", "surrogateescape"))
        f.sep(0)
        f.u64(info.file_size)
        f.sep(0)
        f.feed(("%08x" % (info.CRC & 0xFFFFFFFF)).encode())
        f.sep(0)
        d = Fnv()
        d.feed(data)
        f.u64(d.h)
        f.sep(1)
        f.u64(len(data))
        f.sep(2)
    z.close()
    return emit("accept", "ok", len(infos), "%016x" % f.h, {"entries": len(infos)})


if __name__ == "__main__":
    sys.exit(main(sys.argv))

"""Deterministic PRNG: sha256(seed, index, counter) truncated to 64 bits.

No dependency on Python's random, so a run is reproducible across versions
and machines: mutant i of seed s is always the same bytes.
"""
import hashlib


class Rng:
    def __init__(self, seed, index):
        self._key = hashlib.sha256(("%s:%d" % (seed, index)).encode()).digest()
        self._ctr = 0
        self._buf = b""

    def _take(self, n):
        while len(self._buf) < n:
            self._ctr += 1
            self._buf += hashlib.sha256(self._key + self._ctr.to_bytes(8, "big")).digest()
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def u32(self):
        return int.from_bytes(self._take(4), "big")

    def below(self, n):
        if n <= 0:
            raise ValueError("below(%d)" % n)
        return self.u32() % n

    def between(self, lo, hi):
        return lo + self.below(max(1, hi - lo + 1))

    def choice(self, seq):
        return seq[self.below(len(seq))]

    def byte(self):
        return self._take(1)[0]

    def chance(self, num, den):
        return self.below(den) < num

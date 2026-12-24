"""Reproducer minimization: ddmin over byte ranges, then a zeroing pass.

The predicate decides what "still interesting" means. For a memory-safety
finding it is: the sanitizer build dies with the same signature on the
candidate. Nothing is reported as a finding unless the minimized input still
reproduces it.
"""


def _split(data, n):
    if n <= 1:
        return [data]
    size = max(1, len(data) // n)
    return [data[i:i + size] for i in range(0, len(data), size)]


def ddmin(data, pred, max_calls=240):
    calls = 0
    best = bytes(data)

    def ok(cand):
        nonlocal calls
        if not cand:
            return False
        calls += 1
        return pred(cand)

    n = 2
    while len(best) > 8 and calls < max_calls:
        chunks = _split(best, n)
        shrunk = False
        for i in range(len(chunks)):
            cand = b"".join(chunks[:i] + chunks[i + 1:])
            if len(cand) < len(best) and ok(cand):
                best = cand
                n = max(2, n - 1)
                shrunk = True
                break
        if shrunk:
            continue
        if n >= len(best):
            break
        n = min(len(best), n * 2)
    # zeroing pass: keeps offsets/lengths in place but kills payload content
    step = max(1, len(best) // 64)
    for off in range(0, len(best), step):
        if calls >= max_calls:
            break
        end = min(len(best), off + step)
        if best[off:end].strip(b"\x00") == b"":
            continue
        cand = best[:off] + b"\x00" * (end - off) + best[end:]
        if ok(cand):
            best = cand
    return best, calls

"""Minimal TOML reader: the subset the pair files use.

Supports: comments, bare keys, [table] and [table.sub] headers, strings,
integers, floats, booleans, single-line arrays (of scalars or inline tables).
Anything else raises TomlError, so a pair file can never be silently
half-read. Stdlib only, so the engine runs on a bare Python.
"""

class TomlError(ValueError):
    pass


def _scalar(tok):
    tok = tok.strip()
    if not tok:
        raise TomlError("empty value")
    if tok[0] == '"' and tok[-1] == '"':
        return tok[1:-1].replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
    if tok[0] == "'" and tok[-1] == "'":
        return tok[1:-1]
    if tok in ("true", "false"):
        return tok == "true"
    try:
        return int(tok, 0)
    except ValueError:
        pass
    try:
        return float(tok)
    except ValueError:
        raise TomlError("unsupported value: %r" % tok)


def _split_top(s):
    out, depth, cur, q = [], 0, "", None
    for ch in s:
        if q:
            cur += ch
            if ch == q:
                q = None
            continue
        if ch in "\"'":
            q = ch
            cur += ch
        elif ch in "[{":
            depth += 1
            cur += ch
        elif ch in "]}":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def _value(tok):
    tok = tok.strip()
    if tok.startswith("[") and tok.endswith("]"):
        return [_value(x) for x in _split_top(tok[1:-1])]
    if tok.startswith("{") and tok.endswith("}"):
        d = {}
        for part in _split_top(tok[1:-1]):
            if "=" not in part:
                raise TomlError("bad inline table: %r" % part)
            k, v = part.split("=", 1)
            d[k.strip().strip("\"'")] = _value(v)
        return d
    return _scalar(tok)


def _depth(s):
    d, q = 0, None
    for ch in s:
        if q:
            if ch == q:
                q = None
            continue
        if ch in "\"'":
            q = ch
        elif ch in "[{":
            d += 1
        elif ch in "]}":
            d -= 1
    return d


def loads(text):
    root = {}
    cur = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        lineno, raw = i + 1, lines[i]
        i += 1
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            while _depth(line.split("=", 1)[1]) > 0 and i < len(lines):
                line += " " + lines[i].strip()
                i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise TomlError("line %d: bad table header" % lineno)
            path = [p.strip().strip("\"'") for p in line[1:-1].split(".")]
            cur = root
            for p in path:
                cur = cur.setdefault(p, {})
                if not isinstance(cur, dict):
                    raise TomlError("line %d: %s is not a table" % (lineno, p))
            continue
        if "=" not in line:
            raise TomlError("line %d: expected key = value" % lineno)
        k, v = line.split("=", 1)
        k = k.strip().strip("\"'")
        cur[k] = _value(v)
    return root

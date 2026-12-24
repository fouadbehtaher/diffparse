"""The probe protocol shared by the in-scope harness and every oracle.

A probe is an executable run as:  PROBE <input-path>
It prints exactly one JSON object on stdout:

  {"status": "accept"|"reject"|"unsupported",
   "reason": "<token>",          # short machine-readable why
   "objects": <int>,             # parsed objects (entries/sections/images)
   "digest": "<sha256 hex>",     # canonical digest, "" when not accepted
   "detail": {...}}              # optional

"unsupported" means the probe cannot judge this input at all (format variant
it does not implement). It is never counted as agreement or as a finding.
A non-zero exit, a signal, or unparseable stdout is a FAULT: the probe died.
"""
import json
import subprocess

ACCEPT, REJECT, UNSUPPORTED = "accept", "reject", "unsupported"
OK, FAULT, TIMEOUT = "ok", "fault", "timeout"


class Outcome:
    __slots__ = ("state", "status", "reason", "objects", "digest", "detail",
                 "exit_code", "signal", "stderr_tail", "seconds")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    def to_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}

    @property
    def accepted(self):
        return self.state == OK and self.status == ACCEPT

    @property
    def rejected(self):
        return self.state == OK and self.status == REJECT


def run_probe(argv, path, timeout=20.0, env=None, cwd=None):
    import time
    t0 = time.time()
    try:
        p = subprocess.run(list(argv) + [path], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, env=env, cwd=cwd)
    except subprocess.TimeoutExpired:
        return Outcome(state=TIMEOUT, status=None, reason="probe-timeout", objects=0,
                       digest="", detail={}, exit_code=None, signal=None,
                       stderr_tail="", seconds=time.time() - t0)
    dt = time.time() - t0
    err = (p.stderr or b"").decode("utf-8", "replace")
    if p.returncode != 0:
        sig = -p.returncode if p.returncode < 0 else None
        return Outcome(state=FAULT, status=None, reason="probe-exit-%d" % p.returncode,
                       objects=0, digest="", detail={}, exit_code=p.returncode,
                       signal=sig, stderr_tail=err[-4000:], seconds=dt)
    line = ""
    for ln in reversed((p.stdout or b"").decode("utf-8", "replace").splitlines()):
        if ln.strip().startswith("{"):
            line = ln
            break
    if not line:
        return Outcome(state=FAULT, status=None, reason="probe-no-json", objects=0,
                       digest="", detail={}, exit_code=0, signal=None,
                       stderr_tail=err[-4000:], seconds=dt)
    try:
        o = json.loads(line)
    except ValueError:
        return Outcome(state=FAULT, status=None, reason="probe-bad-json", objects=0,
                       digest="", detail={}, exit_code=0, signal=None,
                       stderr_tail=err[-4000:], seconds=dt)
    st = o.get("status")
    if st not in (ACCEPT, REJECT, UNSUPPORTED):
        return Outcome(state=FAULT, status=None, reason="probe-bad-status", objects=0,
                       digest="", detail={}, exit_code=0, signal=None,
                       stderr_tail=err[-4000:], seconds=dt)
    return Outcome(state=OK, status=st, reason=str(o.get("reason", ""))[:200],
                   objects=int(o.get("objects", 0) or 0),
                   digest=str(o.get("digest", "") or ""),
                   detail=o.get("detail") or {}, exit_code=0, signal=None,
                   stderr_tail=err[-4000:], seconds=dt)

"""Classification and triage.

Semantic classes (the four the engine exists to separate):
  agree                        both sides reach the same verdict and, when
                               they accept, the same canonical digest
  c_rejects_oracle_accepts     the in-scope library is stricter
  oracle_rejects_c_accepts     the in-scope library is laxer
  both_accept_diff_output      both accept, decoded content differs
Bookkeeping class, kept separate so a fault can never hide in "agree":
  c_faults                     the in-scope side died or timed out

Triage of every non-agree input, from a second run of the in-scope side
built with ASan+UBSan:
  memory_safety                sanitizer fired, or the process died by signal
  strictness                   disagreement with a clean sanitizer run
  output_only                  digest-only disagreement, clean sanitizer run
  fault_not_reproduced         fault without sanitizer (timeout, plain-build
                               UB the sanitizer build does not flag)
  asan_not_run                 no sanitizer build available: not a finding
"""
import re

CLASSES = ("agree", "c_rejects_oracle_accepts", "oracle_rejects_c_accepts",
           "both_accept_diff_output", "c_faults")
TRIAGE = ("memory_safety", "strictness", "output_only", "fault_not_reproduced", "asan_not_run")
SANITIZER_SIG = re.compile(
    r"(AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|runtime error:|SEGV|stack-overflow)")
FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+in\s+(.+?)\s+(\S+:\d+)?$", re.M)


def classify(c, o):
    """Return (class, note). class None means excluded from the comparison."""
    if c.status == "unsupported":
        return None, "in-scope-unsupported:%s" % c.reason
    if o.status == "unsupported":
        return None, "oracle-unsupported:%s" % o.reason
    if o.state != "ok":
        return None, "oracle-fault:%s" % o.reason
    if c.state != "ok":
        return "c_faults", c.reason
    if c.status == "accept" and o.status == "accept":
        if c.digest == o.digest:
            return "agree", "same-digest"
        return "both_accept_diff_output", "digest-mismatch"
    if c.status == "reject" and o.status == "reject":
        return "agree", "both-reject"
    if c.status == "reject":
        return "c_rejects_oracle_accepts", "c=%s" % c.reason
    return "oracle_rejects_c_accepts", "oracle=%s" % o.reason


def triage(cls, asan):
    """Map one sanitizer run onto the triage vocabulary."""
    if asan is None:
        return "asan_not_run", {}
    if asan.state == "timeout":
        return "fault_not_reproduced", {"why": "timeout"}
    if asan.state == "fault":
        log = asan.stderr_tail or ""
        sig = SANITIZER_SIG.search(log)
        frames = [m.group(1).strip() for m in FRAME.finditer(log)][:12]
        if sig or asan.signal in (11, 6, 7):
            return "memory_safety", {"signature": sig.group(1) if sig else "signal-%s" % asan.signal,
                                     "frames": frames, "exit_code": asan.exit_code,
                                     "signal": asan.signal}
        return "fault_not_reproduced", {"why": asan.reason, "exit_code": asan.exit_code}
    if cls == "both_accept_diff_output":
        return "output_only", {}
    if cls in ("c_rejects_oracle_accepts", "oracle_rejects_c_accepts"):
        return "strictness", {}
    return "fault_not_reproduced", {"why": "clean-under-sanitizer"}


def library_frames(frames, needle):
    """Frames that belong to the in-scope library's own source, not the harness."""
    out = [f for f in frames if needle and needle in f]
    return out or frames

"""Tests for the parts whose failure would make a result wrong."""
import json
import os
import sys
import tempfile

from . import classify, minimize, mutate, report, tomlmini
from .protocol import Outcome
from .rng import Rng


def _o(state="ok", status="accept", digest="a", reason="ok"):
    return Outcome(state=state, status=status, digest=digest, reason=reason, objects=0,
                   detail={}, exit_code=0, signal=None, stderr_tail="", seconds=0)


def test_tomlmini():
    d = tomlmini.loads('a = 1\nb = "x"\n[t]\nc = [1, 2,\n 3]\nd = {e = true}\n')
    assert d == {"a": 1, "b": "x", "t": {"c": [1, 2, 3], "d": {"e": True}}}, d


def test_classification():
    assert classify.classify(_o(), _o())[0] == "agree"
    assert classify.classify(_o(status="reject"), _o(status="reject"))[0] == "agree"
    assert classify.classify(_o(status="reject"), _o())[0] == "c_rejects_oracle_accepts"
    assert classify.classify(_o(), _o(status="reject"))[0] == "oracle_rejects_c_accepts"
    assert classify.classify(_o(digest="b"), _o())[0] == "both_accept_diff_output"
    assert classify.classify(_o(state="fault", status=None), _o())[0] == "c_faults"
    assert classify.classify(_o(status="unsupported"), _o())[0] is None
    assert classify.classify(_o(), _o(state="fault", status=None))[0] is None


def test_triage_requires_sanitizer():
    assert classify.triage("c_faults", None)[0] == "asan_not_run"
    clean = _o()
    assert classify.triage("both_accept_diff_output", clean)[0] == "output_only"
    assert classify.triage("c_rejects_oracle_accepts", clean)[0] == "strictness"
    crash = Outcome(state="fault", status=None, reason="probe-exit-1", objects=0, digest="",
                    detail={}, exit_code=1, signal=None,
                    stderr_tail="==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
                                "    #0 0x1 in foo /src/lib.c:12\n", seconds=0)
    kind, detail = classify.triage("c_faults", crash)
    assert kind == "memory_safety" and detail["signature"] == "AddressSanitizer", detail
    timeout = Outcome(state="timeout", status=None, reason="probe-timeout", objects=0, digest="",
                      detail={}, exit_code=None, signal=None, stderr_tail="", seconds=1)
    assert classify.triage("c_faults", timeout)[0] == "fault_not_reproduced"


def test_determinism():
    from . import seeds
    tmp = tempfile.mkdtemp()
    base = open(seeds.tiff_seeds(tmp)[0], "rb").read()
    rules = list(mutate.RULES["tiff"])
    a = mutate.mutate(base, "tiff", rules, Rng("s", 7), 2)
    b = mutate.mutate(base, "tiff", rules, Rng("s", 7), 2)
    assert a == b, "mutation is not deterministic"
    c = mutate.mutate(base, "tiff", rules, Rng("s", 8), 2)
    assert a != c or not a[1], "different index produced the same mutant"


def test_minimize():
    data = b"AAAA" + b"\xde\xad" + b"BBBBBBBB"
    out, _ = minimize.ddmin(data, lambda c: b"\xde\xad" in c, max_calls=60)
    assert b"\xde\xad" in out and len(out) < len(data), out


def test_report_refuses_strictness_as_finding():
    class P:
        id = "t"
        family = "elf"
        workdir = tempfile.mkdtemp()
        scope = {"name": "x", "version": "1", "url": "u", "sha256": "0" * 64}
        oracle = {"name": "o", "version": "1"}
        mutation = {}
        data = {}

        def get(self, k, d=None):
            return d

        def oracle_cmd(self):
            return ["true"]

    rec = {"n": 1, "seed": "s", "ops": ["r"], "sha256": "a" * 64, "size": 10,
           "class": "c_rejects_oracle_accepts", "note": "c=x",
           "c": {}, "oracle": {}, "triage": "strictness", "asan": None}
    res = report.build_result(P(), {"variants": {}, "oracle": {}}, [rec], 1.0, 1, [])
    assert res["findings"] == [] and res["counts"]["c_rejects_oracle_accepts"] == 1
    bad = dict(rec, triage="memory_safety", minimized={"verified": True, "signature": None,
                                                       "path": "/x", "sha256": "b", "size": 1,
                                                       "asan_log": "/y", "frames": []})
    try:
        report.build_result(P(), {"variants": {}, "oracle": {}}, [bad], 1.0, 1, [])
    except AssertionError:
        pass
    else:
        raise AssertionError("report accepted a finding with no sanitizer evidence")


def main():
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok   %s" % name)
            except Exception as e:  # noqa: BLE001 - a test failure is reported, not raised
                fails += 1
                print("FAIL %s: %s" % (name, e))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

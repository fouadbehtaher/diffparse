"""The loop: mutate, feed both sides, classify, triage every disagreement
under the sanitizer build, minimize what is memory-unsafe, write the result.
"""
import concurrent.futures
import hashlib
import json
import os
import shutil
import time

from . import build, classify, minimize, mutate, protocol, seeds
from .rng import Rng


def env_for(pair):
    env = dict(os.environ)
    lim = pair.data.get("limits", {})
    for key, name in (("max_entry_bytes", "DIFF_MAX_ENTRY_BYTES"),
                      ("max_total_bytes", "DIFF_MAX_TOTAL_BYTES"),
                      ("max_pixels", "DIFF_MAX_PIXELS")):
        if key in lim:
            env[name] = str(lim[key])
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0:handle_abort=1")
    env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1")
    return env


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _plan(pair, total):
    corpus = seeds.build(pair, pair.workdir)
    tasks = []
    for k in range(total):
        sp = corpus[k % len(corpus)]
        tasks.append((sp, k))
    return corpus, tasks


def _one(pair, task, ctx):
    seed_path, k = task
    env = ctx["env"]
    with open(seed_path, "rb") as f:
        base = f.read()
    rng = Rng(pair.get("seed", 1), k)
    data, ops = mutate.mutate(base, pair.family, pair.mutation["rules"], rng,
                              pair.mutation.get("max_rule_ops", 2))
    if not ops:
        return None
    path = os.path.join(ctx["tmp"], "m%05d.bin" % k)
    with open(path, "wb") as f:
        f.write(data)
    c = protocol.run_probe([ctx["probe_plain"]], path, ctx["timeout"], env)
    o = protocol.run_probe(pair.oracle_cmd(), path, ctx["timeout"], env)
    cls, note = classify.classify(c, o)
    rec = {"n": k, "seed": os.path.basename(seed_path), "ops": ops,
           "sha256": _sha(data), "size": len(data), "class": cls, "note": note,
           "c": {"state": c.state, "status": c.status, "reason": c.reason,
                 "digest": c.digest, "objects": c.objects},
           "oracle": {"state": o.state, "status": o.status, "reason": o.reason,
                      "digest": o.digest, "objects": o.objects},
           "triage": None, "asan": None}
    if cls is None or cls == "agree":
        os.remove(path)
        rec["_path"] = None
        return rec
    asan = protocol.run_probe([ctx["probe_asan"]], path, ctx["timeout"] + 10, env)
    kind, detail = classify.triage(cls, asan)
    rec["triage"] = kind
    rec["asan"] = {"state": asan.state, "reason": asan.reason,
                   "exit_code": asan.exit_code, "signal": asan.signal,
                   "detail": detail, "stderr_tail": (asan.stderr_tail or "")[-6000:]}
    rec["_path"] = path
    return rec


def _minimize(pair, rec, ctx):
    """Shrink a memory-safety reproducer and re-verify it under the sanitizer."""
    env = ctx["env"]
    with open(rec["_path"], "rb") as f:
        data = f.read()
    want = rec["asan"]["detail"].get("signature")
    tmp = os.path.join(ctx["tmp"], "min.bin")

    def pred(cand):
        with open(tmp, "wb") as fh:
            fh.write(cand)
        r = protocol.run_probe([ctx["probe_asan"]], tmp, ctx["timeout"] + 10, env)
        if r.state != "fault":
            return False
        detail = classify.triage("c_faults", r)[1]
        if not want:
            return True
        return detail.get("signature") == want

    small, calls = minimize.ddmin(data, pred)
    with open(tmp, "wb") as fh:
        fh.write(small)
    final = protocol.run_probe([ctx["probe_asan"]], tmp, ctx["timeout"] + 10, env)
    kind, detail = classify.triage("c_faults", final)
    repro = os.path.join(ctx["out"], "repro", "%05d.min.bin" % rec["n"])
    os.makedirs(os.path.dirname(repro), exist_ok=True)
    shutil.copyfile(tmp, repro)
    asan_log = os.path.join(ctx["out"], "repro", "%05d.asan.txt" % rec["n"])
    with open(asan_log, "w", encoding="utf-8") as f:
        f.write(final.stderr_tail or "")
    rec["minimized"] = {
        "path": repro, "size": len(small), "sha256": _sha(small),
        "predicate_calls": calls, "triage": kind,
        "signature": detail.get("signature"),
        "verified": kind == "memory_safety",
        "asan_log": asan_log,
        "frames": classify.library_frames(detail.get("frames", []), pair.scope["name"]),
    }
    rec["_small"] = small


def run_pair(pair, total=None, quiet=False):
    started = time.time()
    out = os.path.join(pair.workdir, "results", pair.id)
    os.makedirs(out, exist_ok=True)
    bjson = os.path.join(out, "build.json")
    cached = (os.path.exists(bjson) and os.path.exists(pair.probe("plain"))
              and os.path.exists(pair.probe("asan")))
    if cached:
        with open(bjson, encoding="utf-8") as f:
            info = json.load(f)
    else:
        info = build.build(pair)
    for variant in ("plain", "asan"):
        if not os.path.exists(info["variants"][variant]["probe"]):
            raise SystemExit("missing probe for %s/%s" % (pair.id, variant))
    tmp = os.path.join(pair.workdir, "tmp", pair.id)
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, exist_ok=True)
    ctx = {"env": env_for(pair), "tmp": tmp, "out": out,
           "probe_plain": pair.probe("plain"), "probe_asan": pair.probe("asan"),
           "timeout": pair.get("timeout_seconds", 10)}
    corpus, tasks = _plan(pair, total or pair.get("mutations", 400))
    records = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=pair.get("jobs", 2)) as ex:
        for rec in ex.map(lambda t: _one(pair, t, ctx), tasks):
            if rec:
                records.append(rec)
    for rec in records:
        if rec["triage"] == "memory_safety":
            _minimize(pair, rec, ctx)
    elapsed = time.time() - started
    from . import report
    result = report.build_result(pair, info, records, elapsed, len(corpus), tasks)
    report.write(result, pair, out, records)
    shutil.rmtree(tmp, ignore_errors=True)
    return result

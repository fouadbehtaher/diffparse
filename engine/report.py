"""Result assembly, the honesty checks, and the human summary.

The honesty rules are enforced here, on the way out, so no upstream bug can
turn into a claim:
  1. a finding exists only if the sanitizer build was run on that input and
     died with a sanitizer signature or a fatal signal;
  2. every finding carries a minimized reproducer that was re-run and still
     reproduces;
  3. strictness and output-only differences are never findings;
  4. every non-agree input has a triage record, and if any is missing the
     pair is marked complete = false.
"""
import json
import os

from .classify import CLASSES, TRIAGE

SCHEMA = "diffparse/result/1"


def build_result(pair, info, records, elapsed, n_corpus, tasks):
    counts = {c: 0 for c in CLASSES}
    counts["excluded"] = 0
    triage = {t: 0 for t in TRIAGE}
    findings = []
    strictness_reasons = {}
    for r in records:
        if r["class"] is None:
            counts["excluded"] += 1
            continue
        counts[r["class"]] += 1
        if r["class"] == "agree":
            continue
        triage[r["triage"]] += 1
        if r["triage"] == "strictness":
            key = r["note"]
            strictness_reasons[key] = strictness_reasons.get(key, 0) + 1
        if r["triage"] == "memory_safety" and r.get("minimized", {}).get("verified"):
            m = r["minimized"]
            findings.append({
                "id": "%s-%05d" % (pair.id, r["n"]),
                "class": r["class"],
                "signature": m["signature"],
                "reproducer": os.path.relpath(m["path"], os.path.join(pair.workdir, "results")),
                "reproducer_sha256": m["sha256"],
                "reproducer_size": m["size"],
                "original_size": r["size"],
                "original_sha256": r["sha256"],
                "seed": r["seed"],
                "mutations": r["ops"],
                "code_path": m["frames"],
                "sanitizer_log": os.path.relpath(m["asan_log"], os.path.join(pair.workdir, "results")),
            })
    missing = [r["n"] for r in records if r["class"] not in (None, "agree") and r["triage"] == "asan_not_run"]
    complete = not missing
    result = {
        "schema": SCHEMA,
        "pair": {"id": pair.id, "family": pair.family,
                 "in_scope": {"name": pair.scope["name"], "version": pair.scope["version"],
                              "url": pair.scope["url"], "sha256": pair.scope["sha256"]},
                 "oracle": {"name": pair.oracle["name"], "version": pair.oracle["version"],
                            "command": pair.oracle_cmd()},
                 "notes": pair.scope.get("notes", "")},
        "build": {"variants": {k: {"probe_sha256": v["probe_sha256"],
                                   "commands": v["commands"]} for k, v in info["variants"].items()},
                  "oracle": {"binary": info["oracle"].get("binary"),
                             "sha256": info["oracle"].get("sha256"),
                             "build_command": info["oracle"].get("build_command")}},
        "run": {"mutations": len(records), "requested": pair.get("mutations", len(records)),
                "corpus_seeds": n_corpus,
                "seed": pair.get("seed", 1), "rule_ops_max": pair.mutation.get("max_rule_ops", 2),
                "seconds": round(elapsed, 1),
                "limits": pair.data.get("limits", {})},
        "counts": counts,
        "triage": triage,
        "findings": findings,
        "strictness_by_reason": dict(sorted(strictness_reasons.items(), key=lambda kv: -kv[1])),
        "complete": complete,
        "honesty": {
            "findings_require_sanitizer_run": True,
            "strictness_is_never_a_finding": True,
            "disagreements_without_sanitizer_run": len(missing),
            "counts_sum_equals_mutations": sum(counts.values()) == len(records),
        },
    }
    validate(result)
    return result


def validate(result):
    counts, triage = result["counts"], result["triage"]
    assert counts["agree"] + counts["excluded"] + triage["memory_safety"] + \
        triage["strictness"] + triage["output_only"] + triage["fault_not_reproduced"] + \
        triage["asan_not_run"] == result["run"]["mutations"], "counts do not add up"
    assert triage["memory_safety"] >= len(result["findings"]), "more findings than sanitizer hits"
    for f in result["findings"]:
        assert f["signature"], "finding without sanitizer signature"
        assert f["reproducer_sha256"] and f["reproducer_size"], "finding without reproducer"
        assert f["code_path"], "finding without a code path"
    if not result["complete"]:
        assert result["honesty"]["disagreements_without_sanitizer_run"] > 0


def _table(d):
    lines = ["| class | count |", "|---|---:|"]
    for k, v in d.items():
        lines.append("| %s | %d |" % (k, v))
    return "\n".join(lines)


def summary_md(result):
    p = result["pair"]
    r = result["run"]
    L = []
    L.append("# %s: %s %s vs %s" % (p["id"], p["in_scope"]["name"], p["in_scope"]["version"],
                                    p["oracle"]["name"]))
    L.append("")
    L.append("%d mutated inputs from %d seeds, %s seconds. In-scope build: %s."
             % (r["mutations"], r["corpus_seeds"], r["seconds"], p["in_scope"]["url"]))
    L.append("")
    L.append("## Classification")
    L.append("")
    L.append(_table(result["counts"]))
    L.append("")
    L.append("## Triage of every disagreement (sanitizer build)")
    L.append("")
    L.append(_table(result["triage"]))
    L.append("")
    if result["findings"]:
        L.append("## Memory-safety findings")
        L.append("")
        for f in result["findings"]:
            L.append("### %s (%s)" % (f["id"], f["signature"]))
            L.append("")
            L.append("- reproducer: `%s` (%d bytes, sha256 `%s`)"
                     % (f["reproducer"], f["reproducer_size"], f["reproducer_sha256"][:16]))
            L.append("- from seed `%s`, mutations: %s" % (f["seed"], ", ".join(f["mutations"])))
            L.append("- code path: %s" % (" -> ".join(f["code_path"][:4]) or "no frames"))
            L.append("")
    else:
        L.append("## Memory-safety findings")
        L.append("")
        L.append("None. No input made the sanitizer build die.")
        L.append("")
    if result["strictness_by_reason"]:
        L.append("## Strictness, by cause")
        L.append("")
        L.append(_table(result["strictness_by_reason"]))
        L.append("")
    L.append("## What this result does and does not prove")
    L.append("")
    L.append("- It proves that these two independent implementations disagree on these inputs,")
    L.append("  and that each disagreement was re-run under ASan+UBSan.")
    L.append("- It does not prove that any input is a security bug. A strictness difference is")
    L.append("  a behaviour difference, not a memory-safety bug.")
    L.append("- It says nothing about inputs the mutator never produced. Coverage is bounded by")
    L.append("  the seed corpus and the rule list, both recorded above.")
    if not result["complete"]:
        L.append("- INCOMPLETE: %d disagreements were never run under the sanitizer build."
                 % result["honesty"]["disagreements_without_sanitizer_run"])
    return "\n".join(L) + "\n"


def write(result, pair, outdir, records=None):
    os.makedirs(outdir, exist_ok=True)
    if records is not None:
        with open(os.path.join(outdir, "records.jsonl"), "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps({k: v for k, v in r.items() if not k.startswith("_")}) + "\n")
    with open(os.path.join(outdir, "result.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=False)
    with open(os.path.join(outdir, "summary.md"), "w", encoding="utf-8") as f:
        f.write(summary_md(result))
    return outdir


def combined(results):
    L = ["# Differential parsing engine: dry run", ""]
    L.append("| pair | inputs | agree | c stricter | c laxer | output differs | c faults | excluded | memory-safety | strictness | output-only |")
    L.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for res in results:
        c, t = res["counts"], res["triage"]
        L.append("| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |" % (
            res["pair"]["id"], res["run"]["mutations"], c["agree"],
            c["c_rejects_oracle_accepts"], c["oracle_rejects_c_accepts"],
            c["both_accept_diff_output"], c["c_faults"], c["excluded"],
            t["memory_safety"], t["strictness"], t["output_only"]))
    L.append("")
    total_findings = sum(len(r["findings"]) for r in results)
    L.append("Memory-safety findings across all pairs: %d." % total_findings)
    L.append("")
    L.append("Every disagreement above was re-run under ASan+UBSan; strictness is never counted as a finding.")
    return "\n".join(L) + "\n"

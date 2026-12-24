"""Command line: build a pair, run a pair, run all pairs, write the summary."""
import argparse
import json
import os
import sys

from . import build, pair as pairmod, report, run

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _results_json(p):
    """Result for a pair: the run's own work directory first, then the copy
    committed in the repository, so `table` works on a clean checkout."""
    for base in (os.path.join(p.workdir, "results"), os.path.join(ROOT, "results")):
        path = os.path.join(base, p.id, "result.json")
        if os.path.exists(path):
            return path
    raise SystemExit("no result.json for %s; run `python3 -m engine run --pair %s` first" % (p.id, p.id))


def _pair(arg):
    if os.path.sep in arg or arg.endswith(".toml"):
        return pairmod.load(arg)
    return pairmod.load(os.path.join(ROOT, "pairs", arg + ".toml"))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="diffparse")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="fetch, verify, build a pair's two variants")
    b.add_argument("--pair", required=True)
    b.add_argument("--force", action="store_true")

    r = sub.add_parser("run", help="mutate, classify, triage one pair")
    r.add_argument("--pair", required=True)
    r.add_argument("--mutations", type=int)
    r.add_argument("--quiet", action="store_true")

    a = sub.add_parser("all", help="run every pair in pairs/")
    a.add_argument("--mutations", type=int)
    a.add_argument("--pairs", nargs="*")

    rep = sub.add_parser("report", help="rebuild the combined summary from result.json files")
    rep.add_argument("--pairs", nargs="*")

    tb = sub.add_parser("table", help="print the README results table from result.json files")
    tb.add_argument("--pairs", nargs="*")

    sub.add_parser("selftest", help="run the engine's own tests")

    args = ap.parse_args(argv)

    if args.cmd == "build":
        info = build.build(_pair(args.pair), force=args.force)
        print(json.dumps({"pair": info["pair"], "probe": info["variants"]["asan"]["probe"],
                          "sha256_verified": info["in_scope"]["sha256_verified"]}, indent=2))
        return 0

    if args.cmd == "run":
        p = _pair(args.pair)
        res = run.run_pair(p, total=args.mutations)
        print(json.dumps({"pair": res["pair"]["id"], "counts": res["counts"],
                          "triage": res["triage"], "findings": len(res["findings"]),
                          "complete": res["complete"]}, indent=2))
        return 0

    if args.cmd == "all":
        names = args.pairs or [os.path.splitext(n)[0] for n in sorted(os.listdir(os.path.join(ROOT, "pairs")))
                               if n.endswith(".toml")]
        results = []
        for name in names:
            p = _pair(name)
            print("== %s" % p.id, file=sys.stderr)
            results.append(run.run_pair(p, total=args.mutations))
        out = os.path.join(pairmod.load(os.path.join(ROOT, "pairs", names[0] + ".toml")).workdir,
                           "results", "summary.md")
        with open(out, "w", encoding="utf-8") as f:
            f.write(report.combined(results))
        print(out)
        return 0

    if args.cmd == "report":
        names = args.pairs or [os.path.splitext(n)[0] for n in sorted(os.listdir(os.path.join(ROOT, "pairs")))
                               if n.endswith(".toml")]
        results = []
        for name in names:
            p = _pair(name)
            with open(_results_json(p), encoding="utf-8") as f:
                results.append(json.load(f))
        print(report.combined(results))
        return 0

    if args.cmd == "table":
        names = args.pairs or [os.path.splitext(n)[0] for n in sorted(os.listdir(os.path.join(ROOT, "pairs")))
                               if n.endswith(".toml")]
        print("| pair | in scope | oracle | inputs | agree | C stricter | C laxer | output differs | C faults | excluded | memory-safety | strictness | output-only |")
        print("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        tot = 0
        for name in names:
            p = _pair(name)
            with open(_results_json(p), encoding="utf-8") as f:
                r = json.load(f)
            c, t = r["counts"], r["triage"]
            tot += r["run"]["mutations"]
            print("| %s | %s %s | %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |" % (
                p.id, p.id, p.scope["version"], p.oracle["name"], r["run"]["mutations"],
                c["agree"], c["c_rejects_oracle_accepts"], c["oracle_rejects_c_accepts"],
                c["both_accept_diff_output"], c["c_faults"], c["excluded"],
                t["memory_safety"], t["strictness"], t["output_only"]))
        print("\nTotal inputs: %d" % tot)
        return 0

    if args.cmd == "selftest":
        from . import selftest
        return selftest.main()
    return 2


if __name__ == "__main__":
    sys.exit(main())

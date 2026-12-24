# diffparse

diffparse runs two independent implementations of the same file format over
the same mutated inputs and reports where they disagree. One side is a C
library built from a pinned tarball at a recorded version; the other is a
separate implementation that shares no code with it: CPython's zipfile for
zip, Go's image/tiff, Go's debug/elf, Go's image/png. Each pair is one file in
`pairs/` holding the library and version, the build recipe, the oracle
command, a seed corpus and the format's structural mutation rules. Adding
another parser in one of the four covered formats is a config change, not
code.

Across four pairs at 2000 mutated inputs each, 7,970 usable inputs split into
5,668 agreements, 372 inputs where the C library was stricter than the
oracle, 1,825 where it was laxer, 105 where both accepted and decoded
different content, and none where the in-scope library crashed. Every one of
the 2,302 disagreements was re-run through a second build with ASan and
UBSan; none died, so the engine reports zero memory-safety findings, and it
marks a pair incomplete rather than counting anything it could not sanitize. A
disagreement is a behaviour difference between two readers of the same bytes.
On its own it says nothing about a vulnerability, and a strictness difference
in particular is usually not a bug in either side. The engine's job is to
narrow thousands of inputs down to the few dozen worth reading, with a
reproducible input and a sanitizer verdict attached to each one.

## What it does

For each pair:

1. **Build.** Fetches the pinned tarball, verifies its sha256, builds the
   library twice (plain, and `-fsanitize=address,undefined
   -fno-sanitize-recover=all`), installs both to separate prefixes, and
   compiles the in-scope probe against each. Builds the oracle too. Every
   command is written to `results/<pair>/build.json`.
2. **Mutate.** Applies structural rules from the pair file: offsets, sizes,
   counts, types and tags that a parser actually reads, never random bytes.
   Deterministic: mutant *i* of seed *s* is always the same bytes.
3. **Compare.** Runs the probe and the oracle on the same file and classifies
   the pair of outcomes.
4. **Triage.** Re-runs every non-agree input through the sanitizer build.
5. **Minimize.** For a sanitizer hit, shrinks the input with ddmin and
   re-verifies that the minimized file still reproduces the same signature.
6. **Report.** `result.json` per pair and a human `summary.md`, plus a
   combined table across pairs.

## What it does not prove

- A disagreement is a **behaviour difference**, not a vulnerability. Most of
  what this engine finds is strictness: one implementation refuses input the
  other accepts.
- A memory-safety finding is a **crash under ASan+UBSan**, nothing more.
  Exploitability is not assessed here.
- Absence of findings says nothing about the library beyond the inputs the
  mutator produced. Coverage is bounded by the seed corpus and the rule list,
  and both are recorded in every result.
- Multi-page TIFFs are compared on page 1 only. ELF sections compressed with
  SHF_COMPRESSED are decompressed by libelf and returned raw by the oracle, so
  such files can only appear as an output difference.
- No result here is a claim about a production host. Nothing is sent anywhere;
  every input is written to a local file and read by a local process.

## Honesty rules, enforced on the way out

`engine/report.py` refuses to write a result that breaks these:

1. A pair counts as having found something only if the sanitizer build was run
   on that input and died with a sanitizer signature or a fatal signal.
2. Every finding carries a minimized reproducer that was re-run and still
   reproduces, with the signature and the code path from that run.
3. Strictness and output-only differences are never findings.
4. Every non-agree input has a triage record. If any disagreement was never
   run under the sanitizer build, `complete` is false and the summary says so.

## Classes

| class | meaning |
|---|---|
| `agree` | same verdict; when both accept, same canonical digest |
| `c_rejects_oracle_accepts` | the in-scope library is stricter |
| `oracle_rejects_c_accepts` | the in-scope library is laxer |
| `both_accept_diff_output` | both accept, decoded content differs |
| `c_faults` | the in-scope side died or timed out (kept out of `agree`) |
| `excluded` | one side could not judge the input (format variant it does not implement, over-limit) |

## Triage vocabulary

`memory_safety`, `strictness`, `output_only`, `fault_not_reproduced`
(fault without a sanitizer hit, e.g. a timeout), `asan_not_run`.

## Adding a parser

Copy a pair file in `pairs/`, change `id`, `family` (`zip`, `tiff` or `elf`),
the pinned url/sha256, the build recipe, the oracle command and the rule list.
No engine code changes. A new *format family* needs a probe in `harnesses/`, a
structural reader in `engine/formats/`, and a rule set in `engine/mutate.py`;
that is the only place this is not pure configuration, and it is the honest
limit of the design.

## Layout

```
engine/          pair loading, build, mutation, classification, minimization, report
engine/formats/  structural readers: zip central directory, TIFF IFD, ELF headers, PNG chunks
harnesses/       in-scope probes: zip_probe.c, tiff_probe.c, elf_probe.c, png_probe.c
oracles/         independent implementations: zipfile (Python), image/tiff, debug/elf, image/png (Go)
pairs/           one pair definition per file
tools/           elf_data_check.c, the sh_size measurement quoted in the ELF analysis
results/         result.json, build.json, summary.md per pair, plus the combined summary
work/            created at run time: downloaded tarballs, builds, probes, mutated inputs
```

Nothing in the repository points at an absolute path. The work directory
defaults to `work/` next to the repository, and `DIFFPARSE_WORK=/some/dir`
moves it.

## Usage

```
python3 -m engine build --pair libzip      # fetch, verify, build both variants
python3 -m engine run   --pair libzip      # mutate, classify, triage, report
python3 -m engine all                      # every pair, combined summary
python3 -m engine table                    # print the table above from result.json
python3 -m engine report                   # rebuild the combined summary
python3 -m engine selftest                 # engine's own tests
```

## Reproducing the table

From a clean checkout:

```
git clone <repository> diffparse && cd diffparse
python3 -m engine selftest
python3 -m engine all
python3 -m engine table
```

`all` builds each pair twice (plain and ASan+UBSan), compiles the probes and
the Go oracles, then runs 2000 mutants per pair and writes
`work/results/<pair>/{build.json,result.json,summary.md}` plus
`work/results/summary.md`. `table` prints the table above from those files, so
the numbers in this README can be regenerated rather than trusted.

What it needs: gcc, make, cmake, python3 3.8+ with the standard library only,
go 1.21+ (for the three Go oracles), zlib development headers, curl and tar.
The first run downloads four pinned tarballs and the `golang.org/x/image`
module, so it needs network once; after that everything is local. The build
takes a few minutes and the four runs take a few more.

The numbers above come from one run on one machine with the versions pinned in
`pairs/` and `oracles/go.mod`. A different Go toolchain or C compiler can move
them by a few inputs, because the oracles are the standard library's decoders.
Re-running `all` and `table` on the machine that hosts the repository is the
way to make the published table the local one.

## Volume run (24 Dec 2026)

2000 requested mutants per pair, seed 1, at most two rules per mutant. Mutants
that no rule could change are skipped, so the input counts below are slightly
under 2000. Every disagreement was re-run through the ASan+UBSan build.

| pair | in scope | oracle | inputs | agree | C stricter | C laxer | output differs | C faults | excluded | memory-safety | strictness | output-only |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| libzip | libzip 1.11.2 | cpython-zipfile | 1991 | 1595 | 320 | 76 | 0 | 0 | 0 | 0 | 396 | 0 |
| libtiff | libtiff 4.7.0 | go-image-tiff | 1983 | 1503 | 6 | 474 | 0 | 0 | 0 | 0 | 480 | 0 |
| elfutils | elfutils 0.197 | go-debug-elf | 1998 | 663 | 46 | 1184 | 105 | 0 | 0 | 0 | 1230 | 105 |
| libpng | libpng 1.6.44 | go-image-png | 1998 | 1907 | 0 | 91 | 0 | 0 | 0 | 0 | 91 | 0 |

Zero memory-safety findings across all four pairs: 7,970 mutated inputs, 2,302
disagreements, every one re-run under the sanitizer build, none of which made
it die. `complete` is true for all four.

Strictness by cause: libzip `c=open-error` 222, `c=read-error` 98,
`oracle=read-error` 76. libtiff `oracle=decode-error` 474 (part capability: the
Go decoder has no 4-bit grey/JPEG/OJPEG), `c=open-error` 5, `c=decode-error` 1.
elfutils `oracle=open-error` 989, `oracle=data-error` 195, `c=name-error` 46.
libpng `oracle=decode-error` 91.

The elfutils cluster is analysed in `results/elfutils/laxity-analysis.md`.

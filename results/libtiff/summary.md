# libtiff: libtiff 4.7.0 vs go-image-tiff

1983 mutated inputs from 4 seeds, 18.3 seconds. In-scope build: https://download.osgeo.org/libtiff/tiff-4.7.0.tar.gz.

## Classification

| class | count |
|---|---:|
| agree | 1503 |
| c_rejects_oracle_accepts | 6 |
| oracle_rejects_c_accepts | 474 |
| both_accept_diff_output | 0 |
| c_faults | 0 |
| excluded | 0 |

## Triage of every disagreement (sanitizer build)

| class | count |
|---|---:|
| memory_safety | 0 |
| strictness | 480 |
| output_only | 0 |
| fault_not_reproduced | 0 |
| asan_not_run | 0 |

## Memory-safety findings

None. No input made the sanitizer build die.

## Strictness, by cause

| class | count |
|---|---:|
| oracle=decode-error | 474 |
| c=open-error | 5 |
| c=decode-error | 1 |

## What this result does and does not prove

- It proves that these two independent implementations disagree on these inputs,
  and that each disagreement was re-run under ASan+UBSan.
- It does not prove that any input is a security bug. A strictness difference is
  a behaviour difference, not a memory-safety bug.
- It says nothing about inputs the mutator never produced. Coverage is bounded by
  the seed corpus and the rule list, both recorded above.

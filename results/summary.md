# Differential parsing engine: dry run

| pair | inputs | agree | c stricter | c laxer | output differs | c faults | excluded | memory-safety | strictness | output-only |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| elfutils | 400 | 128 | 7 | 236 | 29 | 0 | 0 | 0 | 243 | 29 |
| libtiff | 397 | 298 | 3 | 96 | 0 | 0 | 0 | 0 | 99 | 0 |
| libzip | 399 | 324 | 60 | 15 | 0 | 0 | 0 | 0 | 75 | 0 |

Memory-safety findings across all pairs: 0.

Every disagreement above was re-run under ASan+UBSan; strictness is never counted as a finding.

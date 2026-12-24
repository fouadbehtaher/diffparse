# libpng: libpng 1.6.44 vs go-image-png

1998 mutated inputs from 4 seeds, 13.7 seconds. In-scope build: https://download.sourceforge.net/libpng/libpng-1.6.44.tar.gz.

## Classification

| class | count |
|---|---:|
| agree | 1907 |
| c_rejects_oracle_accepts | 0 |
| oracle_rejects_c_accepts | 91 |
| both_accept_diff_output | 0 |
| c_faults | 0 |
| excluded | 0 |

## Triage of every disagreement (sanitizer build)

| class | count |
|---|---:|
| memory_safety | 0 |
| strictness | 91 |
| output_only | 0 |
| fault_not_reproduced | 0 |
| asan_not_run | 0 |

## Memory-safety findings

None. No input made the sanitizer build die.

## Strictness, by cause

| class | count |
|---|---:|
| oracle=decode-error | 91 |

## What this result does and does not prove

- It proves that these two independent implementations disagree on these inputs,
  and that each disagreement was re-run under ASan+UBSan.
- It does not prove that any input is a security bug. A strictness difference is
  a behaviour difference, not a memory-safety bug.
- It says nothing about inputs the mutator never produced. Coverage is bounded by
  the seed corpus and the rule list, both recorded above.

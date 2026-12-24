# libzip: libzip 1.11.2 vs cpython-zipfile

1991 mutated inputs from 4 seeds, 32.5 seconds. In-scope build: https://libzip.org/download/libzip-1.11.2.tar.gz.

## Classification

| class | count |
|---|---:|
| agree | 1595 |
| c_rejects_oracle_accepts | 320 |
| oracle_rejects_c_accepts | 76 |
| both_accept_diff_output | 0 |
| c_faults | 0 |
| excluded | 0 |

## Triage of every disagreement (sanitizer build)

| class | count |
|---|---:|
| memory_safety | 0 |
| strictness | 396 |
| output_only | 0 |
| fault_not_reproduced | 0 |
| asan_not_run | 0 |

## Memory-safety findings

None. No input made the sanitizer build die.

## Strictness, by cause

| class | count |
|---|---:|
| c=open-error | 222 |
| c=read-error | 98 |
| oracle=read-error | 76 |

## What this result does and does not prove

- It proves that these two independent implementations disagree on these inputs,
  and that each disagreement was re-run under ASan+UBSan.
- It does not prove that any input is a security bug. A strictness difference is
  a behaviour difference, not a memory-safety bug.
- It says nothing about inputs the mutator never produced. Coverage is bounded by
  the seed corpus and the rule list, both recorded above.

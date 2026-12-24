# elfutils: elfutils 0.197 vs go-debug-elf

1998 mutated inputs from 6 seeds, 20.6 seconds. In-scope build: https://mirrors.kernel.org/sourceware/elfutils/0.197/elfutils-0.197.tar.bz2.

## Classification

| class | count |
|---|---:|
| agree | 663 |
| c_rejects_oracle_accepts | 46 |
| oracle_rejects_c_accepts | 1184 |
| both_accept_diff_output | 105 |
| c_faults | 0 |
| excluded | 0 |

## Triage of every disagreement (sanitizer build)

| class | count |
|---|---:|
| memory_safety | 0 |
| strictness | 1230 |
| output_only | 105 |
| fault_not_reproduced | 0 |
| asan_not_run | 0 |

## Memory-safety findings

None. No input made the sanitizer build die.

## Strictness, by cause

| class | count |
|---|---:|
| oracle=open-error | 989 |
| oracle=data-error | 195 |
| c=name-error | 46 |

## What this result does and does not prove

- It proves that these two independent implementations disagree on these inputs,
  and that each disagreement was re-run under ASan+UBSan.
- It does not prove that any input is a security bug. A strictness difference is
  a behaviour difference, not a memory-safety bug.
- It says nothing about inputs the mutator never produced. Coverage is bounded by
  the seed corpus and the rule list, both recorded above.

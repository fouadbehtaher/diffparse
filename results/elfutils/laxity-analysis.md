# elfutils laxity cluster: what libelf accepts that Go refuses

2000-mutant run, 1998 usable inputs, seed 1. 1184 inputs are cases where libelf
accepted and Go's debug/elf refused; 989 of those refused at `elf.Open`. This
sorts those 989 by the invariant that was violated on the input libelf accepted.

| what is wrong with the file | inputs | libelf behaviour |
|---|---:|---|
| section header table past EOF (`e_shoff + e_shnum*e_shentsize > filesize`) | 567 | accepts, reports zero sections |
| `e_shentsize` not 40/64 (0, 1, 63, 65, 65535) | 283 | accepts, uses its own record size |
| program header table past EOF (`e_phoff + e_phnum*e_phentsize > filesize`) | 112 | accepts, `elf_getphdrnum` fails, probe skips phdrs |
| section `sh_offset + sh_size` past EOF | 66 | accepts, returns data for the section |
| `e_shstrndx >= e_shnum` | 63 | accepts, name lookup fails later |
| zero-size section of a non-empty type | 50 | accepts |
| `sh_offset` past EOF | 27 | accepts |
| `e_shstrndx = SHN_XINDEX` with no extended index | 1 | accepts |

631 of the 989 were accepted with zero sections reported.

## Three distinct behaviours

1. **`e_shnum` / `e_shoff` consistency is not validated.** libelf reads the
   header, then hands back a section count of zero instead of failing. This is
   the field it uses to decide how many sections exist, so the permissiveness
   changes what a caller sees rather than being ignored.
2. **`e_shentsize` is ignored.** libelf uses its own expected record size. This
   is a field it does *not* use, so the gap only bites a caller that reads
   `e_shentsize` from the header and walks the table itself.
3. **`sh_offset`/`sh_size` past EOF is accepted.** This is a field libelf does
   use, so it was measured directly (`tools/elf_data_check.c`, linked against
   the ASan+UBSan build): 65 inputs, 65 such sections, and libelf returned zero
   `Elf_Data` descriptors for every one of them. `gelf_getshdr` still reports
   the declared `sh_size` unchanged, but no bytes come back, so no case returns
   more than the file holds or any length that disagrees with what it hands
   over. No case crashed under ASan+UBSan.

## Is any of this a memory-safety lead?

Not in libelf. Every one of the 989 inputs was re-run through the ASan+UBSan
build and none of them made it die, and the direct measurement of the 65
section-past-EOF cases shows libelf returns no data at all for a section it
cannot back with file bytes. No memory-safety finding came out of the cluster,
and the whole session's run has zero. The realistic
exposure is a *caller* that trusts `sh_offset`/`sh_size`/`e_shnum` without
bounds-checking them, which is a class of bug in downstream tools, not in
libelf. Turning that into a finding would need a harness that reads the header
values and acts on them the way a real consumer does, and that is a different
experiment from this one.

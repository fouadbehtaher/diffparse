/* In-scope probe for the elf family: elfutils libelf (no libdw).
 * Digest: per section (index 1..n-1) name \0 type \0 size \0 flags \0
 * data \x01 datalen \x02 ; then per program header type \0 offset \0 filesz
 * \x02. FNV-1a 64. SHT_NOBITS contributes no data bytes. */
#include "probe_common.h"
#include <fcntl.h>
#include <unistd.h>
#include <elf.h>
#include <libelf.h>
#include <gelf.h>

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <file>\n", argv[0]); return 2; }
    if (elf_version(EV_CURRENT) == EV_NONE) { emit("reject", "libelf-init", 0, NULL, NULL); return 0; }
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) { emit("reject", "open-error", 0, NULL, NULL); return 0; }
    trace("elf_begin");
    Elf *e = elf_begin(fd, ELF_C_READ, NULL);
    if (!e) { emit("reject", "elf_begin-error", 0, NULL, NULL); close(fd); return 0; }
    GElf_Ehdr eh;
    if (!gelf_getehdr(e, &eh)) { emit("reject", "ehdr-error", 0, NULL, NULL); elf_end(e); close(fd); return 0; }
    size_t shnum = 0, shstrndx = 0;
    if (elf_getshdrnum(e, &shnum) != 0) { emit("reject", "shnum-error", 0, NULL, NULL); elf_end(e); close(fd); return 0; }
    if (elf_getshdrstrndx(e, &shstrndx) != 0) { emit("reject", "shstrndx-error", 0, NULL, NULL); elf_end(e); close(fd); return 0; }
    Fnv f; fnv_init(&f);
    long long objs = 0;
    for (size_t i = 1; i < shnum; i++) {
        Elf_Scn *scn = elf_getscn(e, i);
        if (!scn) { emit("reject", "scn-error", objs, NULL, NULL); elf_end(e); close(fd); return 0; }
        GElf_Shdr sh;
        if (!gelf_getshdr(scn, &sh)) { emit("reject", "shdr-error", objs, NULL, NULL); elf_end(e); close(fd); return 0; }
        const char *name = elf_strptr(e, shstrndx, sh.sh_name);
        if (!name) { emit("reject", "name-error", objs, NULL, NULL); elf_end(e); close(fd); return 0; }
        fnv_bytes(&f, name, strlen(name)); fnv_sep(&f, 0);
        fnv_u64(&f, (unsigned long long)sh.sh_type); fnv_sep(&f, 0);
        fnv_u64(&f, (unsigned long long)sh.sh_size); fnv_sep(&f, 0);
        fnv_u64(&f, (unsigned long long)sh.sh_flags); fnv_sep(&f, 0);
        Fnv d; fnv_init(&d);
        unsigned long long got = 0;
        if (sh.sh_type != SHT_NOBITS) {
            trace("elf_getdata %zu %s", i, name);
            Elf_Data *data = NULL;
            while ((data = elf_getdata(scn, data)) != NULL) {
                if (!data->d_buf || data->d_size == 0) continue;
                fnv_bytes(&d, data->d_buf, data->d_size);
                got += data->d_size;
            }
        }
        fnv_u64(&f, d.h); fnv_sep(&f, 1);
        fnv_u64(&f, got); fnv_sep(&f, 2);
        objs++;
    }
    size_t phnum = 0;
    if (elf_getphdrnum(e, &phnum) == 0) {
        for (size_t i = 0; i < phnum; i++) {
            GElf_Phdr ph;
            if (!gelf_getphdr(e, i, &ph)) { emit("reject", "phdr-error", objs, NULL, NULL); elf_end(e); close(fd); return 0; }
            fnv_u64(&f, (unsigned long long)ph.p_type); fnv_sep(&f, 0);
            fnv_u64(&f, (unsigned long long)ph.p_offset); fnv_sep(&f, 0);
            fnv_u64(&f, (unsigned long long)ph.p_filesz); fnv_sep(&f, 2);
        }
    }
    char det[96]; snprintf(det, sizeof det, "{\"sections\":%lld,\"phdrs\":%zu}", objs, phnum);
    emit("accept", "ok", objs, &f, det);
    elf_end(e);
    close(fd);
    return 0;
}

/* Measurement: for a section whose sh_offset+sh_size runs past EOF, what does
 * libelf actually hand back? Prints one line per section:
 *   index name sh_offset sh_size returned_dsize ndescr past_eof overrun
 * "overrun" is how many bytes the returned data claims beyond the file's end. */
#include <elf.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <elf>\n", argv[0]); return 2; }
    struct stat st;
    if (stat(argv[1], &st) != 0) { perror("stat"); return 2; }
    unsigned long long fsz = (unsigned long long)st.st_size;
    if (elf_version(EV_CURRENT) == EV_NONE) return 2;
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) { perror("open"); return 2; }
    Elf *e = elf_begin(fd, ELF_C_READ, NULL);
    if (!e) { printf("RESULT begin-failed\n"); return 0; }
    size_t shnum = 0, shstrndx = 0;
    if (elf_getshdrnum(e, &shnum) != 0) { printf("RESULT shnum-failed\n"); elf_end(e); return 0; }
    if (elf_getshdrstrndx(e, &shstrndx) != 0) { printf("RESULT shstrndx-failed\n"); elf_end(e); return 0; }
    for (size_t i = 1; i < shnum; i++) {
        Elf_Scn *scn = elf_getscn(e, i);
        if (!scn) continue;
        GElf_Shdr sh;
        if (!gelf_getshdr(scn, &sh)) continue;
        const char *name = elf_strptr(e, shstrndx, sh.sh_name);
        if (!name) name = "?";
        if (sh.sh_type == SHT_NOBITS) continue;
        if (sh.sh_offset + sh.sh_size <= fsz) continue;   /* only the cases in question */
        unsigned long long got = 0; int nd = 0; int nullbuf = 0;
        Elf_Data *d = NULL;
        while ((d = elf_getdata(scn, d)) != NULL) {
            nd++;
            if (!d->d_buf) nullbuf++;
            got += (unsigned long long)d->d_size;
        }
        unsigned long long avail = (sh.sh_offset < fsz) ? fsz - sh.sh_offset : 0;
        long long over = (long long)got - (long long)avail;
        printf("%zu %s off=%llu size=%llu avail=%llu returned=%llu ndescr=%d nullbuf=%d overrun=%lld\n",
               i, name, (unsigned long long)sh.sh_offset, (unsigned long long)sh.sh_size,
               avail, got, nd, nullbuf, over);
    }
    elf_end(e);
    close(fd);
    return 0;
}

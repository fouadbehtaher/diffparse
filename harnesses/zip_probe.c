/* In-scope probe for the zip family: libzip, read-only, no consistency flag.
 * Digest: per central-directory entry, in order: name \0 usize \0 crc8hex \0
 * data \x01 datalen \x02  -- FNV-1a 64 over the concatenation. */
#include "probe_common.h"
#include <zip.h>
#include <errno.h>

#define CHUNK (64 * 1024)

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <file>\n", argv[0]); return 2; }
    long long max_entry = env_limit("DIFF_MAX_ENTRY_BYTES", 64LL * 1024 * 1024);
    long long max_total = env_limit("DIFF_MAX_TOTAL_BYTES", 256LL * 1024 * 1024);
    int err = 0;
    trace("zip_open");
    zip_t *z = zip_open(argv[1], ZIP_RDONLY, &err);
    if (!z) {
        char buf[64]; snprintf(buf, sizeof buf, "{\"zip_error\":%d}", err);
        emit("reject", "open-error", 0, NULL, buf);
        return 0;
    }
    zip_int64_t n = zip_get_num_entries(z, 0);
    if (n < 0) { emit("reject", "entry-count-error", 0, NULL, NULL); zip_close(z); return 0; }
    Fnv f; fnv_init(&f);
    unsigned char *buf = malloc(CHUNK);
    if (!buf) { emit("reject", "oom", 0, NULL, NULL); zip_close(z); return 0; }
    long long total = 0;
    for (zip_int64_t i = 0; i < n; i++) {
        const char *name = zip_get_name(z, i, ZIP_FL_ENC_GUESS);
        if (!name) { emit("reject", "bad-name", i, NULL, NULL); free(buf); zip_close(z); return 0; }
        zip_stat_t st;
        if (zip_stat_index(z, i, 0, &st) < 0) {
            emit("reject", "stat-error", i, NULL, NULL); free(buf); zip_close(z); return 0;
        }
        trace("zip_fopen_index %lld %s", (long long)i, name);
        zip_file_t *zf = zip_fopen_index(z, i, 0);
        if (!zf) { emit("reject", "fopen-error", i, NULL, NULL); free(buf); zip_close(z); return 0; }
        Fnv data; fnv_init(&data);
        long long got = 0;
        for (;;) {
            zip_int64_t r = zip_fread(zf, buf, CHUNK);
            if (r < 0) { emit("reject", "read-error", i, NULL, NULL); zip_fclose(zf); free(buf); zip_close(z); return 0; }
            if (r == 0) break;
            got += r;
            if (got > max_entry || total + got > max_total) {
                emit("unsupported", "over-limit", i, NULL, NULL);
                zip_fclose(zf); free(buf); zip_close(z); return 0;
            }
            fnv_bytes(&data, buf, (size_t)r);
        }
        if (zip_fclose(zf) != 0) { emit("reject", "close-error", i, NULL, NULL); free(buf); zip_close(z); return 0; }
        total += got;
        fnv_bytes(&f, name, strlen(name)); fnv_sep(&f, 0);
        fnv_u64(&f, (unsigned long long)st.size); fnv_sep(&f, 0);
        char crc[16]; snprintf(crc, sizeof crc, "%08x", (unsigned)st.crc);
        fnv_bytes(&f, crc, strlen(crc)); fnv_sep(&f, 0);
        fnv_u64(&f, data.h); fnv_sep(&f, 1);
        fnv_u64(&f, (unsigned long long)got); fnv_sep(&f, 2);
    }
    char det[64]; snprintf(det, sizeof det, "{\"entries\":%lld}", (long long)n);
    emit("accept", "ok", (long long)n, &f, det);
    free(buf);
    zip_close(z);
    return 0;
}

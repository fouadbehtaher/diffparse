/* Shared by every in-scope harness: FNV-1a 64 digest + one-line JSON out. */
#ifndef PROBE_COMMON_H
#define PROBE_COMMON_H
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <stdarg.h>

typedef struct { uint64_t h; unsigned long long n; } Fnv;
static void fnv_init(Fnv *f) { f->h = 1469598103934665603ULL; f->n = 0; }
static void fnv_bytes(Fnv *f, const void *p, size_t len) {
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < len; i++) { f->h ^= b[i]; f->h *= 1099511628211ULL; }
    f->n += len;
}
static void fnv_u64(Fnv *f, unsigned long long v) {
    char buf[32]; int n = snprintf(buf, sizeof buf, "%llu", v); fnv_bytes(f, buf, (size_t)n);
}
static void fnv_str(Fnv *f, const char *s) { fnv_bytes(f, s, strlen(s)); }
static void fnv_sep(Fnv *f, unsigned char c) { fnv_bytes(f, &c, 1); }

static long long env_limit(const char *name, long long dflt) {
    const char *v = getenv(name);
    if (!v || !*v) return dflt;
    char *end = NULL; long long r = strtoll(v, &end, 10);
    return (end && *end == '\0' && r > 0) ? r : dflt;
}

static void emit(const char *status, const char *reason, long long objects,
                 Fnv *f, const char *detail) {
    char dig[24] = "";
    if (f) snprintf(dig, sizeof dig, "%016llx", (unsigned long long)f->h);
    printf("{\"status\":\"%s\",\"reason\":\"%s\",\"objects\":%lld,\"digest\":\"%s\",\"detail\":%s}\n",
           status, reason, objects, dig, detail ? detail : "{}");
    fflush(stdout);
}
/* trace lines go to stderr and are flushed at once, so a crash keeps them */
static void trace(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void trace(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
    fputc('\n', stderr); fflush(stderr);
}
#endif

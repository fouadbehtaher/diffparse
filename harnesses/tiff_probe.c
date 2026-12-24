/* In-scope probe for the tiff family: libtiff, first directory only.
 * Digest: w \0 h \0 raster(RGB bytes per pixel, non-premultiplied)
 * \x01 rasterlen \x02, FNV-1a 64. Tag values are reported in detail, not
 * digested, because the oracle cannot read them. */
#include "probe_common.h"
#include <tiffio.h>

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <file>\n", argv[0]); return 2; }
    long long max_pixels = env_limit("DIFF_MAX_PIXELS", 67108864LL);
    trace("TIFFOpen");
    TIFF *t = TIFFOpen(argv[1], "r");
    if (!t) { emit("reject", "open-error", 0, NULL, NULL); return 0; }
    uint32_t w = 0, h = 0;
    uint16_t bps = 1, spp = 1, photometric = 0, compression = 1;
    if (!TIFFGetField(t, TIFFTAG_IMAGEWIDTH, &w) || !TIFFGetField(t, TIFFTAG_IMAGELENGTH, &h)) {
        emit("reject", "missing-dimensions", 0, NULL, NULL); TIFFClose(t); return 0;
    }
    TIFFGetFieldDefaulted(t, TIFFTAG_BITSPERSAMPLE, &bps);
    TIFFGetFieldDefaulted(t, TIFFTAG_SAMPLESPERPIXEL, &spp);
    TIFFGetFieldDefaulted(t, TIFFTAG_PHOTOMETRIC, &photometric);
    TIFFGetFieldDefaulted(t, TIFFTAG_COMPRESSION, &compression);
    if (w == 0 || h == 0 || (long long)w * (long long)h > max_pixels) {
        emit("unsupported", "over-limit", 0, NULL, NULL); TIFFClose(t); return 0;
    }
    uint32_t *raster = (uint32_t *)_TIFFmalloc((tmsize_t)((size_t)w * h * 4));
    if (!raster) { emit("unsupported", "over-limit", 0, NULL, NULL); TIFFClose(t); return 0; }
    trace("TIFFReadRGBAImageOriented %u %u", w, h);
    if (!TIFFReadRGBAImageOriented(t, w, h, raster, ORIENTATION_TOPLEFT, 0)) {
        _TIFFfree(raster); emit("reject", "decode-error", 0, NULL, NULL); TIFFClose(t); return 0;
    }
    Fnv f; fnv_init(&f);
    fnv_u64(&f, w); fnv_sep(&f, 0);
    fnv_u64(&f, h); fnv_sep(&f, 0);
    /* memory order of a TIFF RGBA pixel is R,G,B,A: feed the first three */
    const unsigned char *b = (const unsigned char *)raster;
    size_t n = (size_t)w * h;
    for (size_t i = 0; i < n; i++) {
        fnv_bytes(&f, b + i * 4, 3);
    }
    fnv_sep(&f, 1);
    fnv_u64(&f, (unsigned long long)n * 3); fnv_sep(&f, 2);
    char det[160]; snprintf(det, sizeof det,
        "{\"width\":%u,\"height\":%u,\"spp\":%u,\"bps\":%u,\"photometric\":%u,\"compression\":%u}",
        w, h, spp, bps, photometric, compression);
    emit("accept", "ok", 1, &f, det);
    _TIFFfree(raster);
    TIFFClose(t);
    return 0;
}

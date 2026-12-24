/* In-scope probe for the png family: libpng's simplified API.
 * Digest: w \0 h \0 RGBA bytes per pixel \x01 rasterlen \x02, FNV-1a 64. */
#include "probe_common.h"
#include <png.h>

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <file>\n", argv[0]); return 2; }
    long long max_pixels = env_limit("DIFF_MAX_PIXELS", 16777216LL);
    png_image img;
    memset(&img, 0, sizeof img);
    img.version = PNG_IMAGE_VERSION;
    trace("png_image_begin_read_from_file");
    if (!png_image_begin_read_from_file(&img, argv[1])) {
        emit("reject", "open-error", 0, NULL, NULL);
        return 0;
    }
    img.format = PNG_FORMAT_RGBA;
    if (img.width == 0 || img.height == 0 ||
        (long long)img.width * (long long)img.height > max_pixels) {
        png_image_free(&img);
        emit("unsupported", "over-limit", 0, NULL, NULL);
        return 0;
    }
    size_t size = PNG_IMAGE_SIZE(img);
    unsigned char *buf = malloc(size ? size : 1);
    if (!buf) { png_image_free(&img); emit("unsupported", "over-limit", 0, NULL, NULL); return 0; }
    trace("png_image_finish_read %u %u", img.width, img.height);
    if (!png_image_finish_read(&img, NULL, buf, 0, NULL)) {
        free(buf); png_image_free(&img);
        emit("reject", "decode-error", 0, NULL, NULL);
        return 0;
    }
    Fnv f; fnv_init(&f);
    fnv_u64(&f, img.width); fnv_sep(&f, 0);
    fnv_u64(&f, img.height); fnv_sep(&f, 0);
    fnv_bytes(&f, buf, size);
    fnv_sep(&f, 1);
    fnv_u64(&f, (unsigned long long)size); fnv_sep(&f, 2);
    char det[96]; snprintf(det, sizeof det, "{\"width\":%u,\"height\":%u}", img.width, img.height);
    emit("accept", "ok", 1, &f, det);
    free(buf);
    png_image_free(&img);
    return 0;
}

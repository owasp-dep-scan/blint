#include <string.h>
#include <stdlib.h>

int copy_name(char *dst, const char *src, size_t n) {
    memcpy(dst, src, n);
    return (int)strlen(dst);
}

char *dup_name(const char *src) {
    size_t n = strlen(src) + 1;
    char *out = malloc(n);
    if (out) {
        copy_name(out, src, n);
    }
    return out;
}

/* A stand-in for a statically linked runtime that defines fortify-style
 * wrappers of its own: compiler_rt's __stack_chk_fail, the sanitizer
 * interceptors (___interceptor___memcpy_chk) and mingw-w64's libssp all
 * define __*_chk functions whether or not the program ever runs one.
 * The chk-def fixtures link this in so a wrapper definition exists, and
 * only the chk-call fixture's main calls it.
 */
#include <stddef.h>

void *__memcpy_chk(void *dest, const void *src, size_t len, size_t dest_len) {
    if (len > dest_len) {
        return 0;
    }
    unsigned char *d = dest;
    const unsigned char *s = src;
    for (size_t i = 0; i < len; i++) {
        d[i] = s[i];
    }
    return dest;
}

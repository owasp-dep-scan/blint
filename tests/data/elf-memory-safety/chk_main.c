/* Main for the chk-def / chk-call twin fixtures. CHK_CALL selects the twin
 * that calls the runtime's __memcpy_chk; the default build keeps the
 * definition uncalled, which is the shape a statically linked sanitizer
 * runtime leaves in an unfortified program. The length comes from argv, so
 * no build folds the copy into constants.
 */
#include <stddef.h>
#include <stdio.h>

#ifdef CHK_CALL
extern void *__memcpy_chk(void *dest, const void *src, size_t len, size_t dest_len);
#endif

static char sink[64];

int main(int argc, char **argv) {
    const char *src = argc > 1 ? argv[1] : "hello fixtures";
    size_t len = 0;
    while (src[len]) {
        len++;
    }
    if (len > sizeof(sink) - 1) {
        len = sizeof(sink) - 1;
    }
#ifdef CHK_CALL
    __memcpy_chk(sink, src, len, sizeof(sink));
#else
    for (size_t i = 0; i < len; i++) {
        sink[i] = src[i];
    }
#endif
    printf("%s\n", sink);
    return 0;
}

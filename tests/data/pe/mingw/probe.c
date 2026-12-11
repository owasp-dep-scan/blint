/* Source for the mingw PE fact fixtures (see README.md beside the binaries).
 *
 * WITH_CANARY builds a frame that -fstack-protector-strong instruments, so
 * the program calls the statically linked __stack_chk_fail. WITH_FORTIFY
 * keeps a strcpy with a known destination size, which _FORTIFY_SOURCE=2
 * routes through the statically linked __strcpy_chk. The plain build does
 * neither, which is what mingw's CRT still links into every image whether
 * or not any function reaches the wrappers. The length comes from argv so
 * no build folds the copy into constants.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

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
    for (size_t i = 0; i < len; i++) {
        sink[i] = src[i];
    }
#ifdef WITH_CANARY
    char local[32];
    memcpy(local, src, len < sizeof(local) ? len : sizeof(local));
    printf("%s %s\n", sink, local);
#endif
#ifdef WITH_FORTIFY
    char target[32];
    strcpy(target, src);
    printf("%s %s\n", sink, target);
#endif
    printf("%s\n", sink);
    return 0;
}

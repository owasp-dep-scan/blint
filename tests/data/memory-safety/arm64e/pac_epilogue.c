/* A double free whose second free() is the tail call of an arm64e
 * epilogue, written for the blint memory-safety tests (MIT). arm64e
 * authenticates the return address (autibsp), checks it (eor, tbz over
 * brk #0xc471) and only then branches to free() through __auth_stubs. The
 * arm64 build of the same source ends in a plain `b free` through __stubs.
 * Built with: xcrun clang -arch <arm64|arm64e> -O1 -fno-builtin -dynamiclib
 * (-fno-builtin keeps clang from deleting the malloc and free pair). */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
__attribute__((noinline)) int bad_copy(const char *s){ char b[8]; memcpy(b, s, 64); return b[1]; }
__attribute__((noinline)) int bad_snprintf(const char *s){ char b[8]; snprintf(b, 64, "%s", s); return b[1]; }
__attribute__((noinline)) void bad_df(void){ char *p = malloc(8); free(p); free(p); }

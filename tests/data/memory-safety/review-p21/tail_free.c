/* Built with zig 0.17.1:
 *   zig cc -target x86_64-linux-gnu -O2 -fno-plt -fno-builtin -shared -g0 \
 *     -o tail_free_x86_64.so tail_free.c
 *   zig cc -target aarch64-linux-gnu -O2 -fno-plt -fno-builtin -shared -g0 \
 *     -o tail_free_aarch64.so tail_free.c
 * -fno-plt makes each free call read its GOT slot; the second free in
 * each function becomes a tail jump through a register that holds the
 * slot (x86_64 `jmpq *%rax`, a copy of %r14; aarch64 `br x1`).
 * -fno-builtin keeps the malloc/free pairs the optimiser would remove. */
#include <stdlib.h>
__attribute__((noinline)) void bad_tail_df(void) { char *p = malloc(8); free(p); free(p); }
__attribute__((noinline)) void good_tail_free(void) { char *p = malloc(8); char *q = malloc(8); free(p); free(q); }

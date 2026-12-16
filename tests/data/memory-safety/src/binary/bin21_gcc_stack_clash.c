/* Variable-length arrays in loops, built by GCC with
 * -fstack-clash-protection as well as by the other toolchains. The
 * protection puts a probe loop in front of each allocation that moves
 * the stack pointer one page at a time, so the stack pointer at the
 * allocation differs between iterations even though the back edge
 * restores it. The variable-length arrays must stay silent; the
 * alloca in a loop is the defect beside them. */
#include <stddef.h>
#include <string.h>

volatile size_t next_size21 = 16;

__attribute__((noinline)) size_t get_size21(void)
{
    size_t n = next_size21;
    return n > 0 && n < 4096 ? n : 16;
}

__attribute__((noinline)) void use21(void *p)
{
    volatile char *c = p;
    (void)c[0];
}

void good_vla_loop21(int k)
{
    for (int i = 0; i < k; i++) {
        size_t n = get_size21();
        char v[n]; /* @nofinding */
        memset(v, 0, n);
        use21(v);
    }
}

void good_vla_while21(void)
{
    size_t n;
    while ((n = get_size21()) != 16) {
        char v[n]; /* @nofinding */
        use21(v);
    }
}

void good_vla_two21(int k)
{
    for (int i = 0; i < k; i++) {
        char v[get_size21()]; /* @nofinding */
        char w[get_size21()]; /* @nofinding */
        use21(v);
        use21(w);
    }
}

void good_vla_retry21(void)
{
    int tries = 0;
again: {
    char v[get_size21()]; /* @nofinding */
    use21(v);
    if (v[0] && ++tries < 3)
        goto again;
}
}

void bad_alloca_loop21(int k)
{
    for (int i = 0; i < k; i++) {
        char *p = __builtin_alloca(get_size21()); /* @expect cwe=770 kind=alloca-in-loop sink=alloca needs=loop-carried */
        use21(p);
    }
}

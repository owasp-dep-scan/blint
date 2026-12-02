/* Interprocedural copies and stack allocations sized by the caller.
 *
 * The copy happens in a helper, so the destination's extent is known only in
 * the caller and the size only reaches memcpy through the helper's parameter.
 * alloca and variable-length arrays move the stack pointer by an amount the
 * caller controls. */
#include <stddef.h>
#include <string.h>

__attribute__((noinline)) void copy_bytes(char *dst, const char *src, size_t n)
{
    memcpy(dst, src, n); /* @nofinding */
}

__attribute__((noinline)) void consume_buf(const char *p, size_t n)
{
    volatile char c = n ? p[n - 1] : 0;
    (void)c;
}

void bad_helper_overflow(const char *in)
{
    char buf[16];
    copy_bytes(buf, in, 64); /* @expect cwe=121 kind=stack-buffer-overflow sink=copy_bytes needs=interproc frame-layout */
    consume_buf(buf, sizeof(buf));
}

void good_helper_fits(const char *in)
{
    char buf[16];
    copy_bytes(buf, in, sizeof(buf)); /* @nofinding */
    consume_buf(buf, sizeof(buf));
}

void bad_alloca_unbounded(const char *in, size_t n)
{
    char *tmp = __builtin_alloca(n); /* @expect cwe=789 kind=unbounded-stack-alloc sink=alloca */
    memcpy(tmp, in, n);
    consume_buf(tmp, n);
}

void good_alloca_bounded(const char *in, size_t n)
{
    if (n == 0 || n > 256)
        return;
    char *tmp = __builtin_alloca(n); /* @nofinding */
    memcpy(tmp, in, n);
    consume_buf(tmp, n);
}

void bad_vla_unbounded(const char *in, size_t n)
{
    char tmp[n + 1]; /* @expect cwe=789 kind=unbounded-stack-alloc sink=vla */
    memcpy(tmp, in, n);
    tmp[n] = 0;
    consume_buf(tmp, n + 1);
}

void good_vla_bounded(const char *in, size_t n)
{
    if (n > 128)
        return;
    char tmp[n + 1]; /* @nofinding */
    memcpy(tmp, in, n);
    tmp[n] = 0;
    consume_buf(tmp, n + 1);
}

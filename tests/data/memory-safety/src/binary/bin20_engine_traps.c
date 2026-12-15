/* Soundness traps for the engine's input values: bytes a known input
 * call fills keep the flag through the stores, loads and operations an
 * optimising compiler emits for them, and values that never came from
 * outside the process stay unflagged, however the frame around them is
 * written. The functions carry no detector expectation; the engine
 * tests in test_memsafe_input_values.py read their states. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

volatile long opaque_e20;

__attribute__((noinline)) long opaque_value_e20(void)
{
    return opaque_e20;
}

__attribute__((noinline)) void opaque_call_e20(void)
{
    opaque_e20++;
}

/* A loop counter beside an array the loop fills with input at an index
 * the input chooses: the counter is not input. */
int noinput_counter_after_indexed_store_e20(int fd)
{
    int vals[8] = {0};
    unsigned char b[8];
    int i;
    if (read(fd, b, sizeof b) != (ssize_t)sizeof b)
        return 0;
    for (i = 0; i < 8; i++)
        vals[b[i] & 7] = b[i];
    opaque_e20 = vals[3];
    return i;
}

/* A local written before an input call with an unknown length: the
 * local is not part of the buffer the call fills. */
long noinput_local_after_fread_e20(FILE *f, size_t n)
{
    long y = opaque_value_e20();
    char buf[16];
    if (n > sizeof buf)
        n = sizeof buf;
    if (fread(buf, 1, n, f) == 0)
        return 0;
    opaque_e20 = buf[0];
    return y;
}

long noinput_local_after_scanf_e20(void)
{
    long y = opaque_value_e20();
    int x = 0;
    if (scanf("%d", &x) != 1)
        return 0;
    opaque_e20 = x;
    return y;
}

/* Overwriting one byte of an input buffer leaves the rest input. */
int input_after_partial_overwrite_e20(int fd)
{
    char buf[64];
    if (read(fd, buf, sizeof buf) <= 0)
        return 0;
    buf[63] = 0;
    return buf[0];
}

/* A store at an index the engine cannot bound may miss byte 0. */
int input_after_unknown_index_store_e20(int fd, int i)
{
    char buf[64];
    if (read(fd, buf, sizeof buf) <= 0)
        return 0;
    buf[i & 63] = 0;
    return buf[0];
}

int input_unknown_index_load_e20(int fd, int i)
{
    char buf[64];
    if (read(fd, buf, sizeof buf) <= 0)
        return 0;
    return buf[i & 63];
}

/* A call that may write anywhere need not overwrite the heap bytes. */
int input_heap_after_call_e20(int fd)
{
    unsigned char *p = malloc(32);
    int r;
    if (p == NULL)
        return 0;
    if (read(fd, p, 32) <= 0) {
        free(p);
        return 0;
    }
    opaque_call_e20();
    r = p[0];
    free(p);
    return r;
}

int input_xor_e20(int fd)
{
    unsigned char b[4];
    if (read(fd, b, sizeof b) <= 0)
        return 0;
    return b[2] ^ 0x55;
}

int input_decrement_e20(int fd)
{
    unsigned char b[4];
    int v;
    if (read(fd, b, sizeof b) <= 0)
        return 0;
    v = b[0];
    v--;
    return v;
}

int input_param_plus_one_e20(int x)
{
    return x + 1;
}

int input_param_times_three_e20(int x)
{
    return x * 3;
}

/* The copy goes through a vector register at O0 on AArch64. */
int input_memcpy_e20(int fd)
{
    char a[16], b[16];
    if (read(fd, a, sizeof a) <= 0)
        return 0;
    memcpy(b, a, sizeof b);
    return b[3];
}

/* The byte swap is unmodelled; its result keeps the flag. */
uint32_t input_byte_swap_e20(int fd)
{
    uint32_t v;
    if (read(fd, &v, sizeof v) != (ssize_t)sizeof v)
        return 0;
    return __builtin_bswap32(v);
}

/* The flag reaches the returned value only on the second trip around
 * the loop, through two back edges. */
int input_through_loop_e20(int fd, int n)
{
    int older = 0, newer = 0;
    unsigned char b[1];
    for (int i = 0; i < n; i++) {
        older = newer;
        if (read(fd, b, 1) == 1)
            newer = b[0];
    }
    return older;
}

#if defined(__ELF__)
#define PROTECTED_E20 __attribute__((visibility("protected"), noinline))
#else
#define PROTECTED_E20 __attribute__((noinline))
#endif

/* Exported but bound locally: their parameters are input to outside
 * callers only, so their summaries pass no input to this binary's own
 * callers. */
PROTECTED_E20 int scale_e20(int x)
{
    return x * 3;
}

PROTECTED_E20 void copy_byte_e20(char *d, const char *s)
{
    *d = *s;
}

static const char constant_text_e20[4] = "abc";

static __attribute__((noinline)) int internal_user_e20(void)
{
    char c = 0;
    copy_byte_e20(&c, constant_text_e20);
    return c + scale_e20(5);
}

int noinput_internal_caller_e20(void)
{
    return internal_user_e20();
}

/* Only a byte store of zero that runs on every path terminates. */
struct counted_e20 {
    char name[8];
    int count;
};

void reset_count_e20(struct counted_e20 *s)
{
    s->count = 0;
}

void maybe_terminate_e20(char *b, int c)
{
    if (c)
        b[0] = 0;
}

void terminate_first_e20(char *b, int n)
{
    b[0] = 0;
    b[1] = (char)n;
}

/* The reads a callee makes through a parameter count toward the
 * caller's read extent. */
static __attribute__((noinline)) int sum8_e20(const char *p)
{
    int s = 0;
    for (int i = 0; i < 8; i++)
        s += p[i];
    return s;
}

int read_through_callee_e20(const char *p)
{
    return p[0] + sum8_e20(p);
}

int read_through_memcmp_e20(const char *p, const char *q)
{
    return p[0] + memcmp(p, q, 16);
}

/* sscanf converts memory: its outputs are input only when the string
 * it parses is. */
int noinput_sscanf_constant_e20(void)
{
    int x = 0;
    if (sscanf("42", "%d", &x) != 1)
        return 0;
    return x;
}

int input_sscanf_from_read_e20(int fd)
{
    char buf[16];
    int x = 0;
    ssize_t got = read(fd, buf, sizeof buf - 1);
    if (got <= 0)
        return 0;
    buf[got] = 0;
    if (sscanf(buf, "%d", &x) != 1)
        return 0;
    return x;
}

#if !defined(_WIN32) && !defined(__wasi__)
/* getline fills the buffer its first argument points to. */
int input_getline_e20(FILE *f)
{
    char *line = NULL;
    size_t cap = 0;
    int r;
    if (getline(&line, &cap, f) <= 0) {
        free(line);
        return 0;
    }
    r = line[0];
    free(line);
    return r;
}
#endif

/* Soundness traps for STR-001, COPY-005, STACK-003 and IDX-003: correct
 * look-alikes that must stay silent, beside the defects in shapes each
 * rule must still report. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const void *volatile sink20;

__attribute__((noinline)) void use_ptr20(const void *p)
{
    sink20 = p;
}

volatile char last_byte20;

__attribute__((noinline)) void read_buf20(const char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        last_byte20 = p[i];
}

__attribute__((noinline)) size_t next_size20(void)
{
    static volatile size_t n = 24;
    return n;
}

__attribute__((noinline)) int next_char20(void)
{
    static volatile int c = 'a';
    return c;
}

/* -- STR-001 ------------------------------------------------------------------- */

char *good_strlen_memcpy_exact20(const char *s)
{
    size_t n = strlen(s);
    char *p = malloc(n);
    if (p == NULL)
        return NULL;
    memcpy(p, s, n); /* @nofinding: fills the allocation exactly, no terminator */
    return p;
}

char *good_strlen_strncpy_exact20(const char *s)
{
    size_t n = strlen(s);
    char *p = malloc(n);
    if (p == NULL)
        return NULL;
    strncpy(p, s, n); /* @nofinding */
    return p;
}

char *good_strlen_memcpy_prefix20(const char *s)
{
    size_t n = strlen(s);
    char *p = malloc(n);
    if (p == NULL || n < 4)
        return p;
    memcpy(p, s, 4); /* @nofinding */
    return p;
}

char *good_strlen_of_other20(const char *s, const char *t)
{
    char *p = malloc(strlen(t));
    if (p == NULL)
        return NULL;
    memcpy(p, s, strlen(t)); /* @nofinding */
    return p;
}

char *good_strlen_doubled20(const char *s)
{
    size_t n = strlen(s);
    char *p = malloc(2 * n + 1);
    if (p == NULL)
        return NULL;
    strcpy(p, s); /* @nofinding */
    return p;
}

char *good_strlen_realloc_grows20(const char *s)
{
    char *p = malloc(strlen(s));
    if (p == NULL)
        return NULL;
    char *q = realloc(p, strlen(s) + 1);
    if (q == NULL) {
        free(p);
        return NULL;
    }
    strcpy(q, s); /* @nofinding */
    return q;
}

char *good_strlen_loop_plus_one20(char **items, int count)
{
    char *last = NULL;
    for (int i = 0; i < count; i++) {
        char *p = malloc(strlen(items[i]) + 1);
        if (p == NULL)
            return last;
        strcpy(p, items[i]); /* @nofinding */
        use_ptr20(p);
        last = p;
    }
    return last;
}

char *bad_strlen_memcpy_terminator20(const char *s)
{
    size_t n = strlen(s);
    char *p = malloc(n);
    if (p == NULL)
        return NULL;
    memcpy(p, s, n + 1); /* @expect cwe=131 kind=no-space-for-terminator sink=memcpy needs=dataflow */
    return p;
}

char *bad_strlen_sprintf20(const char *s)
{
    char *p = malloc(strlen(s));
    if (p == NULL)
        return NULL;
    sprintf(p, "%s", s); /* @expect cwe=131 kind=no-space-for-terminator sink=sprintf needs=dataflow */
    return p;
}

char *bad_strlen_strcat20(const char *s)
{
    char *p = malloc(strlen(s));
    if (p == NULL)
        return NULL;
    p[0] = 0;
    strcat(p, s); /* @expect cwe=131 kind=no-space-for-terminator sink=strcat needs=dataflow */
    return p;
}

/* -- COPY-005 ------------------------------------------------------------------ */

struct two_names20 {
    char first[8];
    char second[8];
};

void good_copy_between_members20(struct two_names20 *t)
{
    strcpy(t->first, t->second); /* @nofinding: two members of one object */
}

void good_copy_between_local_members20(const char *in)
{
    struct two_names20 t;
    strncpy(t.second, in, sizeof(t.second) - 1);
    t.second[sizeof(t.second) - 1] = 0;
    strcpy(t.first, t.second); /* @nofinding */
    use_ptr20(&t);
}

static char first_global20[16];
static char second_global20[16];

void good_copy_between_globals20(size_t n)
{
    if (n > sizeof(first_global20))
        return;
    memcpy(first_global20, second_global20, n); /* @nofinding: two objects on one page */
    strcpy(second_global20, first_global20); /* @nofinding */
}

void good_copy_unknown_length20(char *buf, size_t n)
{
    memcpy(buf, buf + 8, n); /* @nofinding: n may not exceed the distance */
}

void good_copy_adjacent_halves20(void)
{
    char buf[32];
    memset(buf, 'a', sizeof(buf));
    memcpy(buf, buf + 8, 8); /* @nofinding */
    read_buf20(buf, sizeof(buf));
}

void bad_copy_overlap_after_memset20(char *buf, size_t n)
{
    if (n < 16)
        return;
    memset(buf, 'a', n + 4);
    memcpy(buf, buf + 4, n); /* @expect cwe=475 kind=overlapping-copy sink=memcpy needs=dataflow */
    read_buf20(buf, n);
}

char *bad_copy_overlap_heap20(size_t n)
{
    if (n < 16)
        return NULL;
    char *p = malloc(n + 8);
    if (p == NULL)
        return NULL;
    memset(p, 1, n + 8);
    memcpy(p + 8, p, n); /* @expect cwe=475 kind=overlapping-copy sink=memcpy needs=dataflow */
    return p;
}

/* -- STACK-003 ----------------------------------------------------------------- */

static __attribute__((noinline)) void alloca_once20(size_t n)
{
    char *p = __builtin_alloca(n);
    memset(p, 0, n);
    use_ptr20(p);
}

void good_alloca_in_callee_per_iteration20(int count)
{
    for (int i = 0; i < count; i++)
        alloca_once20(next_size20()); /* @nofinding */
}

void good_vla_two_per_iteration20(int count)
{
    for (int i = 0; i < count; i++) {
        char first[next_size20()];
        char second[next_size20()];
        use_ptr20(first);
        use_ptr20(second); /* @nofinding: both restored on the back edge */
    }
}

void good_vla_retry_goto20(void)
{
    int tries = 0;
again:
    {
        char v[next_size20()];
        use_ptr20(v);
        if (next_char20() == 'x' && ++tries < 3)
            goto again; /* @nofinding: leaving the scope frees the array */
    }
}

void bad_alloca_constant_in_loop20(int count)
{
    for (int i = 0; i < count; i++) {
        char *p = __builtin_alloca(64 + (size_t)i); /* @expect cwe=770 kind=alloca-in-loop sink=alloca needs=loop-carried */
        use_ptr20(p);
    }
}

/* -- IDX-003 ------------------------------------------------------------------- */

void good_heap_int_counter20(void)
{
    char *p = malloc(16);
    if (p == NULL)
        return;
    for (int i = 0; i < 16; i++)
        p[i] = (char)i; /* @nofinding: -O0 widens the signed counter */
    use_ptr20(p);
    free(p);
}

void good_heap_terminated_read20(void)
{
    char *p = malloc(16);
    if (p == NULL)
        return;
    int i = 0, c;
    while (i < 15 && (c = next_char20()) > 0)
        p[i++] = (char)c;
    p[i] = 0; /* @nofinding */
    use_ptr20(p);
    free(p);
}

void good_heap_realloc_grows20(void)
{
    char *p = malloc(16);
    if (p == NULL)
        return;
    char *q = realloc(p, 64);
    if (q == NULL) {
        free(p);
        return;
    }
    q[40] = 1; /* @nofinding */
    use_ptr20(q);
    free(q);
}

void good_heap_calloc_last20(void)
{
    int *p = calloc(8, sizeof(int));
    if (p == NULL)
        return;
    p[7] = 1; /* @nofinding */
    use_ptr20(p);
    free(p);
}

void bad_heap_calloc_past20(void)
{
    int *p = calloc(4, sizeof(int));
    if (p == NULL)
        return;
    p[4] = 1; /* @expect cwe=787 kind=heap-constant-offset sink=store */
    use_ptr20(p);
    free(p);
}

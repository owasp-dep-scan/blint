/* Allocation state that a binary analyser can follow inside one function.
 *
 * malloc and free are imports, so the pointer a malloc call returns can be
 * followed through registers and frame slots to a later free or use. The good
 * twins reset the pointer after free, check the allocation, or free on
 * disjoint paths only. */
#include <stdlib.h>
#include <string.h>

struct session {
    char *name;
    int state;
    int refs;
};

__attribute__((noinline)) int session_use(struct session *s)
{
    return s->state + s->refs;
}

int bad_use_after_free(int state)
{
    struct session *s = malloc(sizeof(*s));
    if (s == NULL)
        return -1;
    s->state = state;
    s->refs = 1;
    free(s);
    return session_use(s); /* @expect cwe=416 kind=use-after-free sink=call-arg */
}

int good_use_before_free(int state)
{
    struct session *s = malloc(sizeof(*s));
    if (s == NULL)
        return -1;
    s->state = state;
    s->refs = 1;
    int r = session_use(s); /* @nofinding */
    free(s);
    return r;
}

int bad_double_free_error_path(const char *name, int fail)
{
    char *copy = malloc(64);
    if (copy == NULL)
        return -1;
    strncpy(copy, name, 63);
    copy[63] = 0;
    if (fail) {
        free(copy);
    }
    free(copy); /* @expect cwe=415 kind=double-free sink=free needs=path */
    return 0;
}

int good_free_reset(const char *name, int fail)
{
    char *copy = malloc(64);
    if (copy == NULL)
        return -1;
    strncpy(copy, name, 63);
    copy[63] = 0;
    if (fail) {
        free(copy);
        copy = NULL;
    }
    free(copy); /* @nofinding */
    return 0;
}

int good_free_disjoint(const char *name, int fail)
{
    char *copy = malloc(64);
    if (copy == NULL)
        return -1;
    strncpy(copy, name, 63);
    copy[63] = 0;
    if (fail) {
        free(copy);
        return -1;
    }
    free(copy); /* @nofinding */
    return 0;
}

void bad_unchecked_malloc(size_t n)
{
    char *p = malloc(n + 16);
    p[0] = 0; /* @expect cwe=690 kind=unchecked-alloc sink=store */
    free(p);
}

void good_checked_malloc(size_t n)
{
    char *p = malloc(n + 16);
    if (p == NULL)
        return;
    p[0] = 0; /* @nofinding */
    free(p);
}

__attribute__((noinline)) void fill(char *p, size_t n)
{
    memset(p, 'a', n);
}

void bad_free_stack_buffer(void)
{
    char buf[32];
    fill(buf, sizeof(buf));
    free(buf); /* @expect cwe=590 kind=free-non-heap sink=free */
}

void bad_free_interior(void)
{
    char *p = malloc(32);
    if (p == NULL)
        return;
    fill(p, 32);
    free(p + 8); /* @expect cwe=761 kind=free-interior sink=free */
}

void good_free_base(void)
{
    char *p = malloc(32);
    if (p == NULL)
        return;
    fill(p, 32);
    char *q = p + 8;
    fill(q, 8);
    free(p); /* @nofinding */
}

char *bad_realloc_overwrite(char *buf, size_t n)
{
    buf = realloc(buf, n); /* @expect cwe=401 kind=realloc-leak sink=realloc */
    if (buf == NULL)
        return NULL;
    return buf;
}

char *good_realloc_temp(char *buf, size_t n)
{
    char *tmp = realloc(buf, n); /* @nofinding */
    if (tmp == NULL) {
        free(buf);
        return NULL;
    }
    return tmp;
}

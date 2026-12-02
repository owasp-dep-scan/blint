/* CWE-761: Allocators that return a pointer moved past a header, and the free
 * functions that move back by the same offset.
 *
 * Two shapes real projects ship: Redis stores the request size in a prefix
 * (src/zmalloc.c, the PREFIX_SIZE branch) and SQLite keeps a rounded 8-byte
 * size header (src/mem1.c). A plain wrapper that returns malloc's result
 * unchanged is the contrast case: free() on it is legal. Releasing one
 * family's pointer with another family's free moves off the buffer. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* ---- Redis src/zmalloc.c, PREFIX_SIZE branch ---- */
#define PREFIX_SIZE (sizeof(size_t))

void *zmalloc(size_t size)
{
    void *ptr = malloc(size + PREFIX_SIZE);
    if (ptr == NULL) return NULL;
    *((size_t *)ptr) = size;
    return (char *)ptr + PREFIX_SIZE;
}

/* The matching free moves back onto the header. The release below is the
 * function's own contract, not a defect. */
void zfree(void *ptr)
{
    if (ptr == NULL) return;
    void *realptr = (char *)ptr - PREFIX_SIZE;
    free(realptr); /* @nofinding */
}

/* ---- SQLite src/mem1.c ---- */
typedef long long int sqlite3_int64;

static void *sqlite3MemMalloc(int nByte)
{
    sqlite3_int64 *p;
    nByte = (int)((nByte + 7) & ~7);
    p = (sqlite3_int64 *)malloc(nByte + 8);
    if (p) {
        p[0] = nByte;
        p++;
    }
    return (void *)p;
}

static void sqlite3MemFree(void *pPrior)
{
    sqlite3_int64 *p = (sqlite3_int64 *)pPrior;
    p--; /* move back onto the size header */
    free(p); /* @nofinding */
}

/* ---- a wrapper that returns malloc's result unchanged ---- */
void *plain_alloc(size_t size)
{
    return malloc(size);
}

void plain_free(void *p)
{
    free(p); /* @nofinding */
}

/* Releasing a prefixed pointer with plain free() skips the header. */
void bad_free_of_zmalloc_result(size_t n)
{
    char *s = (char *)zmalloc(n);
    if (s == NULL) return;
    memset(s, 0, n);
    free(s); /* @expect cwe=762 kind=mismatched-deallocation */
}

/* The prefixed free on a plain malloc result moves before the buffer. */
void bad_zfree_of_malloc_result(size_t n)
{
    char *p = (char *)malloc(n);
    if (p == NULL) return;
    memset(p, 0, n);
    zfree(p); /* @expect cwe=762 kind=mismatched-deallocation */
}

void bad_free_of_mem1_result(int n)
{
    char *s = (char *)sqlite3MemMalloc(n);
    if (s == NULL) return;
    memset(s, 0, (size_t)n);
    free(s); /* @expect cwe=762 kind=mismatched-deallocation */
}

void bad_memfree_of_malloc_result(size_t n)
{
    char *p = (char *)malloc(n);
    if (p == NULL) return;
    memset(p, 0, n);
    sqlite3MemFree(p); /* @expect cwe=762 kind=mismatched-deallocation */
}

void good_zmalloc_zfree_pair(size_t n)
{
    char *s = (char *)zmalloc(n);
    if (s == NULL) return;
    memset(s, 0, n);
    zfree(s); /* @nofinding */
}

void good_mem1_pair(int n)
{
    char *s = (char *)sqlite3MemMalloc(n);
    if (s == NULL) return;
    memset(s, 0, (size_t)n);
    sqlite3MemFree(s); /* @nofinding */
}

void good_plain_alloc_free_pair(size_t n)
{
    char *p = (char *)plain_alloc(n);
    if (p == NULL) return;
    memset(p, 0, n);
    plain_free(p); /* @nofinding */
}

/* free() on the plain wrapper's result is legal: the wrapper returned the
 * malloc base. */
void good_free_of_plain_wrapper_result(size_t n)
{
    char *p = (char *)plain_alloc(n);
    if (p == NULL) return;
    memset(p, 0, n);
    free(p); /* @nofinding */
}

int main(void)
{
    bad_free_of_zmalloc_result(64);
    bad_zfree_of_malloc_result(64);
    bad_free_of_mem1_result(64);
    bad_memfree_of_malloc_result(64);
    good_zmalloc_zfree_pair(64);
    good_mem1_pair(64);
    good_plain_alloc_free_pair(64);
    good_free_of_plain_wrapper_result(64);
    return 0;
}

/* CWE-590: Free of memory not on the heap - a pointer whose every origin is stack or static
 * storage handed to free or realloc. alloca's storage is the caller's frame. */
#include <alloca.h>
#include <stdlib.h>
#include <string.h>

void bad_free_alloca(void)
{
    char *p = alloca(32);
    memset(p, 0, 32);
    free(p); /* @expect cwe=590 kind=free-of-non-heap */
}

void bad_free_local_address(void)
{
    int value = 0;
    int *p = &value;
    free(p); /* @expect cwe=590 kind=free-of-non-heap */
}

void bad_realloc_static(void)
{
    static char buf[8];
    char *grown = realloc(buf, 16); /* @expect cwe=590 kind=free-of-non-heap */
    free(grown);
}

void good_free_heap_copy(void)
{
    char *p = malloc(8);
    char *q = p;
    free(q); /* @nofinding */
}

void good_free_either_heap(int flag)
{
    char *p = flag ? malloc(8) : malloc(16);
    free(p); /* @nofinding */
}

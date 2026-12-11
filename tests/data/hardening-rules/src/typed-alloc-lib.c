/* The typed-allocation pair's source. Built twice on macOS: once with
   -ftyped-memory-operations (malloc becomes an import of
   _malloc_type_malloc) and once without (the import stays _malloc). */
#include <stdlib.h>
#include <string.h>

volatile size_t typed_alloc_sink;

void *typed_alloc_use(int argc) {
    size_t n = (size_t) argc + 16;
    char *p = malloc(n);
    if (!p) {
        return (void *) 0;
    }
    memset(p, 1, n);
    typed_alloc_sink = (size_t) p[0] + (size_t) p[n - 1];
    free(p);
    return p;
}

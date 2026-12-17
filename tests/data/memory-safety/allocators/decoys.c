/* Functions whose names contain allocator symbol names as substrings. */
#include <stddef.h>
void *semi_malloc(size_t n) { (void)n; return 0; }
void semi_free(void *p) { (void)p; }
int etc_new_entry(int x) { return x + 1; }
void obje_free(void *p) { (void)p; }
void *my_scudo_malloc_wrapper(size_t n) { (void)n; return 0; }

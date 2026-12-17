/* Symbols of bundled allocators and a string-only hardening allocator marker
 * for the language facts test. None of the functions allocates; only the
 * names and the marker string matter to the fact reader. */
#include <stddef.h>

void *mi_malloc(size_t n) { (void)n; return 0; }
void mi_free(void *p) { (void)p; }
void *scudo_malloc(size_t n) { (void)n; return 0; }
void *partition_alloc(size_t n) { (void)n; return 0; }
void *je_malloc(size_t n) { (void)n; return 0; }
void *tc_malloc(size_t n) { (void)n; return 0; }

const char *allocator_note(void) { return "hardened_malloc_version_zX9aQw2LmN8pR4tY7vB3cF6hJ1kD5sG0uE"; }

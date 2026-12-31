/* Functions whose address is taken in every way a compiler expresses it,
 * beside functions whose address is never taken. The names say which. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __attribute__((noinline, noclone))
#ifdef __clang__
#undef NOINLINE
#define NOINLINE __attribute__((noinline))
#endif

typedef int (*handler)(int);
volatile int sink;

/* A constant table: relocations in PIE, plain words in non-PIE code. */
static NOINLINE int by_table_a(int x) { sink = x; return x + 1; }
static NOINLINE int by_table_b(int x) { sink = x; return x * 3; }
static NOINLINE int by_table_c(int x) { sink = x; return x - 7; }
static const handler table[] = {by_table_a, by_table_b, by_table_c};

/* Passed as an argument: an instruction builds the address. */
static NOINLINE int by_argument(const void *a, const void *b) {
    sink++;
    return *(const int *)a - *(const int *)b;
}

/* Stored into a writable variable at run time. */
static NOINLINE int by_store(int x) { sink = x; return x ^ 5; }
static handler stored;

/* Compared with a pointer, and never called through one here. */
static NOINLINE int by_compare(int x) { sink = x; return x | 9; }

/* Only ever called directly. */
static NOINLINE int never_taken(int x) { sink = x; return x + 100; }
static NOINLINE int never_taken_tail(int x) { sink = x; return x + 200; }

/* A dense switch: its jump table holds addresses inside this function. */
static NOINLINE int never_taken_switch(int x) {
    switch (x) {
    case 0: sink = 11; return 4;
    case 1: sink = 22; puts("one"); return 9;
    case 2: sink = 33; return never_taken(x);
    case 3: sink = 44; puts("three"); return 1;
    case 4: sink = 55; return 77;
    case 5: sink = 66; puts("five"); return 13;
    case 6: sink = 88; return 21;
    case 7: sink = 99; abort();
    default: return never_taken_tail(x);
    }
}

NOINLINE int exported_direct(int x) { sink = x; return x + 300; }

/* Called with the pointer the program was handed. */
static NOINLINE int dispatch(handler h, int x) {
    if (h == by_compare)
        return by_compare(x) + 1;
    return h(x) + sink;
}

int main(int argc, char **argv) {
    int values[8] = {5, 3, 8, 1, 9, 2, 7, 4};
    qsort(values, 8, sizeof(int), by_argument);
    if (argc > 3)
        stored = by_store;
    handler h = argc > 2 ? stored : table[argc % 3];
    int r = h ? dispatch(h, values[0]) : 0;
    r += never_taken_switch(argc) + exported_direct(r) + never_taken(r);
    (void)argv;
    return r & 1;
}

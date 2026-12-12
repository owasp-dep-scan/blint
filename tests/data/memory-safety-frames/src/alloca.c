/* Dynamic stack allocations: a VLA, a constant alloca and an alloca
   whose size changes on every turn of a loop. */
#include <alloca.h>
void consume(const char *p);

void vla(unsigned n) { char buf[n]; consume(buf); }

void alloca_const(void) { char *p = alloca(40); consume(p); }

void alloca_loop(unsigned n)
{
    unsigned sz = 16;
    for (unsigned i = 0; i < n; i++) {
        char *p = alloca(sz);
        consume(p);
        sz = sz * 3 + 1;
    }
}

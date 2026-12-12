/* Library calls whose constant length overflows the buffer: the length
   is the bug, never the size of the object. */
#include <stdio.h>
#include <string.h>
void consume(const char *p);
void sink(long *p);

void bad_memcpy_pad(const char *in)
{
    long other;
    char buf[12];
    memcpy(buf, in, 16);
    consume(buf);
    sink(&other);
}

void bad_memcpy_pad24(const char *in)
{
    char buf[16];
    memcpy(buf, in, 24);
    consume(buf);
}

void bad_fgets_pad(FILE *f)
{
    char line[20];
    long other;
    fgets(line, 24, f);
    consume(line);
    sink(&other);
}

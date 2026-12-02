/* Sizes that are the wrong quantity, and strings left without a terminator.
 *
 * In a binary, sizeof(pointer) is a size argument equal to the pointer width
 * at a call whose destination is a larger object; a missing terminator is a
 * bounded copy whose size equals the destination's extent, followed by a
 * string read of the destination with no store of zero in between. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct packet {
    uint32_t kind;
    uint32_t length;
    char payload[56];
};

__attribute__((noinline)) size_t use_str(const char *s)
{
    return strlen(s);
}

__attribute__((noinline)) void use_packet(const struct packet *p)
{
    volatile uint32_t k = p->kind;
    (void)k;
}

void bad_sizeof_pointer_copy(const struct packet *src)
{
    struct packet *copy = malloc(sizeof(struct packet));
    if (copy == NULL)
        return;
    memset(copy, 0, sizeof(struct packet));
    memcpy(copy, src, sizeof(copy)); /* @expect cwe=467 kind=sizeof-pointer sink=memcpy needs=frame-layout */
    use_packet(copy);
    free(copy);
}

void good_sizeof_object_copy(const struct packet *src)
{
    struct packet *copy = malloc(sizeof(struct packet));
    if (copy == NULL)
        return;
    memcpy(copy, src, sizeof(*copy)); /* @nofinding */
    use_packet(copy);
    free(copy);
}

void bad_sizeof_pointer_clear(struct packet *p)
{
    memset(p, 0, sizeof(p)); /* @expect cwe=467 kind=sizeof-pointer sink=memset */
    use_packet(p);
}

/* Clearing exactly one pointer-sized slot is a correct use of the same shape. */
void good_clear_pointer_slot(void **slot)
{
    memset(slot, 0, sizeof(*slot)); /* @nofinding */
}

size_t bad_strncpy_no_terminator(const char *in)
{
    char name[32];
    strncpy(name, in, sizeof(name));
    return use_str(name); /* @expect cwe=170 kind=missing-terminator sink=strlen needs=dataflow */
}

size_t good_strncpy_terminated(const char *in)
{
    char name[32];
    strncpy(name, in, sizeof(name) - 1);
    name[sizeof(name) - 1] = 0;
    return use_str(name); /* @nofinding */
}

size_t bad_read_no_terminator(int fd)
{
    char buf[64];
    ssize_t got = read(fd, buf, sizeof(buf));
    if (got <= 0)
        return 0;
    return use_str(buf); /* @expect cwe=170 kind=missing-terminator sink=strlen needs=dataflow */
}

size_t good_read_terminated(int fd)
{
    char buf[64];
    ssize_t got = read(fd, buf, sizeof(buf) - 1);
    if (got <= 0)
        return 0;
    buf[got] = 0;
    return use_str(buf); /* @nofinding */
}

char *bad_strlen_without_terminator(const char *in)
{
    char *copy = malloc(strlen(in));
    if (copy == NULL)
        return NULL;
    strcpy(copy, in); /* @expect cwe=131 kind=no-space-for-terminator sink=strcpy needs=dataflow */
    return copy;
}

char *good_strlen_plus_one(const char *in)
{
    size_t n = strlen(in) + 1;
    char *copy = malloc(n);
    if (copy == NULL)
        return NULL;
    memcpy(copy, in, n); /* @nofinding */
    return copy;
}

void bad_overlapping_memcpy(char *buf, size_t n)
{
    if (n < 8)
        return;
    memcpy(buf + 1, buf, n - 1); /* @expect cwe=475 kind=overlapping-copy sink=memcpy needs=dataflow */
}

void good_overlapping_memmove(char *buf, size_t n)
{
    if (n < 8)
        return;
    memmove(buf + 1, buf, n - 1); /* @nofinding */
}

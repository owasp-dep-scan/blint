/* Descriptor state, pointers taken from input, and allocation edge cases.
 *
 * Descriptor state follows the same must-analysis as heap state: close()
 * ends a descriptor, and a later read or a second close of the same value
 * on every path is a defect. A pointer read out of an input buffer and then
 * dereferenced lets the input choose the address. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) void sink_byte(uint8_t b)
{
    volatile uint8_t v = b;
    (void)v;
}

ssize_t bad_read_after_close(int fd, char *out, size_t n)
{
    close(fd);
    return read(fd, out, n); /* @expect cwe=672 kind=use-after-close sink=read needs=path */
}

ssize_t good_read_then_close(int fd, char *out, size_t n)
{
    ssize_t got = read(fd, out, n); /* @nofinding */
    close(fd);
    return got;
}

void bad_double_close(int fd, int fail)
{
    if (fail) {
        close(fd);
    }
    close(fd); /* @expect cwe=1341 kind=double-close sink=close needs=path */
}

void good_close_once(int fd, int fail)
{
    if (fail) {
        close(fd);
        return;
    }
    close(fd); /* @nofinding */
}

struct message {
    uint32_t kind;
    uint32_t length;
    uint64_t data_ptr;
};

uint8_t bad_pointer_from_input(const uint8_t *packet, size_t len)
{
    struct message m;
    if (len < sizeof(m))
        return 0;
    memcpy(&m, packet, sizeof(m));
    const uint8_t *p = (const uint8_t *)(uintptr_t)m.data_ptr;
    return p[0]; /* @expect cwe=822 kind=untrusted-pointer sink=load needs=dataflow */
}

uint8_t good_offset_from_input(const uint8_t *packet, size_t len)
{
    struct message m;
    if (len < sizeof(m))
        return 0;
    memcpy(&m, packet, sizeof(m));
    if (m.length >= len)
        return 0;
    return packet[m.length]; /* @nofinding */
}

char *bad_realloc_to_zero(char *buf, size_t n)
{
    char *grown = realloc(buf, n * 0); /* @expect cwe=416 kind=realloc-zero sink=realloc */
    return grown;
}

char *good_free_instead(char *buf)
{
    free(buf); /* @nofinding */
    return NULL;
}

void bad_leak_on_error(const char *in, int fail)
{
    char *copy = strdup(in);
    if (copy == NULL)
        return;
    if (fail)
        return; /* @expect cwe=401 kind=memory-leak sink=return needs=path */
    sink_byte((uint8_t)copy[0]);
    free(copy);
}

void good_free_on_error(const char *in, int fail)
{
    char *copy = strdup(in);
    if (copy == NULL)
        return;
    if (fail) {
        free(copy); /* @nofinding */
        return;
    }
    sink_byte((uint8_t)copy[0]);
    free(copy);
}

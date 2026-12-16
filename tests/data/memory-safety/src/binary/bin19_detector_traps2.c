/* Soundness traps for the string, return, stack, descriptor and input
 * rules: correct look-alikes that must stay silent, beside the defects
 * in the earlier fixtures in shapes the optimising compiler still emits. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if !defined(_WIN32) && !defined(__wasi__)
#include <sys/mman.h>
#endif

__attribute__((noinline)) size_t use_str19(const char *s)
{
    return strlen(s);
}

__attribute__((noinline)) void use_buf19(const char *p, size_t n)
{
    volatile char c = n ? p[n - 1] : 0;
    (void)c;
}

static const uint8_t const_table19[8] = {1, 2, 3, 4, 5, 6, 7, 8};

uint32_t input_shift_from_read(int fd, size_t n)
{
    uint8_t buf[8];
    if (read(fd, buf, n) < 0)
        return 0;
    return ((uint32_t)buf[0] << 8) | (uint32_t)buf[1];
}

uint32_t const_table_shift(void)
{
    return ((uint32_t)const_table19[0] << 8) | (uint32_t)const_table19[1];
}

size_t good_strncpy_store_zero_last(const char *in)
{
    char name[32];
    strncpy(name, in, sizeof(name));
    name[sizeof(name) - 1] = 0; /* terminates the full-size strncpy */
    return use_str19(name); /* @nofinding */
}

__attribute__((noinline)) void terminate_it19(char *buf, size_t n)
{
    if (n > 63)
        buf[63] = 0;
}

size_t good_read_then_terminated_by_helper(int fd)
{
    char buf[64];
    ssize_t got = read(fd, buf, sizeof(buf));
    if (got <= 0)
        return 0;
    terminate_it19(buf, sizeof(buf));
    return use_str19(buf); /* @nofinding */
}

size_t good_read_into_zeroed_buffer(int fd)
{
    char buf[64];
    memset(buf, 0, sizeof(buf));
    ssize_t got = read(fd, buf, sizeof(buf) - 1);
    if (got <= 0)
        return 0;
    return use_str19(buf); /* @nofinding */
}

void good_memcpy_pointer_slot(void)
{
    void *slot = NULL;
    char payload[8] = {0};
    memcpy(&slot, &payload, sizeof(slot)); /* @nofinding */
    use_buf19((const char *)&slot, sizeof(slot));
}

void bad_memset_pointer_size_on_large(void)
{
    char buf[64];
    memset(buf, 0, sizeof(char *)); /* @expect cwe=467 kind=pointer-size-on-large sink=memset */
    use_buf19(buf, sizeof(buf));
}

void good_memmove_overlap19(char *buf, size_t n)
{
    if (n < 8)
        return;
    memmove(buf + 1, buf, n - 1); /* @nofinding */
}

void good_memcpy_between_blocks(size_t n)
{
    char *a = malloc(64);
    char *b = malloc(64);
    if (a == NULL || b == NULL) {
        free(a);
        free(b);
        return;
    }
    memcpy(a + 1, b, n < 16 ? n : 16); /* @nofinding */
    use_buf19(a, 1);
    free(a);
    free(b);
}

size_t good_snprintf_clamped_offset(const char *s)
{
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%s", s);
    if (n < 0 || (size_t)n >= sizeof(buf))
        n = (int)sizeof(buf) - 1;
    use_buf19(buf + n, 1); /* @nofinding */
    return (size_t)n;
}

size_t good_getenv_checked_on_copy(void)
{
    const char *home = getenv("HOME");
    const char *copy = home;
    if (copy == NULL)
        return 0;
    return strlen(copy); /* @nofinding */
}

#if !defined(_WIN32) && !defined(__wasi__)
char good_mmap_map_failed19(size_t n)
{
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) /* @nofinding */
        return 0;
    p[0] = 1;
    char c = p[0];
    munmap(p, n);
    return c;
}
#endif

size_t good_frame_address_to_readers(const char *in)
{
    char buf[32];
    strncpy(buf, in, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    size_t n = strlen(buf); /* @nofinding */
    char out[32];
    memcpy(out, buf, sizeof(out));
    return n + out[0];
}

static char **holder19;

void bad_frame_address_stored_to_heap(const char *in)
{
    char buf[32];
    strncpy(buf, in, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    *holder19 = buf; /* @expect cwe=562 kind=stack-address-escape sink=heap-store */
}

void good_vla_in_loop_restored19(size_t count, size_t n)
{
    /* Bounded, so the unbounded-stack-allocation rule stays silent
     * too; the loop restore is what the stack-lifetime rule reads. */
    size_t m = n < 64 ? n : 64;
    for (size_t i = 0; i < count; i++) {
        char tmp[m > 0 ? m : 1]; /* @nofinding */
        tmp[0] = (char)i;
        use_buf19(tmp, 1);
    }
}

int good_fclose_branch_disjoint(const char *path, int fail)
{
    FILE *f = fopen(path, "w");
    if (f == NULL)
        return -1;
    if (fail) {
        fclose(f);
    } else {
        fprintf(f, "x"); /* @nofinding */
        fclose(f);
    }
    return 0;
}

void good_close_loop_different_descriptors19(int *fds, size_t n)
{
    for (size_t i = 0; i < n; i++)
        close(fds[i]); /* @nofinding */
}

char *good_realloc_proven_nonzero(char *p, size_t n)
{
    if (n == 0)
        return p;
    char *q = realloc(p, n); /* @nofinding */
    return q;
}

static char *global19;

void good_allocation_stored_global19(size_t n)
{
    char *p = malloc(n + 1);
    if (p != NULL)
        global19 = p; /* @nofinding */
}

__attribute__((noinline)) void keep_allocation19(char *p)
{
    global19 = p;
}

void good_allocation_passed_to_keeper19(size_t n)
{
    char *p = malloc(n + 1);
    if (p != NULL)
        keep_allocation19(p); /* @nofinding */
}

uint8_t *bad_input_size_checked_below_only19(const uint8_t *hdr)
{
    uint32_t n = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) | ((uint32_t)hdr[2] << 8) | hdr[3];
    if (n < 16)
        return NULL;
    uint8_t *body = malloc(n); /* @expect cwe=789 kind=input-sized-allocation sink=malloc needs=dataflow */
    if (body != NULL)
        body[0] = 0;
    return body;
}

uint8_t *good_input_size_checked_above19(const uint8_t *hdr)
{
    uint32_t n = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) | ((uint32_t)hdr[2] << 8) | hdr[3];
    if (n == 0 || n > (1u << 20))
        return NULL;
    uint8_t *body = malloc(n); /* @nofinding */
    if (body != NULL)
        body[0] = 0;
    return body;
}

uint8_t good_offset_checked_object19(const uint8_t *packet, size_t len, uint32_t off)
{
    if (off >= len)
        return 0;
    return packet[off]; /* @nofinding */
}

size_t bad_pointer_difference_as_length19(char *dst, const char *x, const char *y)
{
    size_t d = (size_t)(y - x); /* @expect cwe=469 kind=pointer-difference sink=sub */
    memcpy(dst, x, d);
    return d;
}

size_t good_pointer_difference_same_object19(char *dst, char *buf, size_t n)
{
    char *end = buf + n;
    size_t d = (size_t)(end - buf); /* @nofinding */
    memcpy(dst, buf, d);
    return d;
}

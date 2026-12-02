/* Return values that become lengths or offsets without a check, stack
 * addresses that outlive their frame, reads of stack memory that was never
 * written, and stack allocation inside a loop.
 *
 * In a binary, the unchecked return is the call's result register reaching
 * a size argument or a pointer addition with no comparison on the path; the
 * escaping address is a frame-relative pointer stored to a global or
 * returned; the uninitialised read is a load from a frame slot no path has
 * stored to. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *last_name;

__attribute__((noinline)) void use_buf(const char *p, size_t n)
{
    volatile char c = n ? p[0] : 0;
    (void)c;
}

void bad_read_result_as_length(int fd, char *out64)
{
    char buf[64];
    ssize_t got = read(fd, buf, sizeof(buf));
    memcpy(out64, buf, (size_t)got); /* @expect cwe=252 kind=unchecked-return-length sink=memcpy needs=dataflow */
}

void good_read_result_checked(int fd, char *out64)
{
    char buf[64];
    ssize_t got = read(fd, buf, sizeof(buf));
    if (got <= 0)
        return;
    memcpy(out64, buf, (size_t)got); /* @nofinding */
}

size_t bad_snprintf_result_as_offset(char *out, size_t cap, const char *a, const char *b)
{
    size_t used = (size_t)snprintf(out, cap, "%s", a);
    used += (size_t)snprintf(out + used, cap - used, "%s", b); /* @expect cwe=787 kind=truncation-offset sink=snprintf needs=value-range */
    return used;
}

size_t good_snprintf_result_clamped(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s", a);
    if (n < 0 || (size_t)n >= cap)
        return cap;
    size_t used = (size_t)n;
    n = snprintf(out + used, cap - used, "%s", b); /* @nofinding */
    if (n < 0)
        return used;
    return used + (size_t)n;
}

char *bad_return_stack_buffer(const char *in)
{
    char buf[32];
    strncpy(buf, in, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    char *result = buf;
    use_buf(result, 1);
    return result; /* @expect cwe=562 kind=stack-address-escape sink=return */
}

void bad_store_stack_address(const char *in)
{
    char name[32];
    strncpy(name, in, sizeof(name) - 1);
    name[sizeof(name) - 1] = 0;
    last_name = name; /* @expect cwe=562 kind=stack-address-escape sink=global-store */
}

void good_store_heap_copy(const char *in)
{
    char *copy = strdup(in);
    if (copy == NULL)
        return;
    free(last_name);
    last_name = copy; /* @nofinding */
}

int bad_uninitialised_read(int flag)
{
    int values[4];
    if (flag > 0)
        values[0] = flag;
    use_buf((const char *)values, sizeof(values)); /* @expect cwe=457 kind=uninitialised-read sink=call-arg needs=path */
    return values[1];
}

int good_initialised_read(int flag)
{
    int values[4] = {0};
    if (flag > 0)
        values[0] = flag;
    use_buf((const char *)values, sizeof(values)); /* @nofinding */
    return values[1];
}

void bad_alloca_in_loop(const char *const *items, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        size_t n = strlen(items[i]) + 1;
        char *tmp = __builtin_alloca(n < 256 ? n : 256); /* @expect cwe=770 kind=alloca-in-loop sink=alloca needs=loop-carried */
        memcpy(tmp, items[i], n < 256 ? n : 255);
        tmp[(n < 256 ? n : 256) - 1] = 0;
        use_buf(tmp, 1);
    }
}

void good_buffer_outside_loop(const char *const *items, size_t count)
{
    char tmp[256];
    for (size_t i = 0; i < count; i++) {
        size_t n = strlen(items[i]);
        if (n > 255)
            n = 255;
        memcpy(tmp, items[i], n); /* @nofinding */
        tmp[n] = 0;
        use_buf(tmp, 1);
    }
}

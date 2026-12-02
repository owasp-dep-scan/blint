/* Integer arithmetic that sizes an allocation or a copy.
 *
 * In a binary the multiplication is a shift or an imul on a parameter that
 * reaches malloc with no comparison against the type's limit on the way. The
 * good twins use calloc, an explicit limit, or a compiler overflow builtin. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct record {
    uint32_t id;
    uint32_t flags;
    uint64_t value;
};

struct record *bad_count_times_size(const struct record *src, size_t count)
{
    struct record *out = malloc(count * sizeof(struct record)); /* @expect cwe=190 kind=integer-overflow-alloc sink=malloc needs=dataflow */
    if (out == NULL)
        return NULL;
    memcpy(out, src, count * sizeof(struct record));
    return out;
}

struct record *good_calloc(const struct record *src, size_t count)
{
    struct record *out = calloc(count, sizeof(struct record)); /* @nofinding */
    if (out == NULL)
        return NULL;
    memcpy(out, src, count * sizeof(struct record));
    return out;
}

struct record *good_limit_checked(const struct record *src, size_t count)
{
    if (count > SIZE_MAX / sizeof(struct record))
        return NULL;
    struct record *out = malloc(count * sizeof(struct record)); /* @nofinding */
    if (out == NULL)
        return NULL;
    memcpy(out, src, count * sizeof(struct record));
    return out;
}

struct record *good_builtin_checked(const struct record *src, size_t count)
{
    size_t bytes;
    if (__builtin_mul_overflow(count, sizeof(struct record), &bytes))
        return NULL;
    struct record *out = malloc(bytes); /* @nofinding */
    if (out == NULL)
        return NULL;
    memcpy(out, src, bytes);
    return out;
}

char *bad_truncated_length(const char *src, size_t n)
{
    uint16_t len = (uint16_t)n;
    char *out = malloc(len);
    if (out == NULL)
        return NULL;
    memcpy(out, src, n); /* @expect cwe=197 kind=truncated-length sink=memcpy needs=dataflow */
    return out;
}

char *good_truncated_rejected(const char *src, size_t n)
{
    if (n > UINT16_MAX)
        return NULL;
    uint16_t len = (uint16_t)n;
    char *out = malloc(len);
    if (out == NULL)
        return NULL;
    memcpy(out, src, len); /* @nofinding */
    return out;
}

void bad_signed_length_check(char *dst64, const char *src, int len)
{
    if (len > 64)
        return;
    memcpy(dst64, src, len); /* @expect cwe=195 kind=signed-length sink=memcpy needs=value-range */
}

void good_signed_length_check(char *dst64, const char *src, int len)
{
    if (len < 0 || len > 64)
        return;
    memcpy(dst64, src, (size_t)len); /* @nofinding */
}

char *bad_add_wraps(const char *src, uint32_t len)
{
    char *out = malloc(len + 1); /* @expect cwe=190 kind=integer-overflow-alloc sink=malloc needs=value-range */
    if (out == NULL)
        return NULL;
    memcpy(out, src, len);
    out[len] = 0;
    return out;
}

/* The explicit limit keeps this correct where size_t is 32 bits wide too. */
char *good_add_guarded(const char *src, uint32_t len)
{
    if (len == UINT32_MAX)
        return NULL;
    char *out = malloc((size_t)len + 1); /* @nofinding */
    if (out == NULL)
        return NULL;
    memcpy(out, src, len);
    out[len] = 0;
    return out;
}

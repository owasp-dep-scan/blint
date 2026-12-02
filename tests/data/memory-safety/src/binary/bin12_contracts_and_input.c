/* Library contracts that a caller breaks, and sizes and offsets that come
 * from input.
 *
 * Each defect is a broken contract that is visible at the call: a failure
 * sentinel compared with the wrong value, an output argument read when the
 * call that should fill it was not checked, a FILE used after fclose, a
 * format with fewer arguments than conversions, an allocation result thrown
 * away, a heap size taken from input with no upper bound. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32) && !defined(__wasi__)
#include <sys/mman.h>
#endif

__attribute__((noinline)) void use_value(long v)
{
    volatile long x = v;
    (void)x;
}

long bad_sscanf_unchecked(const char *text)
{
    long value;
    sscanf(text, "%ld", &value);
    return value; /* @expect cwe=457 kind=unchecked-scanf-output sink=load needs=dataflow */
}

long good_sscanf_checked(const char *text)
{
    long value;
    if (sscanf(text, "%ld", &value) != 1)
        return 0;
    return value; /* @nofinding */
}

size_t bad_getenv_unchecked(void)
{
    const char *home = getenv("HOME");
    return strlen(home); /* @expect cwe=690 kind=unchecked-null-return sink=strlen */
}

size_t good_getenv_checked(void)
{
    const char *home = getenv("HOME");
    if (home == NULL)
        return 0;
    return strlen(home); /* @nofinding */
}

#if !defined(_WIN32) && !defined(__wasi__)
char bad_mmap_null_check(size_t n)
{
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == NULL) /* @expect cwe=253 kind=wrong-failure-sentinel sink=mmap */
        return 0;
    p[0] = 1;
    char c = p[0];
    munmap(p, n);
    return c;
}

char good_mmap_failed_check(size_t n)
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

int bad_fprintf_after_fclose(const char *path, const char *msg)
{
    FILE *f = fopen(path, "w");
    if (f == NULL)
        return -1;
    fclose(f);
    return fprintf(f, "%s\n", msg); /* @expect cwe=416 kind=use-after-fclose sink=fprintf */
}

int good_fprintf_before_fclose(const char *path, const char *msg)
{
    FILE *f = fopen(path, "w");
    if (f == NULL)
        return -1;
    int r = fprintf(f, "%s\n", msg); /* @nofinding */
    fclose(f);
    return r;
}

void bad_double_fclose(const char *path, int fail)
{
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return;
    if (fail)
        fclose(f);
    fclose(f); /* @expect cwe=415 kind=double-fclose sink=fclose needs=path */
}

void bad_format_too_few_arguments(const char *name)
{
    printf("%s has %d items\n", name); /* @expect cwe=685 kind=format-argument-count sink=printf */
}

void good_format_arguments(const char *name, int count)
{
    printf("%s has %d items\n", name, count); /* @nofinding */
}

void bad_sprintf_overlap(char *buf, const char *suffix)
{
    sprintf(buf, "%s%s", buf, suffix); /* @expect cwe=475 kind=overlapping-format sink=sprintf */
}

void good_sprintf_append(char *buf, size_t cap, const char *suffix)
{
    size_t used = strlen(buf);
    if (used >= cap)
        return;
    snprintf(buf + used, cap - used, "%s", suffix); /* @nofinding */
}

void bad_discarded_allocation(size_t n)
{
    malloc(n + 1); /* @expect cwe=401 kind=discarded-allocation sink=malloc */
}

char *good_returned_allocation(size_t n)
{
    char *p = malloc(n + 1); /* @nofinding */
    if (p != NULL)
        p[0] = 0;
    return p;
}

uint8_t *bad_size_from_input(const uint8_t *hdr)
{
    uint32_t n = (uint32_t)hdr[0] << 24 | (uint32_t)hdr[1] << 16 | (uint32_t)hdr[2] << 8 | hdr[3];
    uint8_t *body = malloc(n); /* @expect cwe=789 kind=input-sized-allocation sink=malloc needs=dataflow */
    if (body != NULL)
        body[0] = 0;
    return body;
}

uint8_t *good_size_from_input_bounded(const uint8_t *hdr)
{
    uint32_t n = (uint32_t)hdr[0] << 24 | (uint32_t)hdr[1] << 16 | (uint32_t)hdr[2] << 8 | hdr[3];
    if (n == 0 || n > (1u << 20))
        return NULL;
    uint8_t *body = malloc(n); /* @nofinding */
    if (body != NULL)
        body[0] = 0;
    return body;
}

void bad_constant_offset_past_heap(void)
{
    uint32_t *words = malloc(8 * sizeof(uint32_t));
    if (words == NULL)
        return;
    memset(words, 0, 8 * sizeof(uint32_t));
    words[8] = 1; /* @expect cwe=787 kind=heap-constant-offset sink=store */
    use_value((long)words[0]);
    free(words);
}

void good_constant_offset_in_heap(void)
{
    uint32_t *words = malloc(8 * sizeof(uint32_t));
    if (words == NULL)
        return;
    memset(words, 0, 8 * sizeof(uint32_t));
    words[7] = 1; /* @nofinding */
    use_value((long)words[0]);
    free(words);
}

#ifndef __wasi__
int bad_putenv_stack(const char *value)
{
    char entry[64];
    snprintf(entry, sizeof(entry), "APP_MODE=%s", value);
    return putenv(entry); /* @expect cwe=562 kind=stack-address-escape sink=putenv */
}

int good_putenv_heap(const char *value)
{
    size_t n = strlen(value) + sizeof("APP_MODE=");
    char *entry = malloc(n);
    if (entry == NULL)
        return -1;
    snprintf(entry, n, "APP_MODE=%s", value);
    return putenv(entry); /* @nofinding */
}
#endif

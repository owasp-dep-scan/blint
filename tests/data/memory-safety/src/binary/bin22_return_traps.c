/* Soundness traps for the return-value rules (RET-001, RET-002,
 * UNINIT-002, NULL-002, NULL-003): checks a careful programmer writes
 * that must stay silent (on a copy, after a join, through a local
 * helper, through a constant adjustment, by a conditional select, on
 * an initialised output), beside the defects in shapes the earlier
 * fixtures did not reach. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if !defined(_WIN32) && !defined(__wasi__)
#include <sys/mman.h>
#endif

__attribute__((noinline)) size_t use_str20(const char *s)
{
    return strlen(s);
}

__attribute__((noinline)) void use_buf20(const char *p, size_t n)
{
    volatile char c = n ? p[0] : 0;
    (void)c;
}

__attribute__((noinline)) void use_flagged20(const char *p, int present)
{
    volatile char c = present ? p[0] : 0;
    (void)c;
}

/* Local helpers: the calls to them are direct, so the caller sees the
 * comparison they make on the value it hands over. */
static __attribute__((noinline)) int fits20(int n, size_t cap)
{
    return n >= 0 && (size_t)n < cap;
}

static __attribute__((noinline)) int got_bytes20(long n)
{
    return n > 0;
}

static __attribute__((noinline)) size_t length_or_zero20(const char *p)
{
    if (p == NULL)
        return 0;
    return strlen(p);
}

volatile int flag20;

/* -- RET-001 ------------------------------------------------------------ */

size_t bad_snprintf_sign_check_only(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s", a);
    if (n < 0)
        return 0;
    snprintf(out + n, cap - n, "%s", b); /* @expect cwe=787 kind=truncation-offset sink=snprintf needs=value-range */
    return (size_t)n;
}

void bad_snprintf_result_as_copy_length(char *dst, const char *a)
{
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%s", a);
    if (n < 0)
        return;
    memcpy(dst, buf, (size_t)n); /* @expect cwe=787 kind=truncation-offset sink=memcpy needs=value-range */
}

size_t good_snprintf_clamped_to_last(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s", a);
    if (n < 0 || (size_t)n >= cap)
        n = (int)cap - 1;
    snprintf(out + n, cap - n, "%s", b); /* @nofinding */
    return (size_t)n;
}

size_t good_snprintf_ternary_clamp(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s", a);
    size_t off = ((size_t)n < cap) ? (size_t)n : cap - 1;
    snprintf(out + off, cap - off, "%s", b); /* @nofinding */
    return off;
}

size_t good_snprintf_checked_on_copy(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s", a);
    size_t m = (size_t)n;
    if (m >= cap)
        return 0;
    snprintf(out + n, cap - n, "%s", b); /* @nofinding */
    return m;
}

size_t good_snprintf_unsigned_check(char *out, size_t cap, const char *a)
{
    int n = snprintf(out, cap, "%s", a);
    if ((unsigned)n >= cap)
        return 0;
    out[n] = '\n'; /* @nofinding */
    return (size_t)n;
}

size_t good_snprintf_checked_by_helper(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s", a);
    if (!fits20(n, cap))
        return 0;
    snprintf(out + n, cap - n, "%s", b); /* @nofinding */
    return (size_t)n;
}

size_t good_snprintf_checked_on_both_arms(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s", a);
    if (flag20) {
        if (n < 0 || (size_t)n >= cap)
            return 0;
    } else {
        if (n < 0 || (size_t)n >= cap)
            return 1;
    }
    snprintf(out + n, cap - n, "%s", b); /* @nofinding */
    return (size_t)n;
}

char *good_snprintf_size_query(const char *a)
{
    int n = snprintf(NULL, 0, "x%s", a);
    char *p = malloc((size_t)n + 1);
    if (p == NULL)
        return NULL;
    snprintf(p, (size_t)n + 1, "x%s", a); /* @nofinding */
    return p;
}

/* -- RET-002 ------------------------------------------------------------ */

size_t bad_read_count_terminates(int fd)
{
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    buf[n] = 0; /* @expect cwe=252 kind=unchecked-return-length sink=store needs=dataflow */
    return use_str20(buf);
}

size_t good_read_negative_checked(int fd)
{
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n < 0)
        return 0;
    buf[n] = 0; /* @nofinding */
    return use_str20(buf);
}

void good_read_loop_positive(int fd, char *out)
{
    char buf[256];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0)
        memcpy(out, buf, (size_t)n); /* @nofinding */
}

size_t good_read_checked_by_helper(int fd)
{
    char buf[256];
    long n = read(fd, buf, sizeof(buf) - 1);
    if (!got_bytes20(n))
        return 0;
    buf[n] = 0; /* @nofinding */
    return use_str20(buf);
}

void good_read_checked_then_offset(int fd, char *dst, size_t cap)
{
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n <= 0 || cap < (size_t)n)
        return;
    memcpy(dst + (cap - (size_t)n), buf, (size_t)n); /* @nofinding */
}

size_t good_fread_short_count(FILE *f)
{
    char buf[256];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = 0; /* @nofinding */
    return use_str20(buf);
}

#if !defined(_WIN32) && !defined(__wasi__)
size_t good_readlink_minus_one_checked(const char *path)
{
    char buf[256];
    ssize_t n = readlink(path, buf, sizeof(buf) - 1);
    if (n == -1)
        return 0;
    buf[n] = 0; /* @nofinding */
    return use_str20(buf);
}
#endif

/* -- UNINIT-002 --------------------------------------------------------- */

int good_sscanf_count_compared(const char *s)
{
    int x, y;
    if (sscanf(s, "%d %d", &x, &y) != 2)
        return -1;
    return x + y; /* @nofinding */
}

int good_sscanf_eof_compared(const char *s)
{
    int x;
    int r = sscanf(s, "%d", &x);
    if (r == EOF || r == 0)
        return -1;
    return x; /* @nofinding */
}

int good_sscanf_switch(const char *s)
{
    int x = 0, y = 0;
    switch (sscanf(s, "%d %d", &x, &y)) {
    case 2:
        return x + y; /* @nofinding */
    case 1:
        return x;
    default:
        return 0;
    }
}

int good_sscanf_initialised_output(const char *s)
{
    int x = 7;
    sscanf(s, "%d", &x);
    return x; /* @nofinding */
}

static int parsed20;

int good_sscanf_static_output(const char *s)
{
    sscanf(s, "%d", &parsed20);
    return parsed20; /* @nofinding */
}

int good_sscanf_defaulted_after(const char *s)
{
    int x;
    if (sscanf(s, "%d", &x) != 1)
        x = 0;
    return x; /* @nofinding */
}

int good_sscanf_adjusted_result(const char *s)
{
    int x;
    int r = sscanf(s, "%d", &x);
    if (r - 1)
        return 0;
    return x; /* @nofinding */
}

/* -- NULL-002 ----------------------------------------------------------- */

size_t bad_getenv_passed_directly(void)
{
    return use_str20(getenv("HOME")); /* @expect cwe=690 kind=unchecked-null-return sink=call-arg */
}

size_t bad_strchr_past_separator(const char *s)
{
    char *p = strchr(s, '=');
    return strlen(p + 1); /* @expect cwe=690 kind=unchecked-null-return sink=strlen */
}

size_t bad_getenv_low_half_checked(void)
{
    const char *h = getenv("HOME");
    if ((uint32_t)(uintptr_t)h == 0)
        return 0;
    return strlen(h); /* @expect cwe=690 kind=unchecked-null-return sink=strlen */
}

size_t good_getenv_checked_by_callee(void)
{
    return length_or_zero20(getenv("HOME")); /* @nofinding */
}

size_t good_getenv_defaulted(void)
{
    const char *h = getenv("HOME");
    if (h == NULL)
        h = "/";
    return use_str20(h); /* @nofinding */
}

size_t good_getenv_ternary(void)
{
    const char *h = getenv("HOME");
    return use_str20(h ? h : "/"); /* @nofinding */
}

void good_getenv_flag_passed(void)
{
    const char *e = getenv("HOME");
    use_flagged20(e, e != NULL); /* @nofinding */
}

size_t good_getenv_checked_on_both_arms(int a)
{
    const char *p = getenv("HOME");
    if (a) {
        if (p == NULL)
            return 0;
        use_buf20("a", 1);
    } else {
        if (p == NULL)
            return 1;
        use_buf20("b", 1);
    }
    return use_str20(p); /* @nofinding */
}

size_t good_strtok_for_loop(char *s)
{
    size_t total = 0;
    for (char *t = strtok(s, " "); t != NULL; t = strtok(NULL, " "))
        total += use_str20(t); /* @nofinding */
    return total;
}

const char *good_strrchr_basename(const char *path)
{
    const char *b = strrchr(path, '/');
    return b ? b + 1 : path; /* @nofinding */
}

#if !defined(_WIN32) && !defined(__wasi__)
size_t good_realpath_checked(const char *x)
{
    char *r = realpath(x, NULL);
    if (r == NULL)
        return 0;
    size_t n = use_str20(r); /* @nofinding */
    free(r);
    return n;
}

/* -- NULL-003 ----------------------------------------------------------- */

char good_mmap_minus_one_checked(size_t len)
{
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == (void *)-1) /* @nofinding */
        return 0;
    p[0] = 1;
    char c = p[0];
    munmap(p, len);
    return c;
}

char good_mmap_failed_or_null(size_t len)
{
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || p == NULL) /* @nofinding */
        return 0;
    p[0] = 1;
    char c = p[0];
    munmap(p, len);
    return c;
}

char good_mmap_failed_then_null(size_t len)
{
    char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return 0;
    if (p == NULL) /* @nofinding */
        return 0;
    p[0] = 1;
    char c = p[0];
    munmap(p, len);
    return c;
}
#endif

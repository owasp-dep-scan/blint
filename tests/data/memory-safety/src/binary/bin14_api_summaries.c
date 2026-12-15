/* What the library-call summaries promise, and what they must not.
 *
 * Every function here is a control. The soundness controls keep a
 * value forgotten across a call whatever the summary table says,
 * because the call writes it: getopt writes optind and optarg, a qsort
 * callback can write anything the program can reach, a printf whose
 * format is not a constant, or holds %n, writes through an argument,
 * fgets writes the stream, strtol writes its end pointer, getaddrinfo
 * its result pointer, strncat appends after the existing string,
 * wmemset counts wide characters, puts writes a stream buffer that
 * setvbuf placed in the program, two mmap views of one file share
 * their bytes, madvise(MADV_DONTNEED) zeroes the pages, and setjmp
 * returns a second time with whatever the frame held at the longjmp.
 * The narrowing controls hold only where the manual backs them: a
 * memcpy of a constant length writes exactly those bytes, snprintf with
 * a constant format writes only its buffer, strlen, malloc and free
 * write nothing the caller can see, strcpy returns its destination,
 * and err never returns.
 *
 * The declarations stand in for the headers: stdio.h and friends mark
 * printf and err with attributes that would change the codegen under
 * test, and the tests read the calls, not the warnings. The probes are
 * static, so the -fPIC code reaches them pc-relative and the engine
 * names their data slots.
 *
 * The memcpy length is 64, above the size clang inlines even at -O0. */

#include <stddef.h>

typedef struct _IO_FILE FILE;
#if !defined(_WIN32)
extern FILE *stdin;
#endif
extern char *optarg;
extern int optind, opterr, optopt;

void *malloc(size_t);
void free(void *);
void *memcpy(void *, const void *, size_t);
char *strcpy(char *, const char *);
int printf(const char *, ...);
char *fgets(char *, int, FILE *);
int getopt(int, char *const[], const char *);
void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
/* Declared without the noreturn attribute the manual gives it, so the
 * compiler keeps the call and the code after it, and the engine's
 * no-return fact is what ends the path. mingw-w64 has no err. */
#if !defined(_WIN32)
void err(int, const char *, ...);
#endif
int snprintf(char *, size_t, const char *, ...);
size_t strlen(const char *);
long strtol(const char *, char **, int);
char *strncat(char *, const char *, size_t);
wchar_t *wmemset(wchar_t *, wchar_t, size_t);
#if !defined(_WIN32) && !defined(__wasi__)
struct addrinfo;
int getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
extern FILE *stdout;
int setvbuf(FILE *, char *, int, size_t);
int puts(const char *);
void *mmap(void *, size_t, int, int, int, long);
int madvise(void *, size_t, int);
int setjmp(long *);
void longjmp(long *, int);
#endif

static long g_probe;
static long g_cb_probe;
static char *g_end;
static char g_cat[32];
static wchar_t g_wide[8];
static long g_seen;
static const char g_copy_src[80] =
    "sixteen byte str, thirty two bytes wide, and some more";

static int cmp_desc(const void *a, const void *b)
{
    g_cb_probe = 1;
    return *(const int *)b - *(const int *)a;
}

/* memcpy of a constant length forgets exactly those bytes of dst and
 * keeps the rest of the object, the neighbour object, the global and
 * the source. At -O2 the copy is inlined to register and vector moves
 * and the call is gone, which the -O2 rows record as they are. */
long memcpy_constant_length(long seed)
{
    unsigned char dst[96];
    unsigned char other[64];
    dst[0] = (unsigned char)seed;
    dst[64] = 2;
    dst[95] = 3;
    other[0] = 4;
    other[63] = 5;
    g_probe = 6;
    memcpy(dst, g_copy_src, 64); /* @nofinding */
    return dst[64] + dst[95] + other[0] + other[63] + g_probe + seed;
}

/* getopt writes optind and optarg, which a binary may copy-relocate,
 * so the global set before the call stays forgotten after it. */
int getopt_globals_forgotten(int argc, char **argv)
{
    g_probe = 7;
    int c = getopt(argc, argv, "ab"); /* @nofinding */
    return c + (int)g_probe + optind;
}

/* The array handed to qsort is written by the sort, and the callback
 * writes a global: both are forgotten after the call, whatever their
 * slots held before it. */
long qsort_callback_controls(long seed)
{
    int arr[8];
    for (int i = 0; i < 8; i++) {
        arr[i] = (int)(seed + i);
    }
    g_cb_probe = 0;
    qsort(arr, 8, sizeof(int), cmp_desc); /* @nofinding */
    return (long)arr[0] + g_cb_probe + seed;
}

/* A format that is not a constant may hold %n, so printf keeps the
 * conservative effect and the global set before the call is
 * forgotten. */
long printf_variable_format(const char *fmt, int value)
{
    g_probe = 8;
    printf(fmt, value); /* @expect cwe=134 kind=format-string sink=printf */
    return g_probe + value;
}

/* A constant format with no %n writes nothing through its arguments,
 * but printf writes the stdout buffer, which setvbuf may have placed in
 * the program's own memory: the global is forgotten all the same. */
long printf_constant_format(int value)
{
    unsigned char local[4];
    local[0] = 1;
    local[1] = 2;
    local[2] = 3;
    local[3] = 4;
    g_probe = 9;
    printf("value=%d\n", value); /* @nofinding */
    return (long)local[0] + local[1] + local[2] + local[3] + g_probe + value;
}

/* The same constant format holding %n: the one conversion that writes
 * through a variadic argument, so the promise is off and the global is
 * forgotten. */
long printf_constant_format_percent_n(int value)
{
    int written = 0;
    g_probe = 10;
    printf("a%n", &written); /* @nofinding */
    return (long)written + g_probe + value;
}

/* The FILE * read from stdin is a pointer the state cannot name, and
 * fgets writes through it: the global set before the call is
 * forgotten, while a neighbour object the call never sees keeps its
 * bytes. mingw spells stdin as a macro over its own CRT table, so this
 * control builds on ELF and Mach-O only, where the stream pointer
 * comes through the GOT or a copy relocation. */
#if !defined(_WIN32)
long fgets_stdin_writes_stream(long seed)
{
    unsigned char buf[64];
    unsigned char other[64];
    other[0] = 1;
    other[63] = 2;
    g_probe = 11;
    fgets((char *)buf, (int)(seed % 60) + 4, stdin); /* @nofinding */
    return (long)buf[0] + other[0] + other[63] + g_probe + seed;
}
#endif

/* strcpy returns its destination: the return register holds the same
 * pointer the first argument held, and the destination object is
 * whatever the copy wrote. */
long strcpy_return_is_destination(long seed)
{
    char dst[32];
    dst[0] = 1;
    dst[31] = 2;
    char *r = strcpy(dst, "fits"); /* @nofinding */
    return (long)r + dst[0] + dst[31] + seed;
}

/* err never returns, so the path ends at the call and the store after
 * it is unreachable. mingw-w64 has no err. */
#if !defined(_WIN32)
long err_ends_the_path(int code)
{
    long probe = code + 1;
    if (code < 0) {
        err(1, "failed: %d", code); /* @nofinding */
    }
    probe = probe + 2;
    return probe;
}
#endif

/* strtol stores the end of the number through its second argument:
 * the pointer set before the call is forgotten after it, while the
 * global the call never sees keeps its value. */
long strtol_writes_end_pointer(const char *text)
{
    g_probe = 12;
    g_end = 0;
    long value = strtol(text, &g_end, 10); /* @nofinding */
    return value + g_probe + (long)g_end;
}

/* strncat appends after the string already in the buffer, so the
 * terminator it overwrites at index 8 is forgotten even though the
 * count is small. */
long strncat_appends_after_the_string(void)
{
    for (int i = 0; i < 8; i++) {
        g_cat[i] = 'a';
    }
    g_cat[8] = 0;
    strncat(g_cat, "xyz", 4); /* @nofinding */
    return g_cat[8];
}

/* wmemset counts wide characters: four of them reach g_wide[2], which
 * a byte count of four would not. */
long wmemset_counts_wide_characters(void)
{
    g_wide[2] = 9;
    wmemset(g_wide, 0, 4); /* @nofinding */
    return g_wide[2];
}

/* snprintf with a constant format writes at most its count into its
 * buffer and nothing else the caller holds. */
long snprintf_constant_format(int value)
{
    char buf[32];
    buf[20] = 5;
    g_probe = 13;
    snprintf(buf, 16, "v=%d", value); /* @nofinding */
    return buf[20] + g_probe + value;
}

/* strlen reads its argument and writes nothing. */
long strlen_writes_nothing(const char *text)
{
    g_probe = 14;
    size_t n = strlen(text); /* @nofinding */
    return (long)n + g_probe;
}

/* malloc and free write nothing the caller can see: the global set
 * before each call keeps its value after it. */
long malloc_free_keep_globals(long seed)
{
    g_probe = 15;
    unsigned char *p = malloc(32); /* @nofinding */
    if (!p) {
        return -1;
    }
    p[0] = (unsigned char)seed;
    g_probe = 16;
    free(p); /* @nofinding */
    return seed + g_probe;
}

#if !defined(_WIN32) && !defined(__wasi__)
/* getaddrinfo stores the result list through its fourth argument; the
 * third is the hints it only reads. */
long getaddrinfo_writes_result(const char *host)
{
    static struct addrinfo *result;
    result = 0;
    getaddrinfo(host, "80", 0, &result); /* @nofinding */
    return (long)result;
}

/* After setvbuf hands stdout a buffer of the program's own, puts
 * writes the text into it. */
long puts_writes_the_stream_buffer(void)
{
    static char buffer[64];
    setvbuf(stdout, buffer, 0, sizeof(buffer)); /* @nofinding */
    buffer[0] = 0;
    puts("hi"); /* @nofinding */
    return buffer[0];
}

/* Two shared views of one file are the same bytes: the store through
 * the second view is what the first one reads. */
long mmap_views_alias(int fd)
{
    long *first = mmap(0, 4096, 3, 1, fd, 0); /* @nofinding */
    long *second = mmap(0, 4096, 3, 1, fd, 0); /* @nofinding */
    *first = 1;
    *second = 2;
    g_seen = *first;
    return g_seen;
}

/* MADV_DONTNEED drops the pages of a private mapping, and the next
 * read sees zeroes. */
static char g_page[8192] __attribute__((aligned(4096)));
long madvise_zeroes_the_page(void)
{
    g_page[0] = 7;
    madvise(g_page, 4096, 4); /* @nofinding */
    return g_page[0];
}

/* setjmp returns a second time when longjmp is called, with whatever
 * the frame held then, so the local set before the call is not known
 * after it. */
static long g_jump[64];
long setjmp_returns_twice(long seed)
{
    volatile long marker = 23130;
    if (setjmp(g_jump)) { /* @nofinding */
        return marker;
    }
    marker = seed;
    longjmp(g_jump, 1);
    return 0;
}
#endif

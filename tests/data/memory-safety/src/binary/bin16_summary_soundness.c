/* Function summaries: the facts a summary must not claim.
 *
 * Each function here does something its summary could easily get wrong:
 * a write through a pointer it stored where a callee finds it, a write
 * through a parameter it reloads after a call, two different format
 * parameters, a format it reads from a writable global, a free or a
 * copy that a conditional tail jump makes on one edge only, and a path
 * that runs off the end after a call the analysis cannot prove never
 * comes back. Every caller below keeps the conservative effect at the
 * call, or the summary keeps the some-path reading.
 *
 * The wrappers have protected visibility, so their callers in this
 * shared object bind to them and would take their summaries. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BOUND __attribute__((visibility("protected"))) __attribute__((noinline))

/* The volatile read keeps the callers' writes alive at -O2. */
__attribute__((noinline)) void sink_int(const int *p)
{
    volatile int c = *p;
    (void)c; /* @nofinding */
}

/* ---- a write through a pointer stored where the callee finds it ---- */

int *g_leaked;

/* Writes its parameter, and then the object g_leaked points to. */
BOUND void write_param_and_leaked(int *q)
{
    *q = 1;        /* @nofinding */
    *g_leaked = 7; /* @nofinding */
}

/* Stores its first parameter where write_param_and_leaked finds it, so
 * the call writes the first parameter's object although no write names
 * it. Then it writes its second parameter through a reloaded copy. */
BOUND void leak_then_call(int *p, int *r)
{
    int t = 0;
    g_leaked = p;              /* @nofinding */
    write_param_and_leaked(&t);
    sink_int(&t);
    *r = 0; /* @nofinding */
}

void leak_caller(void)
{
    int x = 5;
    int y = 6;
    leak_then_call(&x, &y); /* @nofinding */
    sink_int(&x);
    sink_int(&y);
}

/* ---- formats the callers' gate cannot check ---- */

/* Both parameters reach printf as formats: a caller that passes one
 * constant may still pass a second format that stores through p. */
BOUND void two_formats(const char *a, const char *b, int *p)
{
    printf(a);    /* @expect cwe=134 kind=format-string sink=printf */
    printf(b, p); /* @expect cwe=134 kind=format-string sink=printf */
}

void two_formats_caller(const char *b)
{
    int z = 5;
    two_formats("hello\n", b, &z); /* @nofinding */
    sink_int(&z);
}

/* The format is read from a writable global, so nothing proves it holds
 * no conversion that stores through p. */
const char *g_format = "%d\n";

BOUND void global_format(int *p)
{
    printf(g_format, p); /* @nofinding */
}

void global_format_caller(void)
{
    int w = 5;
    global_format(&w); /* @nofinding */
    sink_int(&w);
}

/* ---- effects a conditional tail jump makes on one edge only ---- */

typedef struct item {
    char *name;
    int refs;
} item_t;

BOUND void item_destroy(item_t *it)
{
    free(it->name); /* @nofinding */
    free(it);       /* @nofinding */
}

/* At -O2 the call is a conditional tail jump on x86-64: the item is
 * freed on the taken edge only. */
BOUND void item_release_if(item_t *it, int last)
{
    if (last)
        item_destroy(it); /* @nofinding */
}

BOUND void copy_eight(char *dst, const char *src)
{
    memcpy(dst, src, 8); /* @nofinding */
}

/* The copy is made on the taken edge only, so its length is a bound. */
BOUND void copy_eight_if(char *dst, const char *src, int go)
{
    if (go)
        copy_eight(dst, src); /* @nofinding */
}

/* The same two wrappers written as one conditional tail jump, the form
 * clang emits for them once the frame pointer is gone. */
#if defined(__ELF__) && (defined(__x86_64__) || defined(__aarch64__))
__attribute__((visibility("protected"))) __attribute__((naked)) void item_release_if_jcc(item_t *it, int last)
{
#if defined(__x86_64__)
    __asm__ volatile("testl %esi, %esi\n\tjne item_destroy\n\tret");
#else
    __asm__ volatile("cbnz w1, item_destroy\n\tret");
#endif
}

__attribute__((visibility("protected"))) __attribute__((naked)) void copy_eight_if_jcc(char *dst, const char *src, int go)
{
#if defined(__x86_64__)
    __asm__ volatile("testl %edx, %edx\n\tjne copy_eight\n\tret");
#else
    __asm__ volatile("cbnz w2, copy_eight\n\tret");
#endif
}
#endif

/* ---- a path that runs off the end ---- */

void (*g_exit_hook)(void);

/* The compiler trusts the hook never to return and emits nothing after
 * the call; the analysis cannot prove that, so the function may come
 * back and its callers keep their paths. */
BOUND void halt_through_hook(void)
{
    g_exit_hook(); /* @nofinding */
    __builtin_unreachable();
}

int halt_caller(int code)
{
    if (code)
        halt_through_hook();
    return code; /* @nofinding */
}

/* ---- writes and returns the state can only partly name ---- */

/* The store goes through whichever pointer the condition picks. */
BOUND void store_selected(int *p, int *r, int c, int *s)
{
    *s = 1;            /* @nofinding */
    *(c ? p : r) = 0;  /* @nofinding */
}

void selected_caller(int c)
{
    int x = 5;
    int y = 6;
    int z = 0;
    store_selected(&x, &y, c, &z); /* @nofinding */
    sink_int(&x);
    sink_int(&y);
    sink_int(&z);
}

/* Returns a pointer into its argument, not the argument itself. */
BOUND char *skip_four(char *p)
{
    return p + 4; /* @nofinding */
}

/* Returns an allocation it has already freed: no fresh allocation. */
BOUND void *freed_allocation(size_t n)
{
    void *p = malloc(n);
    free(p);  /* @nofinding */
    return p; /* @expect cwe=416 kind=use-after-free sink=return */
}

/* ---- code the engine reads only in part ---- */

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
/* A system call writes the buffer, and no instruction the engine models
 * shows it. */
BOUND long read_by_syscall(int fd, char *buf, unsigned long n)
{
    long ret;
#if defined(__x86_64__)
    __asm__ volatile("syscall" : "=a"(ret) : "a"(0L), "D"((long)fd), "S"(buf), "d"(n) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = 63;
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    ret = x0;
#endif
    return ret; /* @nofinding */
}

int syscall_caller(void)
{
    char b[16];
    b[0] = 'x';
    read_by_syscall(0, b, sizeof(b)); /* @nofinding */
    return b[0];
}

/* Three shapes C does not produce, written out: a store that runs on
 * into the next function, a free guarded by a test of the pointer's low
 * 32 bits only, and a loop whose head is the entry block. */
void store_then_fall(long *p);
void store_second(long *p);
void free_if_low_half(void *p);
void free_on_count_five(void *p, long n);

#if defined(__x86_64__)
__asm__(".text\n"
        ".globl store_then_fall\n.protected store_then_fall\n.type store_then_fall,@function\n"
        "store_then_fall:\n"
        "    movq $0, (%rdi)\n"
        ".size store_then_fall, .-store_then_fall\n"
        ".globl store_second\n.protected store_second\n.type store_second,@function\n"
        "store_second:\n"
        "    movq $1, 8(%rdi)\n"
        "    ret\n"
        ".size store_second, .-store_second\n"
        ".globl free_if_low_half\n.protected free_if_low_half\n.type free_if_low_half,@function\n"
        "free_if_low_half:\n"
        "    testl %edi, %edi\n"
        "    je 1f\n"
        "    jmp free@PLT\n"
        "1:  ret\n"
        ".size free_if_low_half, .-free_if_low_half\n"
        ".globl free_on_count_five\n.protected free_on_count_five\n.type free_on_count_five,@function\n"
        "free_on_count_five:\n"
        "    testq %rsi, %rsi\n"
        "    je 2f\n"
        "    cmpq $5, %rsi\n"
        "    jne 1f\n"
        "    pushq %rdi\n"
        "    pushq %rsi\n"
        "    subq $8, %rsp\n"
        "    call free@PLT\n"
        "    addq $8, %rsp\n"
        "    popq %rsi\n"
        "    popq %rdi\n"
        "1:  decq %rsi\n"
        "    jmp free_on_count_five\n"
        "2:  ret\n"
        ".size free_on_count_five, .-free_on_count_five\n");
#else
__asm__(".text\n"
        ".globl store_then_fall\n.protected store_then_fall\n.type store_then_fall,%function\n"
        "store_then_fall:\n"
        "    str xzr, [x0]\n"
        ".size store_then_fall, .-store_then_fall\n"
        ".globl store_second\n.protected store_second\n.type store_second,%function\n"
        "store_second:\n"
        "    mov x1, #1\n"
        "    str x1, [x0, #8]\n"
        "    ret\n"
        ".size store_second, .-store_second\n"
        ".globl free_if_low_half\n.protected free_if_low_half\n.type free_if_low_half,%function\n"
        "free_if_low_half:\n"
        "    cbz w0, 1f\n"
        "    b free\n"
        "1:  ret\n"
        ".size free_if_low_half, .-free_if_low_half\n"
        ".globl free_on_count_five\n.protected free_on_count_five\n.type free_on_count_five,%function\n"
        "free_on_count_five:\n"
        "    cbz x1, 2f\n"
        "    cmp x1, #5\n"
        "    b.ne 1f\n"
        "    stp x29, x30, [sp, #-32]!\n"
        "    stp x0, x1, [sp, #16]\n"
        "    bl free\n"
        "    ldp x0, x1, [sp, #16]\n"
        "    ldp x29, x30, [sp], #32\n"
        "1:  sub x1, x1, #1\n"
        "    b free_on_count_five\n"
        "2:  ret\n"
        ".size free_on_count_five, .-free_on_count_five\n");
#endif

long fall_caller(void)
{
    long pair[2];
    pair[0] = 5;
    pair[1] = 6;
    store_then_fall(pair); /* @nofinding */
    return pair[0] + pair[1];
}
#endif

int main(void)
{
    item_t *it = (item_t *)calloc(1, sizeof(*it));
    char buf[8];
    leak_caller();
    two_formats_caller("%d\n");
    global_format_caller();
    if (it != NULL)
        item_release_if(it, 1);
    copy_eight_if(buf, "abcdefgh", 1);
    selected_caller(1);
    (void)freed_allocation(8);
    (void)skip_four(buf);
    return halt_caller(0);
}

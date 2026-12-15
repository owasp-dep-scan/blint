/* Function summaries: what a wrapper does to its caller's state.
 *
 * The pass summarises the binary's own functions bottom-up over the call
 * graph. A call takes the callee's summary only when it is bound to the
 * local definition: a direct call, or an ELF stub whose slot names a
 * locally defined symbol the load-time lookup cannot replace. The
 * protected-visibility wrappers here are called directly, so their
 * summaries apply; the default-visibility twin is reached through its
 * PLT stub and can be replaced by another definition at load time, so
 * its call keeps the conservative effect.
 *
 * The rest of the file holds the soundness controls: a callee that
 * writes a global, stores its argument into a global, or calls through
 * a function pointer keeps nothing narrow at its call site; a mutually
 * recursive pair stays conservative; a callee that returns twice leaves
 * its caller without a summary; a callee that never returns ends the
 * caller's path, while one that only usually aborts does not; and a
 * helper that writes its destination on some paths only promises an
 * upper bound, never an exact length. */
#if !defined(__wasm__)
#include <setjmp.h>
#endif
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* ---- the bound copy wrapper, and its interposable twin ---- */

/* The volatile read keeps the callers' buffer writes alive at -O2. */
__attribute__((noinline)) void consume(const char *p, size_t n)
{
    volatile char c = n ? p[0] : 0;
    (void)c; /* @nofinding */
}

__attribute__((visibility("protected"))) __attribute__((noinline)) void p_copy_bytes(char *dst, const char *src, size_t n)
{
    memcpy(dst, src, n); /* @nofinding */
}

__attribute__((noinline)) void d_copy_bytes(char *dst, const char *src, size_t n)
{
    memcpy(dst, src, n); /* @nofinding */
}

static long g_probe;

void p_bad_helper_overflow(const char *in)
{
    char buf[16];
    char probe[16];
    probe[0] = 1;
    probe[15] = 2;
    buf[0] = 7;
    g_probe = 5;
    p_copy_bytes(buf, in, 64); /* @expect cwe=121 kind=stack-buffer-overflow sink=p_copy_bytes needs=interproc frame-layout */
    consume(buf, sizeof(buf));
    consume(probe, sizeof(probe));
    consume((char *)&g_probe, sizeof(g_probe));
}

void p_good_helper_fits(const char *in)
{
    char buf[16];
    p_copy_bytes(buf, in, sizeof(buf)); /* @nofinding */
    consume(buf, sizeof(buf));
}

void d_bad_helper_overflow(const char *in)
{
    char buf[16];
    g_probe = 5;
    d_copy_bytes(buf, in, 64); /* @expect cwe=121 kind=stack-buffer-overflow sink=d_copy_bytes needs=interproc frame-layout */
    consume(buf, sizeof(buf));
    consume((char *)&g_probe, sizeof(g_probe));
}

/* ---- a helper that writes only on some paths promises a bound ---- */

__attribute__((visibility("protected"))) __attribute__((noinline)) void copy_if_flagged(char *dst, const char *src, size_t n, int go)
{
    if (go)
        memcpy(dst, src, n); /* @nofinding */
}

void upper_bound_caller(char *buf, const char *in)
{
    copy_if_flagged(buf, in, 8, 1); /* @nofinding */
    buf[8] = 1;
    consume(buf, sizeof(buf));
}

/* ---- soundness controls: what the summary must not narrow ---- */

static long g_cell;
char *g_slot;

void pong(char *p);
void ping(char *p);

__attribute__((visibility("protected"))) __attribute__((noinline)) void bump_global(void)
{
    g_cell += 1; /* @nofinding */
}

void global_writer_caller(void)
{
    g_cell = 7; /* @nofinding */
    bump_global();
    g_cell += 1;
}

__attribute__((visibility("protected"))) __attribute__((noinline)) void stash(char *p)
{
    g_slot = p; /* @nofinding */
}

void stash_caller(char *in)
{
    char buf[16];
    buf[0] = 1;
    stash(buf); /* @nofinding */
    g_slot[0] = 2;
    consume(buf, sizeof(buf));
}

static void the_callback(char *p)
{
    p[0] = 2; /* @nofinding */
}

__attribute__((visibility("protected"))) __attribute__((noinline)) void run_callback(void (*cb)(char *), char *p)
{
    cb(p); /* @nofinding */
}

void callback_caller(char *in)
{
    char buf[16];
    buf[0] = 1;
    run_callback(the_callback, buf); /* @nofinding */
    buf[1] = 2;
    consume(buf, sizeof(buf));
}

__attribute__((visibility("protected"))) __attribute__((noinline)) void ping(char *p)
{
    if (p[0])
        pong(p + 1); /* @nofinding */
}

__attribute__((visibility("protected"))) __attribute__((noinline)) void pong(char *p)
{
    if (p[0])
        ping(p + 1); /* @nofinding */
}

void recursion_caller(char *in)
{
    char buf[16];
    buf[0] = 1;
    ping(buf); /* @nofinding */
    buf[1] = 2;
    consume(buf, sizeof(buf));
}

/* ---- a callee that returns twice, and one that never returns ---- */

/* WASI's libc has no setjmp: the returns-twice control is built
 * everywhere else. */
#if !defined(__wasm__)

jmp_buf g_env;

__attribute__((visibility("protected"))) __attribute__((noinline)) int catch_once(void)
{
    if (setjmp(g_env) == 0) /* @nofinding */
        return 0;
    return 1;
}

void after_catch(void)
{
    char local[8];
    local[0] = 1;
    catch_once(); /* @nofinding: the callee returns twice, so its caller has no summary */
    local[1] = 2;
    consume(local, sizeof(local));
}

#endif

__attribute__((visibility("protected"))) __attribute__((noinline)) void die_now(void)
{
    abort(); /* @nofinding */
}

__attribute__((visibility("protected"))) __attribute__((noinline)) void stop_here(void)
{
    die_now(); /* @nofinding */
}

void never_reached(char *buf)
{
    buf[0] = 1;
    stop_here(); /* @nofinding: the callee never returns, so this path ends here */
    buf[1] = 2;
}

__attribute__((visibility("protected"))) __attribute__((noinline)) void maybe_die(int x)
{
    if (x)
        abort(); /* @nofinding */
}

void usually_survives(char *buf)
{
    buf[0] = 1;
    maybe_die(0); /* @nofinding */
    buf[1] = 2;
}

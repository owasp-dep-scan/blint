/* The shapes the MIPS64 semantics must not misread.
 *
 * Every function here pins one fact the n64 reading gets wrong easily:
 * the prologue whose stores save ra, fp and gp and whose frame pointer
 * copies the stack pointer, a call whose ninth argument travels in the
 * outgoing slot at the stack pointer, a NULL-guarded free whose branch
 * compares the register itself (the architecture has no flags), and a
 * copy whose destination sits at the frame offset the disassembly
 * shows. The build fills the branches' delay slots itself, so the
 * tracker reads the same records the file carries with the slots the
 * assembler placed.
 *
 * The C functions stay freestanding-compatible: memcpy, memset and
 * free are declared by their headers and left undefined, the way the
 * other fixtures leave libc calls undefined in these shared objects. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Protected, so the callers' calls bind to this definition and the
 * summaries reach them; an exported callee could be interposed. */
__attribute__((visibility("protected"), noinline)) void mips_sink(const char *p)
{
    volatile char c = *p;
    (void)c; /* @nofinding */
}

/* ---- the frame the prologue tracker recovers ----
 *
 * ra, fp and gp are saved by the stores the n64 prologue emits, the
 * frame pointer fp reads the moved stack pointer, and the buffer sits
 * inside the run the saved-register rule bounds. */
__attribute__((noinline)) long mips_frame_user(const char *src)
{
    char buf[32];
    memset(buf, 'M', 16); /* @nofinding */
    mips_sink(buf);       /* @nofinding */
    return src[0] + buf[4];
}

/* ---- a call whose ninth argument travels on the stack ----
 *
 * The n64 convention fills $4-$11 and passes the ninth argument in the
 * outgoing slot at the caller's stack pointer, where the callee reads
 * it at its own entry slot at sp+0. */
__attribute__((visibility("protected"), noinline)) void mips_nine(
    char *a, char *b, char *c, char *d, char *e, char *f, char *g, char *h, long i)
{
    a[0] = (char)i; /* @nofinding */
    mips_sink(b);   /* @nofinding */
    mips_sink(c);   /* @nofinding */
}

void mips_stack_call(char *p, long n)
{
    mips_nine(p, p, p, p, p, p, p, p, n); /* @nofinding */
    mips_sink(p);                         /* @nofinding */
}

/* ---- a free guarded by the whole pointer ----
 *
 * The branch compares $4 against zero in the instruction itself, so
 * the zero edge proves the object absent and the free keeps its
 * every-path fact on the edge where the pointer stands. */
void mips_maybe_free(char *p)
{
    if (p != 0) { /* @nofinding */
        free(p);
    }
}

/* ---- a data address the position-independent code builds ----
 *
 * The accessor returns the address of this object through the
 * gp-relative pair the target uses. The object is protected, so the
 * engine must give the pointer an address nothing can claim as a
 * constant: the module's $gp is the caller's to set, and no link-time
 * word the engine reads names it. */
__attribute__((visibility("protected"))) char g_mips_target;

char *mips_data_addr(void)
{
    return &g_mips_target; /* @nofinding */
}

/* ---- a copy whose destination the frame holds ----
 *
 * The buffer's offset comes from the build's own disassembly; the
 * call must read the destination as a pointer into the frame and the
 * length as the constant the source names. */
void mips_copy_probe(const unsigned char *src)
{
    unsigned char buf[16];
    memcpy(buf, src, 16); /* @nofinding */
    mips_sink((const char *)buf); /* @nofinding */
}

/* ---- a return that ends the path ----
 *
 * jr $ra ends the path; the epilogue's slots stay behind it. */
long mips_ret(long v)
{
    return v + 1; /* @nofinding */
}

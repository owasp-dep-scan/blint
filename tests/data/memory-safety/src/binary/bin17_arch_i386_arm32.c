/* The shapes the i386 and ARM32 semantics must not misread.
 *
 * Every function here pins one fact the 32-bit targets get wrong
 * easily: a conditional store, call or return whose skipped edge
 * still runs, a literal pool whose word is a size, the
 * position-independent address idioms, an i386 call whose outgoing
 * slots an earlier call filled, a GOT base register a callee does
 * not preserve, an argument layout a 64-bit parameter shifts, and
 * the run-time helpers whose argument order differs from the C
 * functions. The forms C cannot spell (a Thumb IT block around a
 * store, a conditional call, a callee that does not preserve ebx)
 * are top-level assembly, one branch per target.
 *
 * The assembly pins its state with explicit .arm or .thumb
 * directives and declares every function with .size, so the forms
 * stay in the state their tests read and the engine's symbol walk
 * sees each one's extent whatever the build's own default is. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Protected, so the callers' tail calls bind to this definition and
 * the summaries reach them; an exported callee could be interposed. */
__attribute__((visibility("protected"), noinline)) void sink_char(const char *p)
{
    volatile char c = *p;
    (void)c; /* @nofinding */
}

#if defined(__i386__)
/* A callee the ABI says must preserve ebx, and does not. */
__asm__(
    ".text\n"
    ".balign 4\n"
    ".globl i386_clobber_ebx\n.protected i386_clobber_ebx\n.type i386_clobber_ebx,@function\n"
    "i386_clobber_ebx:\n"
    "  xorl %ebx, %ebx\n"
    "  ret\n"
    ".size i386_clobber_ebx, .-i386_clobber_ebx\n"
    ".globl i386_ret8\n.protected i386_ret8\n.type i386_ret8,@function\n"
    "i386_ret8:\n"
    "  ret $8\n"
    ".size i386_ret8, .-i386_ret8\n"
    ".globl pair_copy\n.protected pair_copy\n.type pair_copy,@function\n"
    "pair_copy:\n"
    "  movl 4(%esp), %eax\n"
    "  movl 16(%esp), %edx\n"
    "  movb (%eax), %al\n"
    "  movb %al, (%edx)\n"
    "  ret\n"
    ".size pair_copy, .-pair_copy\n");

void i386_clobber_ebx(void);
void i386_ret8(void);
void pair_copy(char *dst, long long n, char *src);

/* ---- an i386 call whose outgoing slots an earlier call filled ----
 *
 * The memset fills the outgoing slots with dst, 0xAB and 16; the
 * memcpy then overwrites the same slots with dst, src and n. The
 * call must read the latest value of every slot. */
void stack_args_overwritten(unsigned char *dst, const char *src, unsigned n)
{
    memset(dst, 0xAB, 16); /* @nofinding */
    memcpy(dst, src, n);   /* @nofinding */
    sink_char((const char *)dst);
}

/* ---- the GOT base across a call, and a callee that breaks it ----
 *
 * ebx is callee-saved, so the second memcpy may still address data
 * through the GOT base the prologue left in it. The stub in between
 * does not preserve ebx, and the state must not keep the old base
 * after it. */
void ebx_caller(unsigned char *dst, const char *src)
{
    memcpy(dst, src, 16); /* @nofinding */
    i386_clobber_ebx();
    memcpy(dst, src, 16); /* @nofinding */
    sink_char((const char *)dst);
}

void pair_caller(unsigned char *dst, long long n, unsigned char *src)
{
    pair_copy((char *)dst, n, (char *)src); /* @nofinding */
    sink_char((const char *)src);
}
#endif

#if defined(__arm__) || defined(__thumb__)
/* The run-time helpers, with the argument orders the run-time ABI
 * gives: the memset helper takes the length before the fill value,
 * the clear helper the length alone. */
void __aeabi_memset(void *dest, unsigned n, int c);
void __aeabi_memclr(void *dest, unsigned n);

void aeabi_caller(unsigned char *dst, unsigned char *dst2)
{
    __aeabi_memset(dst, 16, 'A'); /* @nofinding */
    __aeabi_memclr(dst2, 16);     /* @nofinding */
    memset(dst2, 'A', 16);        /* @nofinding */
    sink_char((const char *)dst);
    sink_char((const char *)dst2);
}

/* A Thumb-2 build assembles every conditional form inside an IT block
 * (the ARM-state encodings do not exist there), an ARM build assembles
 * them with the condition in the operand field. The state is chosen by
 * the build, not by __thumb__: the zig armhf build compiles its C in
 * ARM state but still defines __thumb__, so the Thumb-2 target carries
 * -DBIN17_THUMB and the ARM-state target gets the plain block. */
#if defined(BIN17_THUMB)
__asm__(
    ".text\n"
    ".balign 4\n"
    ".syntax unified\n"
    ".thumb\n"
    ".globl arm_cond_store\n.protected arm_cond_store\n.type arm_cond_store,%function\n"
    "arm_cond_store:\n"
    "  .thumb_func\n"
    "  cmp r1, #0\n"
    "  it ne\n"
    "  movne r3, #'Z'\n"
    "  it ne\n"
    "  strne r3, [r0]\n"
    "  bx lr\n"
    ".size arm_cond_store, .-arm_cond_store\n"
    ".globl arm_cond_call\n.protected arm_cond_call\n.type arm_cond_call,%function\n"
    "arm_cond_call:\n"
    "  .thumb_func\n"
    "  ldr r2, .Lc16\n"
    "  cmp r3, #0\n"
    "  it ne\n"
    "  blne memcpy\n"
    "  bx lr\n"
    "  .balign 4\n"
    ".Lc16: .word 16\n"
    ".size arm_cond_call, .-arm_cond_call\n"
    ".globl arm_cond_return\n.protected arm_cond_return\n.type arm_cond_return,%function\n"
    "arm_cond_return:\n"
    "  .thumb_func\n"
    "  cmp r0, #0\n"
    "  it ne\n"
    "  bxne lr\n"
    "  movs r0, #'Y'\n"
    "  bx lr\n"
    ".size arm_cond_return, .-arm_cond_return\n"
    ".globl pair_copy\n.protected pair_copy\n.type pair_copy,%function\n"
    "pair_copy:\n"
    "  .thumb_func\n"
    "  ldrb r1, [r0]\n"
    "  ldr r3, [sp]\n"
    "  strb r1, [r3]\n"
    "  bx lr\n"
    ".size pair_copy, .-pair_copy\n"
    ".globl pair_low_test\n.protected pair_low_test\n.type pair_low_test,%function\n"
    "pair_low_test:\n"
    "  .thumb_func\n"
    "  cmp r0, #0\n"
    "  it ne\n"
    "  movne r3, #'X'\n"
    "  it ne\n"
    "  strne r3, [r2]\n"
    "  bx lr\n"
    ".size pair_low_test, .-pair_low_test\n"
    ".globl thumb_cond_store\n.protected thumb_cond_store\n.type thumb_cond_store,%function\n"
    "thumb_cond_store:\n"
    "  .thumb_func\n"
    "  cmp r1, #0\n"
    "  it ne\n"
    "  movne r3, #'Z'\n"
    "  it ne\n"
    "  strne r3, [r0]\n"
    "  bx lr\n"
    ".size thumb_cond_store, .-thumb_cond_store\n"
    ".globl thumb_cond_call\n.protected thumb_cond_call\n.type thumb_cond_call,%function\n"
    "thumb_cond_call:\n"
    "  .thumb_func\n"
    "  cmp r2, #0\n"
    "  it ne\n"
    "  blne memcpy\n"
    "  bx lr\n"
    ".size thumb_cond_call, .-thumb_cond_call\n"
    ".globl thumb_cond_return\n.protected thumb_cond_return\n.type thumb_cond_return,%function\n"
    "thumb_cond_return:\n"
    "  .thumb_func\n"
    "  cmp r0, #0\n"
    "  it ne\n"
    "  bxne lr\n"
    "  movs r0, #'Y'\n"
    "  bx lr\n"
    ".size thumb_cond_return, .-thumb_cond_return\n");
#else
__asm__(
    ".text\n"
    ".balign 4\n"
    ".syntax unified\n"
    ".arm\n"
    ".globl arm_cond_store\n.protected arm_cond_store\n.type arm_cond_store,%function\n"
    "arm_cond_store:\n"
    "  cmp r1, #0\n"
    "  movne r3, #'Z'\n"
    "  strne r3, [r0]\n"
    "  bx lr\n"
    ".size arm_cond_store, .-arm_cond_store\n"
    ".globl arm_cond_call\n.protected arm_cond_call\n.type arm_cond_call,%function\n"
    "arm_cond_call:\n"
    "  ldr r2, .Lc16\n"
    "  cmp r3, #0\n"
    "  blne memcpy\n"
    "  bx lr\n"
    "  .balign 4\n"
    ".Lc16: .word 16\n"
    ".size arm_cond_call, .-arm_cond_call\n"
    ".globl arm_cond_return\n.protected arm_cond_return\n.type arm_cond_return,%function\n"
    "arm_cond_return:\n"
    "  cmp r0, #0\n"
    "  bxeq lr\n"
    "  mov r0, #'Y'\n"
    "  bx lr\n"
    ".size arm_cond_return, .-arm_cond_return\n"
    ".globl pair_copy\n.protected pair_copy\n.type pair_copy,%function\n"
    "pair_copy:\n"
    "  ldrb r1, [r0]\n"
    "  ldr r3, [sp]\n"
    "  strb r1, [r3]\n"
    "  bx lr\n"
    ".size pair_copy, .-pair_copy\n"
    ".globl pair_low_test\n.protected pair_low_test\n.type pair_low_test,%function\n"
    "pair_low_test:\n"
    "  cmp r0, #0\n"
    "  movne r3, #'X'\n"
    "  strne r3, [r2]\n"
    "  bx lr\n"
    ".size pair_low_test, .-pair_low_test\n"
    ".globl thumb_cond_store\n.protected thumb_cond_store\n.type thumb_cond_store,%function\n"
    "thumb_cond_store:\n"
    "  cmp r1, #0\n"
    "  movne r3, #'Z'\n"
    "  strne r3, [r0]\n"
    "  bx lr\n"
    ".size thumb_cond_store, .-thumb_cond_store\n"
    ".globl thumb_cond_call\n.protected thumb_cond_call\n.type thumb_cond_call,%function\n"
    "thumb_cond_call:\n"
    "  cmp r2, #0\n"
    "  blne memcpy\n"
    "  bx lr\n"
    ".size thumb_cond_call, .-thumb_cond_call\n"
    ".globl thumb_cond_return\n.protected thumb_cond_return\n.type thumb_cond_return,%function\n"
    "thumb_cond_return:\n"
    "  cmp r0, #0\n"
    "  bxne lr\n"
    "  mov r0, #'Y'\n"
    "  bx lr\n"
    ".size thumb_cond_return, .-thumb_cond_return\n");
#endif

void arm_cond_store(unsigned char *dst, unsigned n);
void arm_cond_call(unsigned char *dst, const char *src, unsigned len, unsigned flag);
unsigned arm_cond_return(unsigned flag);
void thumb_cond_store(unsigned char *dst, unsigned n);
void thumb_cond_call(unsigned char *dst, const char *src, unsigned n);
void thumb_cond_return(unsigned flag);
void pair_copy(char *dst, long long n, char *src);
void pair_low_test(long long v, unsigned char *buf);

void arm_cond_user(unsigned char *dst, const char *src, unsigned n, unsigned flag)
{
    arm_cond_store(dst, flag); /* @nofinding */
    arm_cond_call(dst, src, n, flag); /* @nofinding */
    sink_char((const char *)dst);
    if (arm_cond_return(flag)) { /* @nofinding */
        sink_char(".");
    }
}

void thumb_cond_user(unsigned char *dst, const char *src, unsigned n, unsigned flag)
{
    thumb_cond_store(dst, flag); /* @nofinding */
    thumb_cond_call(dst, src, n); /* @nofinding */
    sink_char((const char *)dst);
    thumb_cond_return(flag); /* @nofinding */
    sink_char(".");
}

/* The caller of the shifted helper: n travels in r2:r3, r1 is
 * padding, and src reaches the stack; a summary of pair_copy must
 * read src there and not in r1. */
void pair_caller(unsigned char *dst, long long n, unsigned char *src)
{
    pair_copy((char *)dst, n, (char *)src); /* @nofinding */
    sink_char((const char *)src);
}

void pair_low_user(long long v, unsigned char *buf)
{
    pair_low_test(v, buf); /* @nofinding */
    sink_char((const char *)buf);
}
#endif

/* ---- a 32-bit pointer compared against zero in one register ----
 *
 * The test covers the whole pointer, so the zero edge proves the
 * object absent and the free keeps its every-path fact. */
void maybe_free(char *p)
{
    if (p != 0) { /* @nofinding */
        free(p);
    }
}

/* ---- a 64-bit value tested against zero ----
 *
 * The whole value is tested, which the build lowers into its two
 * halves; only a test that covers both halves says the value is
 * zero, and nothing here may read as a NULL guard of a pointer the
 * pair does not hold. */
void pair_zero(long long v, unsigned char *buf)
{
    if (v == 0) { /* @nofinding */
        sink_char((const char *)buf);
        return;
    }
    buf[0] = 'x'; /* @nofinding */
}

/* ---- a data address the position-independent code builds at run time ----
 *
 * The accessors below return the address of this object through the
 * forms each target uses: on i386 through the GOT base register, on
 * ARM32 through a literal pool and the program counter, or through a
 * GOT-relative load. The object is protected, so the linker fills
 * the GOT slot at link time and the engine must give the pointer the
 * object's data address, never an unmapped constant or the zero the
 * load-time relocation would leave in the file. */
__attribute__((visibility("protected"))) char g_bin17_target;

#if defined(__i386__)
char *i386_data_addr(void)
{
    return &g_bin17_target; /* @nofinding */
}
#endif

#if defined(__arm__) || defined(__thumb__)
char *arm_data_addr(void)
{
    return &g_bin17_target; /* @nofinding */
}
#endif

/* The destination the callers copy into, so the -O2 builds keep the
 * calls the -O0 ones make. */
void bin17_entry(unsigned char *dst, const char *src, unsigned n, unsigned flag, long long v)
{
    unsigned char tail[8];
    memcpy(tail, src, n < 8 ? n : 8); /* @nofinding */
    sink_char((const char *)tail);
    memcpy(dst, src, n); /* @nofinding */
    sink_char((const char *)dst);
}

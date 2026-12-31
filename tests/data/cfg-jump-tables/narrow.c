/* Switches over every narrow index type, dense enough for a jump table.
 *
 * Neighbouring cases do different things to a volatile, so no compiler can
 * replace the dispatch with arithmetic or a table of values. The build has no
 * libc and never runs.
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

#define NOINLINE __attribute__((noinline))

volatile int out;
NOINLINE void sink(int v) { out = v; }

#define C(n) case n: sink(100 + n * 7); break;
#define D(n, op) case n: out op (n) + 9; break;
#define SIX(a) C(a) D(a + 1, +=) D(a + 2, ^=) D(a + 3, |=) D(a + 4, &=) D(a + 5, *=)
#define SWITCH(name, type, cases)              \
    NOINLINE int name(type v) {                \
        switch (v) { cases default: sink(1); } \
        return out;                            \
    }

SWITCH(sw_u8, u8, SIX(0) SIX(6) C(12) C(13) C(14) C(15))
SWITCH(sw_u16, u16, SIX(0) SIX(6) C(12))
SWITCH(sw_u32, u32, SIX(0) SIX(6) C(12) C(13))
SWITCH(sw_u64, u64, SIX(0) SIX(6) C(12) C(13) C(14))
SWITCH(sw_char, char, SIX('d') SIX('j') SIX('p'))
SWITCH(sw_schar, signed char, SIX(-3) SIX(3))
SWITCH(sw_short, short, SIX(-2) SIX(4) SIX(10))
SWITCH(sw_int, int, SIX(-5) SIX(1) SIX(7) C(13))
SWITCH(sw_u8_offset, u8, SIX(200) SIX(206))
SWITCH(sw_u16_offset, u16, SIX(40000) SIX(40006))

/* A byte and a halfword that live in memory. */
struct op { u8 kind; u8 pad; u16 code; u32 arg; };
SWITCH(sw_value, u32, SIX(1) SIX(7))
NOINLINE int sw_field_u8(struct op *p) {
    switch (p->kind) { SIX(0) SIX(6) C(12) C(13) default: sink(2); }
    return out;
}
NOINLINE int sw_field_u16(struct op *p) {
    switch (p->code) { SIX(0) SIX(6) C(12) C(13) C(14) default: sink(3); }
    return out;
}
/* The second byte of a word, which x86 compilers read through ah or dh. */
NOINLINE int sw_second_byte(u32 v) {
    switch ((u8)(v >> 8)) { SIX(0) SIX(6) C(12) default: sink(4); }
    return out;
}
/* A mask bounds the index with no compare. */
NOINLINE int sw_masked(u32 v) {
    switch (v & 15) { SIX(0) SIX(6) C(12) C(13) C(14) C(15) }
    return out;
}
/* The index is used again after the dispatch. */
NOINLINE int sw_loop(u8 *p, int n) {
    int sum = 0;
    while (n-- > 0) {
        u8 k = *p++;
        switch (k) { SIX(0) SIX(6) C(12) C(13) default: sink(5); }
        sum += k + out;
    }
    return sum;
}

/* The default is unreachable, so a compiler may drop the compare, and then
 * nothing in the code says how long the table is. */
NOINLINE int un_reachable(u8 v) {
    switch (v) { SIX(0) SIX(6) C(12) C(13) C(14) default: __builtin_unreachable(); }
    return out;
}

NOINLINE int un_reachable_masked(u32 v) {
    switch (v & 15) { SIX(0) SIX(6) C(12) default: __builtin_unreachable(); }
    return out;
}

/* An interpreter loop with computed gotos: the opcode is never checked. */
NOINLINE int un_interpreter(u8 *pc) {
    static const void *const labels[] = {&&stop, &&one, &&two, &&three};
    int acc = 0;
#define NEXT goto *labels[*pc++]
    NEXT;
one: sink(acc += 1); NEXT;
two: sink(acc += 2); NEXT;
three: sink(acc *= 3); NEXT;
stop: return acc;
}

void _start(void) {
    struct op o = {(u8)out, 0, (u16)out, 0};
    u8 b[4] = {1, 2, 3, 0};
    sw_u8(out); sw_u16(out); sw_u32(out); sw_u64(out); sw_char(out);
    sw_schar(out); sw_short(out); sw_int(out); sw_u8_offset(out);
    sw_u16_offset(out); sw_value(out); sw_field_u8(&o); sw_field_u16(&o);
    sw_second_byte(out); sw_masked(out); sw_loop(b, 4); un_reachable(out & 7);
    un_reachable_masked(out);
    un_interpreter(b);
    for (;;) {}
}

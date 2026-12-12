/* What a call does to the caller's frame: a callee writing through a
 * pointer argument into the object a frame slot belongs to, an object it
 * cannot reach, and calls that never return. Every function here is a
 * negative control: the callee's write is to the object the caller handed
 * it, and the slots the callee cannot reach keep their values. */
#include <stddef.h>
#include <stdint.h>

/* Declared here rather than taken from stdlib.h, which marks quick_exit as
 * never returning: without that attribute the compiler treats the call in
 * tail_jump_to_no_return as an ordinary call in tail position and leaves a
 * tail jump at -O2. abort and exit are compiler builtins that stay
 * no-return whatever the declaration says. */
void abort(void);
void exit(int);
void quick_exit(int);

struct pair {
    uint32_t head;
    uint32_t tail;
};

__attribute__((noinline)) void fill_head(struct pair *p, uint32_t value)
{
    p->head = value;
}

/* The callee writes p.head through the pointer the caller passed, and
 * reads the slot after the call come back: the slot is whatever the
 * callee wrote, never the caller's constant. */
uint32_t callee_writes_the_object_it_reaches(uint32_t seed)
{
    struct pair p;
    p.head = 11u;
    p.tail = 22u;
    fill_head(&p, 7u); /* @nofinding */
    return p.head + p.tail + seed;
}

/* The second object sits above p in the frame: a write through &p
 * reaches p, whose extent the frame recovers, and nothing above its
 * end, so both of the other object's slots keep their values. */
uint32_t callee_cannot_reach_the_other_object(uint32_t seed)
{
    struct pair other;
    struct pair p;
    other.head = 41u;
    other.tail = 42u;
    p.head = 11u;
    fill_head(&p, 7u); /* @nofinding */
    return other.head + other.tail + p.head + seed;
}

/* A call the import tables name as never returning ends the path: the
 * code after it never runs. */
uint32_t stops_after_direct_call(uint32_t n)
{
    if (n > 3u)
        abort(); /* @nofinding */
    return n + 1u;
}

/* The same kind of call through a function pointer. The pointer is a
 * volatile global whose relocation names exit, so the compiler cannot fold
 * it into a direct call: it loads the pointer and calls through it, and
 * keeps the code after the call because it does not know the target never
 * returns. The import that the pointer holds is no-return, so the path
 * ends at the call all the same. */
void (*volatile leave)(int) = exit;

uint32_t stops_after_indirect_call(uint32_t n)
{
    if (n > 3u)
        leave(1); /* @nofinding */
    return n + 2u;
}

/* A call in tail position to quick_exit, which this file declares without
 * the no-return attribute, so at -O2 the compiler ends the function with a
 * jump to the import instead of a call. The import is no-return, so the
 * path ends at the jump. */
void tail_jump_to_no_return(int code)
{
    quick_exit(code); /* @nofinding */
}

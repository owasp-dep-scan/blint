/* Correct code in shapes that optimising compilers turn into instructions a
 * binary analyser can misread: inlined copies and clears of whole frame
 * objects, structure assignment, jump tables writing in-bounds slots, tail
 * calls, and a table of function pointers. Every line here is a negative
 * control. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct header {
    uint8_t magic[8];
    uint32_t version;
    uint32_t length;
    uint8_t digest[32];
};

__attribute__((noinline)) uint32_t checksum(const void *p, size_t n)
{
    const uint8_t *b = p;
    uint32_t s = 0;
    for (size_t i = 0; i < n; i++)
        s = s * 31u + b[i];
    return s;
}

uint32_t good_inlined_copy(const struct header *in)
{
    struct header h;
    memcpy(&h, in, sizeof(h)); /* @nofinding */
    return checksum(&h, sizeof(h));
}

uint32_t good_struct_assign(const struct header *in)
{
    struct header h = *in; /* @nofinding */
    h.version = 2;
    return checksum(&h, sizeof(h));
}

uint32_t good_inlined_clear(uint32_t version)
{
    struct header h;
    memset(&h, 0, sizeof(h)); /* @nofinding */
    h.version = version;
    return checksum(&h, sizeof(h));
}

uint32_t good_switch_slots(unsigned kind, uint32_t v)
{
    uint32_t slots[8] = {0};
    switch (kind) {
    case 0: slots[0] = v; break;
    case 1: slots[1] = v; break;
    case 2: slots[2] = v; break;
    case 3: slots[3] = v; break;
    case 4: slots[4] = v; break;
    case 5: slots[5] = v; break;
    case 6: slots[6] = v; break;
    default: slots[7] = v; break; /* @nofinding */
    }
    return checksum(slots, sizeof(slots));
}

__attribute__((noinline)) uint32_t step_a(uint32_t v) { return v * 3u + 1u; }
__attribute__((noinline)) uint32_t step_b(uint32_t v) { return v ^ 0x5a5a5a5au; }

uint32_t good_tail_call(uint32_t v)
{
    if (v & 1u)
        return step_a(v); /* @nofinding */
    return step_b(v);
}

typedef uint32_t (*step_fn)(uint32_t);
static const step_fn steps[] = {step_a, step_b};

uint32_t good_indirect_call(unsigned which, uint32_t v)
{
    return steps[which & 1u](v); /* @nofinding */
}

uint32_t good_bounded_loop_copy(const uint8_t *src, size_t n)
{
    uint8_t buf[64];
    size_t take = n < sizeof(buf) ? n : sizeof(buf);
    for (size_t i = 0; i < take; i++)
        buf[i] = src[i]; /* @nofinding */
    return checksum(buf, take);
}

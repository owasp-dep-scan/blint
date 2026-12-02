/* Array indexing with bounds that are wrong in the compiled code.
 *
 * The array extent is a frame slot or a global object whose size is in the
 * symbol table (unstripped) or the section layout (stripped). The index comes
 * from a parameter, so the comparison that guards it decides the verdict. */
#include <stddef.h>
#include <stdint.h>

static int32_t table[32];

__attribute__((noinline)) int32_t sum16(const int32_t *a)
{
    int32_t s = 0;
    for (int i = 0; i < 16; i++)
        s += a[i];
    return s;
}

int32_t bad_off_by_one_copy(const int32_t *src, size_t n)
{
    int32_t local[16];
    if (n > 16)
        return -1;
    for (size_t i = 0; i <= n; i++)
        local[i] = src[i]; /* @expect cwe=193 kind=off-by-one sink=array-store needs=value-range loop-carried */
    return sum16(local);
}

int32_t good_bounded_copy(const int32_t *src, size_t n)
{
    int32_t local[16] = {0};
    if (n > 16)
        return -1;
    for (size_t i = 0; i < n; i++)
        local[i] = src[i]; /* @nofinding */
    return sum16(local);
}

void bad_unchecked_index(int idx, int32_t v)
{
    table[idx] = v; /* @expect cwe=129 kind=unchecked-index sink=array-store */
}

void bad_one_sided_check(int idx, int32_t v)
{
    if (idx < 32)
        table[idx] = v; /* @expect cwe=129 kind=one-sided-check sink=array-store needs=value-range */
}

void good_unsigned_check(int idx, int32_t v)
{
    if ((unsigned)idx < 32u)
        table[idx] = v; /* @nofinding */
}

int32_t good_masked_index(unsigned idx)
{
    return table[idx & 31u]; /* @nofinding */
}

int32_t bad_read_past_end(unsigned idx)
{
    if (idx > 32u)
        return 0;
    return table[idx]; /* @expect cwe=125 kind=out-of-bounds-read sink=array-load needs=value-range */
}

int32_t good_read_in_range(unsigned idx)
{
    if (idx >= 32u)
        return 0;
    return table[idx]; /* @nofinding */
}

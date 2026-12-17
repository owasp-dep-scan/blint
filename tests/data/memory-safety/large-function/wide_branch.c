/* A function larger than the 4096-byte blind disassembly window. The
 * branch at the top reaches the tail label past that window, so a caller
 * that decodes only the first window must not read the branch target as a
 * tail call out of the function. */
volatile int wide_sink;

#define S1 wide_sink = x + 1;
#define S2 S1 S1
#define S4 S2 S2
#define S8 S4 S4
#define S16 S8 S8
#define S32 S16 S16
#define S64 S32 S32
#define S128 S64 S64
#define S256 S128 S128
#define S512 S256 S256

__attribute__((noinline)) int wide_branch(int x)
{
    if (x == 0)
        goto tail;
    S512
tail:
    return x;
}

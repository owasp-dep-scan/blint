/* A named non-function symbol inside a coherent function extent, for the
 * fragment check: a mid-function label is not a real function definition. */
__attribute__((noinline)) void outer(void)
{
    __asm__ volatile(".globl mid_symbol\nmid_symbol:\n nop");
}

/* A number that equals a function's address in a position-fixed program.
 * NUMBER is that address, read from the first link by build.sh. */
#include <stdio.h>
#ifndef NUMBER
#define NUMBER 0x401999
#endif
volatile int sink;
volatile unsigned long wide;
__attribute__((noinline)) static int victim(int x) { sink = x; return x + 1; }
/* noipa keeps the number an argument, in the register a pointer would use. */
__attribute__((noipa)) static void show(unsigned value) { sink = value; }
int main(int argc, char **argv) {
    (void)argv;
#ifdef AS_ARGUMENT
    show(NUMBER);                      /* mov edi, imm32 */
#else
    show(argc);
#endif
    sink = NUMBER;                     /* mov dword ptr [mem], imm32 */
    if (sink == NUMBER) sink = 2;      /* cmp r32, imm32 */
    sink += NUMBER;                    /* add r32, imm32 */
    wide += NUMBER;
    return victim(argc) & 1;
}

# A hand-written routine without a .note.gnu.property section, the usual way
# for a program to lose the CET marking.
    .text
    .globl asm_helper
    .type asm_helper, @function
asm_helper:
#ifdef __x86_64__
    movl %edi, %eax
#else
    movl 4(%esp), %eax
#endif
    addl $1, %eax
    ret
    .size asm_helper, .-asm_helper
    .section .note.GNU-stack,"",@progbits

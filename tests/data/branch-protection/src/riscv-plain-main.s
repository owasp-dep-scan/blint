.section .text
.globl _start
.type _start, @function
_start:
  addi a0, zero, 1
  li a7, 93
  ecall
.size _start, .-_start

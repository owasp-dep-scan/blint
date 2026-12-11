# Small RISC-V executable whose .note.gnu.property carries
# GNU_PROPERTY_RISCV_FEATURE_1_AND with the Zicfilp and Zicfiss bits,
# and whose one function starts with an lpad landing pad.
.section .note.gnu.property, "a"
.align 3
.Lnamesz:
  .long 4
.Ldescsz:
  .long 16
.Ltype:
  .long 5                      # NT_GNU_PROPERTY_TYPE_0
.Lname:
  .asciz "GNU"
.Lprop:
  .long 0xc0000000             # GNU_PROPERTY_RISCV_FEATURE_1_AND
  .long 4                      # pr_datasz
  .long 3                      # CFI_LP_UNLABELED | CFI_SS
  .long 0                      # padding to 8 bytes

.section .text
.globl _start
.type _start, @function
_start:
  lpad 0
  addi a0, zero, 1
  addi a1, zero, 2
  sspush ra
  sspopchk ra
  li a7, 93                    # exit_group
  ecall
.size _start, .-_start

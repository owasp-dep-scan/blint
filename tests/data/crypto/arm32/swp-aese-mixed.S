    .syntax unified
    .arch armv7-a
    .fpu crypto-neon-fp-armv8
    .text
    .arm
    .globl mixed_arm
    .type mixed_arm, %function
mixed_arm:
    swp r0, r1, [r2]
    .inst 0xf3b00302
    swpb r3, r1, [r2]
    add r0, r0, r3
    bx lr
    .size mixed_arm, .-mixed_arm
    .thumb
    .globl mixed_thumb
    .type mixed_thumb, %function
    .thumb_func
mixed_thumb:
    .inst.w 0xffb00302
    stc p5, c1, [r2]
    adds r0, r0, #1
    bx lr
    .size mixed_thumb, .-mixed_thumb

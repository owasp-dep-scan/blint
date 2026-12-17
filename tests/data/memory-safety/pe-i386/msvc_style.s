# MSVC-style i386 code: int3 between functions, mov edi, edi hot-patch slots,
# frameless leaf functions, and a nop-aligned loop head inside a function.
    .intel_syntax noprefix
    .text
    .globl _entry
    .p2align 4
_entry:
    .byte 0x8b, 0xff
    push ebp
    mov ebp, esp
    mov eax, dword ptr [ebp + 8]
    lea ecx, [_table]
    call dword ptr [ecx + eax*4]
    pop ebp
    ret
    .byte 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
    .p2align 4, 0xcc
_hotpatched:
    .byte 0x8b, 0xff
    push ebp
    mov ebp, esp
    mov eax, dword ptr [ebp + 8]
    add eax, 5
    pop ebp
    ret 4
    .p2align 4, 0xcc
_frameless_leaf:
    mov eax, dword ptr [esp + 4]
    lea eax, [eax + eax*2]
    ret
    .p2align 4, 0xcc
_frameless_jump:
    mov eax, dword ptr [esp + 4]
    test eax, eax
    jz 1f
    jmp _frameless_leaf
1:  ret
    .p2align 4, 0xcc
_loop_with_aligned_head:
    mov ecx, dword ptr [esp + 4]
    xor eax, eax
    test ecx, ecx
    jmp 2f
    .p2align 4, 0x90
3:  add eax, ecx
    dec ecx
2:  jnz 3b
    ret
    .p2align 4, 0xcc
_no_frame_after_frame:
    sub esp, 4
    mov dword ptr [esp], 7
    mov eax, dword ptr [esp]
    add esp, 4
    ret
    .p2align 4, 0xcc
    .section .rdata,"dr"
    .p2align 2
_table:
    .long _hotpatched
    .long _frameless_leaf
    .long _frameless_jump
    .long _loop_with_aligned_head
    .long _no_frame_after_frame

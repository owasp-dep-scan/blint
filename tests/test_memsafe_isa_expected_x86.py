"""Hand-checked rows for the x86 operand model, run through both builders.

Each row is a reproducer from the reviews or a form a fix touches, with its
fields checked against the Intel and AMD manuals (see
``test_memsafe_isa_expected``). Register sets are compared by family, so
``rax`` stands for ``al``, ``ax``, ``eax`` and ``rax``, and the registers by
name, width and implicitness as ``check_x86_row`` describes.
"""

from __future__ import annotations

import pytest

from blint.lib.memsafe.isa import InstructionKind, decode_function_bytes
from blint.lib.memsafe.isa.model import MemoryDirection
from tests.test_memsafe_isa_x86 import (
    ADDR,
    POST,
    RETURN,
    RW,
    X64,
    X86,
    Mem,
    R,
    Row,
    W,
    fs,
    push_slot,
    with_implicit,
)

CALL = InstructionKind.CALL
INDIRECT_CALL = InstructionKind.INDIRECT_CALL
TRAP = InstructionKind.TRAP
COND = InstructionKind.COND_BRANCH
_GPR8 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")

# fmt: off
ROWS: tuple[Row, ...] = (
    # ff /3 is the far call: it reads a six-byte pointer (16-bit selector,
    # 32-bit offset), printed without a size keyword, and pushes the
    # selector and the offset in two four-byte slots.
    Row(
        "call_sp_based_operand", X64, "ff5c745a", "call [rsp + 2*rsi + 90]",
        fs("rsp", "rsi"), fs("rsp"), INDIRECT_CALL,
        memory=(Mem("rsp", 6, R, disp=90, index="rsi", scale=2), push_slot("rsp", 8)),
    ),
    Row(
        "call_sp_based_operand_addr32", X64, "67ff5c745a", "call [esp + 2*esi + 90]",
        fs("rsp", "rsi"), fs("rsp"), INDIRECT_CALL,
        memory=(Mem("rsp", 6, R, disp=90, index="rsi", scale=2), push_slot("rsp", 8)),
    ),
    # One-operand imul r/m8: AX <- AL * AH. AL is read and not written alone.
    Row("imul_ah", X64, "f6ec", "imul ah", fs("rax"), fs("rax", "flags")),
    # The x87 compares read ST0 and the operand and write only status bits.
    Row("fcomp_st1", X64, "d8d9", "fcomp st(1)", fs("st0", "st1"), fs()),
    Row("ftst", X64, "d9e4", "ftst", fs("st0"), fs()),
    Row("ftst_i386", X86, "d9e4", "ftst", fs("st0"), fs()),
    Row("fxam", X64, "d9e5", "fxam", fs("st0"), fs()),
    # fst st(i) copies ST0 into ST(i); fcmovcc st, st(i) may overwrite ST0.
    Row("fst_st1", X64, "ddd1", "fst st(1)", fs("st0"), fs("st1")),
    Row(
        "fcmovb_st1", X64, "dac1", "fcmovb st, st(1)",
        fs("st0", "st1", "flags"), fs("st0"),
    ),
    # An address-size override changes the base register's name, not its family.
    Row(
        "or_addr32_sp_base", X64, "670ab4d4173b2312",
        "or dh, byte ptr [esp + 8*edx + 304298775]",
        fs("rdx", "rsp"), fs("rdx", "flags"),
        memory=(Mem("rsp", 1, R, disp=304298775, index="rdx", scale=8),),
    ),
    # VEX encodings zero the upper register bits in both modes.
    Row(
        "vex_zero_upper_i386", X86, "c5c962e7", "vpunpckldq xmm4, xmm6, xmm7",
        fs("xmm6", "xmm7"), fs("xmm4"), zero_extends=fs("xmm4"),
    ),
    # bound reads the lower and the upper bound: twice the register width.
    Row(
        "bound_32", X86, "62470a", "bound eax, dword ptr [edi + 10]",
        fs("eax", "edi"), fs(), memory=(Mem("edi", 8, R, disp=10),),
    ),
    Row(
        "bound_16", X86, "66624702", "bound ax, word ptr [edi + 2]",
        fs("eax", "edi"), fs(), memory=(Mem("edi", 4, R, disp=2),),
    ),
    # A 16-bit near call pushes a 16-bit return address.
    Row(
        "call_rel16", X86, "66e80000", "call 0",
        fs("esp"), fs("esp"), CALL, memory=(push_slot("esp", 2),),
        imms=(0,), target=4100,
    ),
    # clflush acts on the cache line of one byte of the operand and moves no data.
    Row("clflush", X64, "0fae3f", "clflush byte ptr [rdi]", fs("rdi"), fs(), memory=(Mem("rdi", 1, MemoryDirection.PREFETCH),)),
    # leave sets the stack pointer from the frame pointer and pops the frame
    # pointer from [rbp]; the old stack pointer is not read.
    Row("leave", X64, "c9", "leave", fs("rbp"), fs("rsp", "rbp"), memory=(Mem("rbp", 8, R),)),
    # ud1 raises #UD before it evaluates its operands.
    Row("ud1_registers", X64, "0fb9c8", "ud1 ecx, eax", fs(), fs(), TRAP, unread=fs("ecx", "eax")),
    # emms resets the x87 tag word, which the model does not carry.
    Row("emms", X64, "0f77", "emms", fs(), fs()),
    # 0x67 selects the 32-bit (64-bit mode) or 16-bit (32-bit mode) pointers.
    Row(
        "movsb_addr32", X64, "67a4", "movsb byte ptr es:[edi], byte ptr [esi]",
        fs("rdi", "rsi", "flags"), fs("rdi", "rsi"), zero_extends=fs("rdi", "rsi"),
        memory=(Mem("rdi", 1, W, segment="es"), Mem("rsi", 1, R)),
    ),
    Row(
        "movsb_addr16", X86, "67a4", "movsb byte ptr es:[di], byte ptr [si]",
        fs("edi", "esi", "flags"), fs("edi", "esi"),
        memory=(Mem("edi", 1, W, segment="es"), Mem("esi", 1, R)),
    ),
    Row(
        "rep_movsb_addr32", X64, "f367a4", "rep movsb byte ptr es:[edi], byte ptr [esi]",
        fs("rdi", "rsi", "rcx", "flags"), fs("rdi", "rsi", "rcx"),
        zero_extends=fs("rdi", "rsi", "rcx"),
        memory=(
            Mem("rdi", 1, W, segment="es", count="rcx"),
            Mem("rsi", 1, R, count="rcx"),
        ),
    ),
    Row(
        "rep_movsb_addr16", X86, "f367a4", "rep movsb byte ptr es:[di], byte ptr [si]",
        fs("edi", "esi", "ecx", "flags"), fs("edi", "esi", "ecx"),
        memory=(
            Mem("edi", 1, W, segment="es", count="ecx"),
            Mem("esi", 1, R, count="ecx"),
        ),
    ),
    Row(
        "stosb_addr32", X64, "67aa", "stosb byte ptr es:[edi], al",
        fs("rax", "rdi", "flags"), fs("rdi"), zero_extends=fs("rdi"),
        memory=(Mem("rdi", 1, W, segment="es"),),
    ),
    # Near returns with a 0x66 prefix. In 64-bit mode the width follows AMD
    # and LLVM (two bytes); Intel ignores the prefix there and pops eight.
    Row(
        "ret_opsize_i386", X86, "66c3", "ret", fs("esp"), fs("esp"), RETURN,
        memory=(Mem("esp", 2, R, writeback=POST, wb_offset=2),),
    ),
    Row(
        "ret_opsize_x86_64", X64, "66c3", "ret", fs("rsp"), fs("rsp"), RETURN,
        memory=(Mem("rsp", 2, R, writeback=POST, wb_offset=2),),
    ),
    Row(
        "retf_imm_opsize_i386", X86, "66ca0800", "retf 8", fs("esp"), fs("esp"), RETURN,
        memory=(Mem("esp", 4, R, writeback=POST, wb_offset=12),),
        imms=(8,),
    ),
    Row(
        "retf_opsize_x86_64", X64, "66cb", "retf", fs("rsp"), fs("rsp"), RETURN,
        memory=(Mem("rsp", 4, R, writeback=POST, wb_offset=4),),
    ),
    # pusha and popa move eight registers in 32 or 16 bits.
    Row(
        "pushal", X86, "60", "pushal", fs(*_GPR8), fs("esp"),
        memory=(push_slot("esp", 32),),
    ),
    Row(
        "popal", X86, "61", "popal", fs("esp"), fs(*_GPR8),
        memory=(Mem("esp", 32, R, writeback=POST, wb_offset=32),),
    ),
    Row(
        "pushaw", X86, "6660", "pushaw", fs(*_GPR8), fs("esp"),
        memory=(push_slot("esp", 16),),
    ),
    Row(
        "popaw", X86, "6661", "popaw", fs("esp"), fs(*_GPR8),
        memory=(Mem("esp", 16, R, writeback=POST, wb_offset=16),),
    ),
    # cvtpi2ps converts into the low two lanes and keeps the high two.
    Row(
        "cvtpi2ps_mem", X64, "0f2a3e", "cvtpi2ps xmm7, qword ptr [rsi]",
        fs("rsi", "xmm7"), fs("xmm7"), memory=(Mem("rsi", 8, R),),
    ),
    # xlatb loads AL from [rbx + AL].
    Row(
        "xlatb", X64, "d7", "xlatb", fs("rax", "rbx"), fs("rax"),
        memory=(Mem("rbx", 1, R, index="rax"),),
    ),
    Row(
        "xlatb_i386", X86, "d7", "xlatb", fs("eax", "ebx"), fs("eax"),
        memory=(Mem("ebx", 1, R, index="eax"),),
    ),
    # A 0x67 prefix names the table base with the other address size, and a
    # segment prefix selects the segment of the table.
    Row(
        "xlatb_addr32", X64, "67d7", "addr32 xlatb", fs("rax", "rbx"), fs("rax"),
        memory=(Mem("rbx", 1, R, index="rax"),),
    ),
    Row(
        "xlatb_cs", X64, "2ed7", "xlatb", fs("rax", "rbx"), fs("rax"),
        memory=(Mem("rbx", 1, R, index="rax", segment="cs"),),
    ),
    # The double-pop compares read ST0 and ST1.
    Row("fcompp", X64, "ded9", "fcompp", fs("st0", "st1"), fs()),
    # ff /5 is the far jump: a six-byte pointer.
    Row(
        "ljmp_sp_based_operand", X64, "ff6c745a", "jmp [rsp + 2*rsi + 90]",
        fs("rsp", "rsi"), fs(), InstructionKind.INDIRECT_JUMP,
        memory=(Mem("rsp", 6, R, disp=90, index="rsi", scale=2),),
    ),
    # push and pop of a fixed segment register name it only in the lists.
    Row(
        "pop_fs", X64, "0fa1", "pop fs", fs("rsp"), fs("rsp", "fs"),
        memory=(Mem("rsp", 8, R, writeback=POST, wb_offset=8),),
    ),
    Row(
        "push_es_i386", X86, "06", "push es", fs("es", "esp"), fs("esp"),
        memory=(push_slot("esp", 4),),
    ),
    Row(
        "pop_ds_i386", X86, "1f", "pop ds", fs("esp"), fs("esp", "ds"),
        memory=(Mem("esp", 4, R, writeback=POST, wb_offset=4),),
    ),
    # fstp st(0) copies ST0 onto itself and pops.
    Row("fstp_st0", X64, "ddd8", "fstp st(0)", fs("st0"), fs("st0")),
    # A REX byte before the segment prefix changes nothing: the segment applies.
    Row(
        "xlatb_rex_cs", X64, "472ed7", "xlatb", fs("rax", "rbx"), fs("rax"),
        memory=(Mem("rbx", 1, R, index="rax", segment="cs"),),
    ),
    Row(
        "xlatb_rex_fs", X64, "4064d7", "xlatb", fs("rax", "rbx"), fs("rax"),
        memory=(Mem("rbx", 1, R, index="rax", segment="fs"),),
    ),
    # The stack-pointer update of push and pop is implicit, the operand is not.
    Row(
        "push_rsp", X64, "54", "push rsp", fs("rsp"), fs("rsp"),
        memory=(push_slot("rsp", 8),),
    ),
    # rdtsc returns the counter in EDX:EAX, clearing the upper halves.
    Row("rdtsc", X64, "0f31", "rdtsc", fs(), fs("rax", "rdx"), zero_extends=fs("rax", "rdx")),
    # A REX byte ahead of a legacy prefix has no effect: the 0x66 still applies.
    Row(
        "push_imm16_rex_first", X64, "4366685310", "push 4179",
        fs("rsp"), fs("rsp"), memory=(push_slot("rsp", 2),),
        imms=(4179,),
    ),
    # REX.W after 0x66 takes precedence (SDM Vol. 2, 2.2.1.2): the slot is eight bytes.
    Row(
        "pushfq_opsize_rexw", X64, "664d9c", "pushfq", fs("rsp", "flags"), fs("rsp"),
        memory=(push_slot("rsp", 8),),
    ),
    Row(
        "ret_imm_opsize_rexw", X64, "664cc24000", "ret 64", fs("rsp"), fs("rsp"), RETURN,
        memory=(Mem("rsp", 8, R, writeback=POST, wb_offset=72),),
        imms=(64,),
    ),
    Row(
        "push_imm_opsize_rex2w", X64, "66d57d6afc", "push -4", fs("rsp"), fs("rsp"),
        memory=(push_slot("rsp", 8),), imms=(-4,),
    ),
    # arpl and cmpxchg read their register destination.
    Row("arpl", X86, "63cb", "arpl bx, cx", fs("ebx", "ecx"), fs("ebx", "flags")),
    Row(
        "cmpxchg_other_than_accumulator", X86, "0fb0d1", "cmpxchg cl, dl",
        fs("eax", "ecx", "edx"), fs("eax", "ecx", "flags"),
    ),
    # bsf and bsr keep the destination when the source is zero, so they read it.
    Row(
        "bsf_addr16", X86, "670fbcd1", "addr16 bsf edx, ecx",
        fs("ecx", "edx"), fs("edx", "flags"),
    ),
    # sysret returns to the user: rip from rcx, rflags from r11, and the
    # code and stack selectors are loaded.
    Row("sysret", X64, "0f07", "sysret", fs("rcx", "r11"), fs("rip", "cs", "ss", "flags"), RETURN),
    # lgs through rip reads six bytes and loads gs.
    Row(
        "lgs_rip", X64, "0fb505b3090335", "lgs eax, [rip + 889391539]",
        fs("rip"), fs("rax", "gs"), zero_extends=fs("rax"),
        memory=(Mem("rip", 6, R, disp=889391539),), pc_relative_target=889395642,
    ),
    # popcnt reads its memory source and sets the flags; the destination is a
    # 32-bit write that clears the upper half.
    Row(
        "popcnt_mem", X64, "f30fb800", "popcnt eax, dword ptr [rax]",
        fs("rax"), fs("rax", "flags"), memory=(Mem("rax", 4, R),), zero_extends=fs("rax"),
        imp_reads=(), imp_writes=("flags",),
    ),
    Row(
        "popcnt_mem64", X64, "f3480fb800", "popcnt rax, qword ptr [rax]",
        fs("rax"), fs("rax", "flags"), memory=(Mem("rax", 8, R),),
        imp_reads=(), imp_writes=("flags",),
    ),
    # loop counts down ecx under a 0x67 prefix in 64-bit mode and cx in
    # 32-bit mode; loope and loopne also read ZF. A 0x66 prefix only
    # narrows the target to 16 bits in 32-bit mode.
    Row(
        "loop_addr32", X64, "67e2fe", "addr32 loop -2",
        fs("rcx"), fs("rcx"), COND, zero_extends=fs("rcx"), imms=(-2,), target=ADDR + 1,
        imp_reads=("ecx:32",), imp_writes=("ecx:32",),
    ),
    Row(
        "loope_addr32", X64, "67e1fe", "addr32 loope -2",
        fs("rcx", "flags"), fs("rcx"), COND, zero_extends=fs("rcx"), imms=(-2,), target=ADDR + 1,
        imp_reads=("ecx:32", "flags"), imp_writes=("ecx:32",),
    ),
    Row(
        "loopne_addr32", X64, "67e0fe", "addr32 loopne -2",
        fs("rcx", "flags"), fs("rcx"), COND, zero_extends=fs("rcx"), imms=(-2,), target=ADDR + 1,
        imp_reads=("ecx:32", "flags"), imp_writes=("ecx:32",),
    ),
    Row(
        "loop_addr32_opsize", X64, "6667e2fe", "addr32 loop -2",
        fs("rcx"), fs("rcx"), COND, zero_extends=fs("rcx"), imms=(-2,), target=ADDR + 2,
        imp_reads=("ecx:32",), imp_writes=("ecx:32",),
    ),
    Row(
        "loop_addr16_i386", X86, "67e2fe", "addr16 loop -2",
        fs("ecx"), fs("ecx"), COND, imms=(-2,), target=ADDR + 1,
        imp_reads=("cx:16",), imp_writes=("cx:16",),
    ),
    Row(
        "loop_addr16_opsize_i386", X86, "6667e2fe", "addr16 loop -2",
        fs("ecx"), fs("ecx"), COND, imms=(-2,), target=ADDR + 2,
        imp_reads=("cx:16",), imp_writes=("cx:16",),
    ),
    # REX.W does not widen the counter: the 0x67 prefix still selects ecx.
    Row(
        "loope_addr32_rexw", X64, "4867e1b2", "addr32 loope -78",
        fs("rcx", "flags"), fs("rcx"), COND, zero_extends=fs("rcx"), imms=(-78,), target=ADDR - 78 + 4,
        imp_reads=("ecx:32", "flags"), imp_writes=("ecx:32",),
    ),
    # xsave and xrstor through rip resolve the area's address; the size
    # depends on the component mask, so the access has no width.
    Row(
        "xsaveopt_rip", X64, "0fae3500000000", "xsaveopt [rip]",
        fs("rip", "rax", "rdx"), fs(), memory=(Mem("rip", None, W),),
        pc_relative_target=ADDR + 7, imp_reads=("eax:32", "edx:32"), imp_writes=(),
    ),
    Row(
        "xrstor_rip", X64, "0fae2d00000000", "xrstor [rip]",
        fs("rip", "rax", "rdx"), fs(), memory=(Mem("rip", None, R),),
        pc_relative_target=ADDR + 7, imp_reads=("eax:32", "edx:32"), imp_writes=(),
    ),
    Row(
        "xsaveopt_rex2_rip", X64, "d5c3ae35bce7ccc5", "xsaveopt [rip - 976427076]",
        fs("rip", "rax", "rdx"), fs(), memory=(Mem("rip", None, W, disp=-976427076),),
        pc_relative_target=ADDR + 8 - 976427076, imp_reads=("eax:32", "edx:32"), imp_writes=(),
    ),
    # An EVEX opmask is read; merge masking also reads the destination and
    # zeroing masking does not. The write clears the rest of the register.
    Row(
        "evex_merge_mask", X64, "62f17e296fc1", "vmovdqu32 ymm0 {k1}, ymm1",
        fs("k1", "xmm0", "xmm1"), fs("xmm0"), zero_extends=fs("xmm0"),
        imp_reads=(), imp_writes=(),
    ),
    Row(
        "evex_zero_mask", X64, "62f17ea96fc1", "vmovdqu32 ymm0 {k1} {z}, ymm1",
        fs("k1", "xmm1"), fs("xmm0"), zero_extends=fs("xmm0"),
        imp_reads=(), imp_writes=(), unread=fs(),
    ),
    Row(
        "evex_merge_mask_three_operands", X64, "62f17d29fec2", "vpaddd ymm0 {k1}, ymm0, ymm2",
        fs("k1", "xmm0", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0"),
        imp_reads=(), imp_writes=(),
    ),
    Row(
        "evex_masked_store", X64, "62f17d297f00", "vmovdqa32 ymmword ptr [rax] {k1}, ymm0",
        fs("k1", "rax", "xmm0"), fs(), memory=(Mem("rax", 32, W),),
        imp_reads=(), imp_writes=(),
    ),
    Row(
        "evex_merge_mask_zmm_i386", X86, "62c981636921", "vpunpckhwd zmm4 {k3}, zmm7, zmmword ptr [ecx]",
        fs("k3", "xmm4", "xmm7", "ecx"), fs("xmm4"), memory=(Mem("ecx", 64, R),),
        imp_reads=(), imp_writes=(),
    ),
    # The x87 state images: 108 bytes for fnsave and frstor, 28 for fnstenv
    # and fldenv, and 94 and 14 with a 0x66 prefix.
    Row("fnsave", X64, "dd31", "fnsave [rcx]", fs("rcx"), fs(), memory=(Mem("rcx", 108, W),), imp_reads=(), imp_writes=()),
    Row("frstor", X64, "dd21", "frstor [rcx]", fs("rcx"), fs(), memory=(Mem("rcx", 108, R),), imp_reads=(), imp_writes=()),
    Row("fnsave_opsize", X64, "66dd31", "fnsave [rcx]", fs("rcx"), fs(), memory=(Mem("rcx", 94, W),), imp_reads=(), imp_writes=()),
    Row("frstor_opsize", X64, "66dd21", "frstor [rcx]", fs("rcx"), fs(), memory=(Mem("rcx", 94, R),), imp_reads=(), imp_writes=()),
    Row("fnstenv", X64, "d931", "fnstenv [rcx]", fs("rcx"), fs(), memory=(Mem("rcx", 28, W),), imp_reads=(), imp_writes=()),
    Row("fldenv", X64, "d921", "fldenv [rcx]", fs("rcx"), fs(), memory=(Mem("rcx", 28, R),), imp_reads=(), imp_writes=()),
    Row("fnstenv_opsize", X64, "66d931", "fnstenv [rcx]", fs("rcx"), fs(), memory=(Mem("rcx", 14, W),), imp_reads=(), imp_writes=()),
    Row("fldenv_opsize", X64, "66d921", "fldenv [rcx]", fs("rcx"), fs(), memory=(Mem("rcx", 14, R),), imp_reads=(), imp_writes=()),
    # A pop whose destination is based on the stack pointer computes the
    # address after the increment (SDM, POP), so the store lies one slot
    # above the address it names.
    Row(
        "pop_rsp_destination", X64, "8f0424", "pop qword ptr [rsp]",
        fs("rsp"), fs("rsp"),
        memory=(Mem("rsp", 8, R, writeback=POST, wb_offset=8), Mem("rsp", 8, W, disp=8)),
        imp_reads=(), imp_writes=("rsp:64",),
    ),
    Row(
        "pop_rsp_destination_disp", X64, "8f4424f8", "pop qword ptr [rsp - 8]",
        fs("rsp"), fs("rsp"),
        memory=(Mem("rsp", 8, R, writeback=POST, wb_offset=8), Mem("rsp", 8, W, disp=0)),
        imp_reads=(), imp_writes=("rsp:64",),
    ),
    Row(
        "pop_esp_destination_i386", X86, "8f0424", "pop dword ptr [esp]",
        fs("esp"), fs("esp"),
        memory=(Mem("esp", 4, R, writeback=POST, wb_offset=4), Mem("esp", 4, W, disp=4)),
        imp_reads=(), imp_writes=("esp:32",),
    ),
    Row(
        "pop_rsp_destination_opsize", X64, "668f0424", "pop word ptr [rsp]",
        fs("rsp"), fs("rsp"),
        memory=(Mem("rsp", 2, R, writeback=POST, wb_offset=2), Mem("rsp", 2, W, disp=2)),
        imp_reads=(), imp_writes=("rsp:64",),
    ),
    # arpl updates its memory operand, so the access reads and writes it.
    Row(
        "arpl_mem", X86, "6308", "arpl word ptr [eax], cx",
        fs("eax", "ecx"), fs("flags"), memory=(Mem("eax", 2, RW),),
        imp_reads=(), imp_writes=("flags",),
    ),
    # ldmxcsr loads MXCSR from memory; the model carries no MXCSR, so only the read remains.
    Row(
        "ldmxcsr_mem", X64, "0fae10", "ldmxcsr dword ptr [rax]",
        fs("rax"), fs(), memory=(Mem("rax", 4, R),), imp_reads=(), imp_writes=(),
    ),
    Row("aad", X86, "d50a", "aad", fs("eax"), fs("eax", "flags"), imms=(10,)),
)
# fmt: on
ROWS = tuple(with_implicit(row) for row in ROWS)

# Rows where one builder legitimately differs: (row id, source) to the
# corrected fields and the reason.
DIFFERENCES: dict[tuple[str, str], tuple[dict, str]] = {}


# Rows the structured builder leaves not parsed because the fork result is
# wrong or lacks a fact the model needs: row id to (detail substring,
# reason). Each flips to a parsed row when the fork reports the value.
REFUSALS: dict[str, tuple[str, str]] = {}


def _decode(hex_bytes: str, arch: str, source: str, address: int = ADDR):
    triple = "x86_64-unknown-linux-gnu" if arch == X64 else "i686-unknown-linux-gnu"
    return decode_function_bytes(
        bytes.fromhex(hex_bytes), address=address, arch_target=triple, source=source
    )


@pytest.mark.needs_disassembler
def test_x86_instruction_size_is_the_encoded_length() -> None:
    for hex_bytes, arch in (("6660", X86), ("60", X86), ("66c3", X64), ("f367a4", X64)):
        (ins,) = _decode(hex_bytes, arch, "text")
        assert ins.size == len(hex_bytes) // 2


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
def test_x86_rel16_branch_target_wraps_at_sixteen_bits(source: str) -> None:
    """66 e9 f0 ef at 0x1000 jumps to (0x1004 - 0x1010) & 0xFFFF = 0xFFF4."""
    (ins,) = _decode("66e9f0ef", X86, source)
    assert ins.immediates[0].resolved_address == 0xFFF4


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
def test_x86_short_branch_with_operand_size_prefix_wraps_above_64k(source: str) -> None:
    """66 74 f0 at 0x40000000 jumps to (0x40000003 - 16) & 0xFFFF = 0xFFF3."""
    (ins,) = _decode("6674f0", X86, source, address=0x40000000)
    assert ins.parsed
    assert ins.immediates[0].resolved_address == 0xFFF3


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
def test_x86_loop_with_operand_size_prefix_wraps_the_target_at_16_bits(source: str) -> None:
    """66 e2 f0 at 0x40000000: loop, loopcc and jecxz wrap like jcc and jmp."""
    (ins,) = _decode("66e2f0", X86, source, address=0x40000000)
    assert ins.parsed
    assert ins.immediates[0].resolved_address == 0xFFF3


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
def test_x86_aam_aad_carry_the_base_byte(source: str) -> None:
    for hex_bytes, base in (("d50a", 10), ("d40a", 10), ("d505", 5)):
        (ins,) = _decode(hex_bytes, X86, source)
        assert [imm.value for imm in ins.immediates] == [base]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
@pytest.mark.parametrize(
    ("hex_bytes", "predicate"),
    [
        ("0fc2ca00", 0),  # cmpeqps xmm1, xmm2
        ("f20fc2d001", 1),  # cmpltsd xmm2, xmm0
        ("f30fc20801", 1),  # cmpltss xmm1, dword ptr [rax]
        ("660fc2ca04", 4),  # cmpneqpd xmm1, xmm2
        ("0fc2ca07", 7),  # cmpordps xmm1, xmm2
    ],
)
def test_x86_compare_alias_records_the_encoded_predicate(
    source: str, hex_bytes: str, predicate: int
) -> None:
    """The printer folds the imm8 predicate into the mnemonic; both builders keep it."""
    (ins,) = _decode(hex_bytes, X64, source)
    assert ins.parsed
    assert [imm.value for imm in ins.immediates] == [predicate]


@pytest.mark.needs_disassembler
def test_x86_ud1_memory_form_records_no_operand_effects() -> None:
    """ud1 raises #UD before it evaluates its operands: no register, memory or immediate."""
    for source in ("text", "structured"):
        (ins,) = _decode("0fb96ae7", X64, source)
        assert ins.parsed
        assert ins.kind == InstructionKind.TRAP
        assert (ins.regs_read, ins.regs_written, ins.memory, ins.immediates) == ((), (), (), ())


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
@pytest.mark.parametrize("hex_bytes", ["dac0", "67dac0", "2edac0"])
def test_x87_fcmov_st0_destination_is_explicit_whatever_the_prefix(
    source: str, hex_bytes: str
) -> None:
    """fcmovb st, st(0) names ST(0) as its destination, with or without a prefix."""
    (ins,) = _decode(hex_bytes, X64, source)
    writes = [reg for reg in ins.regs_written if reg.family == "st0"]
    assert writes
    assert all(not reg.implicit for reg in writes)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
@pytest.mark.parametrize("hex_bytes", ["f20fc2c108", "660fc2c108", "0fc2c1ff", "f30fc2c110"])
def test_x86_legacy_sse_compare_with_reserved_imm8_bits_is_not_parsed(
    source: str, hex_bytes: str
) -> None:
    """cmpsd xmm0, xmm1, 8 sets imm8 bits 7:3, which the legacy SSE encodings reserve."""
    (ins,) = _decode(hex_bytes, X64, source)
    assert not ins.parsed
    assert "reserved imm8 bits" in (ins.not_parsed_detail or "")


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
def test_x86_legacy_sse_compare_with_a_named_predicate_still_parses(source: str) -> None:
    (ins,) = _decode("f20fc2c107", X64, source)
    assert ins.parsed
    assert [imm.value for imm in ins.immediates] == [7]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
@pytest.mark.parametrize(
    ("hex_bytes", "text", "width"),
    [
        ("664ddd30", "fnsave [r8]", 108),
        ("6648dd30", "fnsave [rax]", 108),
        ("66dd30", "fnsave [rax]", 94),
        ("664cd930", "fnstenv [rax]", 28),
        ("66d930", "fnstenv [rax]", 14),
    ],
)
def test_x87_state_image_size_follows_rex_w_over_the_operand_size_prefix(
    source: str, hex_bytes: str, text: str, width: int
) -> None:
    """REX.W overrides 0x66 (SDM Vol. 2, 2.2.1.2), so the full 108 and 28 byte images apply."""
    (ins,) = _decode(hex_bytes, X64, source)
    assert ins.parsed
    assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == text
    assert ins.memory[0].width == width

"""x86 and x86_64 operand-model semantics, checked against the Intel SDM.

Each row holds bytes assembled with ``llvm-mc`` 18 (``-output-asm-variant=1
-show-encoding``) or taken from a corpus build, the text nyxstone 0.1.9 prints
for them, and the expected model written by hand from the SDM. Register sets
are compared by family, and each register also by name, width and whether
the text names it, so a missing or an extra register both fail.

The parser tests feed the recorded text straight into the pure-text entry
points and need no disassembler. ``test_nyxstone_prints_recorded_text`` re-decodes
the bytes to catch printer changes across nyxstone or LLVM upgrades.
"""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass

import pytest

from blint.lib.memsafe.isa import (
    InstructionKind,
    MemoryDirection,
    WritebackMode,
    decode_function_bytes,
    parse_instruction,
    parse_instructions,
)
from blint.lib.memsafe.isa.x86_parser import apply_x86_prefix_records

ADDR = 0x1000
OTHER = InstructionKind.OTHER
TRAP = InstructionKind.TRAP
RETURN = InstructionKind.RETURN
R = MemoryDirection.READ
W = MemoryDirection.WRITE
RW = MemoryDirection.READ_WRITE
PF = MemoryDirection.PREFETCH
PRE = WritebackMode.PRE
POST = WritebackMode.POST
NONE = WritebackMode.NONE

_X64_VEC = frozenset(f"xmm{i}" for i in range(16))
_X86_VEC = frozenset(f"xmm{i}" for i in range(8))


@dataclass(frozen=True)
class Mem:
    """Expected memory access; every field is compared."""

    base: str | None
    width: int | None
    direction: MemoryDirection
    disp: int = 0
    index: str | None = None
    scale: int = 1
    segment: str | None = None
    writeback: WritebackMode = NONE
    wb_offset: int | None = None
    count: str | None = None
    signed: bool = False
    address_unknown: bool = False


@dataclass(frozen=True)
class Row:
    label: str
    arch: str
    raw_hex: str
    text: str
    reads: frozenset[str]
    writes: frozenset[str]
    kind: InstructionKind = OTHER
    memory: tuple[Mem, ...] = ()
    conditional: bool = False
    # Written families expected to carry zero_extends=True; every other write
    # must carry False.
    zero_extends: frozenset[str] = frozenset()
    pc_relative_target: int | None = None
    # The immediate values in operand order and the resolved branch target.
    imms: tuple[int, ...] = ()
    target: int | None = None
    # Registers the text names that the instruction does not read or write.
    unread: frozenset[str] = frozenset()
    # The registers the printed text does not name, as ``name:width``, with
    # ``flags`` for the status register and ``ymm*`` for every ymm register.
    # ``None`` takes the entry of ``IMPLICIT`` under the row's label.
    imp_reads: tuple[str, ...] | None = None
    imp_writes: tuple[str, ...] | None = None


def fs(*names: str) -> frozenset[str]:
    return frozenset(names)


def push_slot(sp: str, size: int) -> Mem:
    """The stack write of a push of ``size`` bytes."""
    return Mem(sp, size, W, disp=-size, writeback=PRE, wb_offset=-size)


X64 = "x86_64"
X86 = "i386"

# The registers each row's printed text does not name, read and written,
# written from the manuals: the stack pointer of the stack forms, the
# accumulator pairs of mul and div, the flags of the arithmetic forms, the
# count and pointer registers of the string forms. Every register the
# printed text names is explicit and is checked against the text.
IMPLICIT: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "into": (('flags',), ()),
    "bsf_r32": ((), ('flags',)),
    "bsr_r32": ((), ('flags',)),
    "push_imm16": (('rsp:64',), ('rsp:64',)),
    "popfd_i386": (('esp:32',), ('flags', 'esp:32')),
    "div_r8": (('ax:16',), ('ah:8', 'al:8', 'flags')),
    "mul_m8": (('al:8',), ('ax:16', 'flags')),
    "imul_r8": (('al:8',), ('ax:16', 'flags')),
    "mul_m8_i386": (('al:8',), ('ax:16', 'flags')),
    "idiv_m16": (('ax:16', 'dx:16'), ('ax:16', 'dx:16', 'flags')),
    "div_r32": (('eax:32', 'edx:32'), ('eax:32', 'edx:32', 'flags')),
    "mul_r64": (('rax:64',), ('rax:64', 'rdx:64', 'flags')),
    "andn_mem": ((), ('flags',)),
    "bextr_mem": ((), ('flags',)),
    "bzhi_reg": ((), ('flags',)),
    "blsr_reg": ((), ('flags',)),
    "push_r16": (('rsp:64',), ('rsp:64',)),
    "push_m16": (('rsp:64',), ('rsp:64',)),
    "pop_r16": (('rsp:64',), ('rsp:64',)),
    "push_imm16_prefix": (('rsp:64',), ('rsp:64',)),
    "push_imm_default": (('rsp:64',), ('rsp:64',)),
    "push_fs_default": (('rsp:64',), ('rsp:64',)),
    "push_fs_prefix": (('rsp:64',), ('rsp:64',)),
    "push_r16_i386": (('esp:32',), ('esp:32',)),
    "enter_level0": (('rbp:64', 'rsp:64'), ('rbp:64', 'rsp:64')),
    "enter_level0_i386": (('ebp:32', 'esp:32'), ('ebp:32', 'esp:32')),
    "enter_level2": (('rbp:64', 'rsp:64'), ('rbp:64', 'rsp:64')),
    "rep_stosq": (('rcx:64', 'flags'), ('rcx:64', 'rdi:64')),
    "rep_movsb": (('rcx:64', 'flags'), ('rcx:64', 'rdi:64', 'rsi:64')),
    "bt_reg_offset": ((), ('flags',)),
    "bt_imm_offset": ((), ('flags',)),
    "bts_reg_offset": ((), ('flags',)),
    "xor_zero": ((), ('flags',)),
    "sub_zero": ((), ('flags',)),
    "sbb_same_reads_cf": (('flags',), ('flags',)),
    "xor_distinct": ((), ('flags',)),
    "cmovne": (('flags',), ()),
    "vzeroupper": (('ymm*',), ('ymm*',)),
    "vzeroall": ((), ('ymm*',)),
    "vzeroupper_i386": (('ymm*',), ('ymm*',)),
    "syscall": (('rax:64', 'flags'), ('r11:64', 'rax:64', 'rcx:64', 'flags')),
    "retf": (('rsp:64',), ('rsp:64',)),
    "retfq": (('rsp:64',), ('rsp:64',)),
    "retf_imm": (('rsp:64',), ('rsp:64',)),
    "iretq": (('rsp:64',), ('flags', 'rsp:64')),
    "iretd_i386": (('esp:32',), ('flags', 'esp:32')),
    "lfs_r32": ((), ('fs:16',)),
    "lss_r64": ((), ('ss:16',)),
    "lds_i386": ((), ('ds:16',)),
    "xsave": (('eax:32', 'edx:32'), ()),
    "xrstor": (('eax:32', 'edx:32'), ()),
    "cdq": (('eax:32',), ('edx:32',)),
    "call_sp_based_operand": ((), ('rsp:64',)),
    "call_sp_based_operand_addr32": (('rsp:64',), ('rsp:64',)),
    "imul_ah": (('al:8',), ('ax:16', 'flags')),
    "fcomp_st1": (('st(0):80',), ()),
    "ftst": (('st(0):80',), ()),
    "ftst_i386": (('st(0):80',), ()),
    "fxam": (('st(0):80',), ()),
    "fst_st1": (('st(0):80',), ()),
    "fcmovb_st1": (('flags',), ()),
    "or_addr32_sp_base": ((), ('flags',)),
    "call_rel16": (('esp:32',), ('esp:32',)),
    "leave": (('rbp:64',), ('rbp:64', 'rsp:64')),
    "movsb_addr32": (('flags',), ('edi:32', 'esi:32')),
    "movsb_addr16": (('flags',), ('di:16', 'si:16')),
    "rep_movsb_addr32": (('ecx:32', 'flags'), ('ecx:32', 'edi:32', 'esi:32')),
    "rep_movsb_addr16": (('cx:16', 'flags'), ('cx:16', 'di:16', 'si:16')),
    "stosb_addr32": (('flags',), ('edi:32',)),
    "ret_opsize_i386": (('esp:32',), ('esp:32',)),
    "ret_opsize_x86_64": (('rsp:64',), ('rsp:64',)),
    "ret_imm_opsize_rexw": (('rsp:64',), ('rsp:64',)),
    "pushfq_opsize_rexw": (('flags', 'rsp:64'), ('rsp:64',)),
    "push_imm_opsize_rex2w": (('rsp:64',), ('rsp:64',)),
    "retf_imm_opsize_i386": (('esp:32',), ('esp:32',)),
    "retf_opsize_x86_64": (('rsp:64',), ('rsp:64',)),
    "pushal": (('eax:32', 'ebp:32', 'ebx:32', 'ecx:32', 'edi:32', 'edx:32', 'esi:32', 'esp:32'), ('esp:32',)),
    "popal": (('esp:32',), ('eax:32', 'ebp:32', 'ebx:32', 'ecx:32', 'edi:32', 'edx:32', 'esi:32', 'esp:32')),
    "pushaw": (('ax:16', 'bp:16', 'bx:16', 'cx:16', 'di:16', 'dx:16', 'esp:32', 'si:16'), ('esp:32',)),
    "popaw": (('esp:32',), ('ax:16', 'bp:16', 'bx:16', 'cx:16', 'di:16', 'dx:16', 'esp:32', 'si:16')),
    "xlatb": (('al:8', 'rbx:64'), ('al:8',)),
    "xlatb_i386": (('al:8', 'ebx:32'), ('al:8',)),
    "xlatb_addr32": (('al:8', 'ebx:32'), ('al:8',)),
    "xlatb_cs": (('al:8', 'rbx:64'), ('al:8',)),
    "fcompp": (('st(0):80', 'st(1):80'), ()),
    "pop_fs": (('rsp:64',), ('rsp:64',)),
    "push_es_i386": (('esp:32',), ('esp:32',)),
    "pop_ds_i386": (('esp:32',), ('esp:32',)),
    "fstp_st0": (('st(0):80',), ()),
    "xlatb_rex_cs": (('al:8', 'rbx:64'), ('al:8',)),
    "xlatb_rex_fs": (('al:8', 'rbx:64'), ('al:8',)),
    "push_rsp": ((), ('rsp:64',)),
    "rdtsc": ((), ('eax:32', 'edx:32')),
    "push_imm16_rex_first": (('rsp:64',), ('rsp:64',)),
    "arpl": ((), ('flags',)),
    "cmpxchg_other_than_accumulator": (('al:8',), ('al:8', 'flags')),
    "bsf_addr16": ((), ('flags',)),
    "sysret": (('r11:64', 'rcx:64'), ('cs:16', 'flags', 'rip:64', 'ss:16')),
    "lgs_rip": ((), ('gs:16',)),
    "aad": (('ax:16',), ('ax:16', 'flags')),
}


def with_implicit(row: Row) -> Row:
    """Fill the implicit registers of ``row`` from ``IMPLICIT`` unless it sets them."""
    reads, writes = IMPLICIT.get(row.label, ((), ()))
    return dataclasses.replace(
        row,
        imp_reads=reads if row.imp_reads is None else row.imp_reads,
        imp_writes=writes if row.imp_writes is None else row.imp_writes,
    )


# Rows are laid out as a table; the formatter would put each field on its own line.
# fmt: off
ROWS: tuple[Row, ...] = (
    # 1. FMA destinations are accumulators: read and written.
    Row(
        "fma_231ps_mem", X64, "c4e275b807", "vfmadd231ps ymm0, ymm1, ymmword ptr [rdi]",
        fs("xmm0", "xmm1", "rdi"), fs("xmm0"),
        memory=(Mem("rdi", 32, R),), zero_extends=fs("xmm0"),
    ),
    Row(
        "fma_132sd_reg", X64, "c4e2f199c2", "vfmadd132sd xmm0, xmm1, xmm2",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0"),
    ),
    Row(
        "fma_nmsub213ss_mem", X64, "c4e259af1e", "vfnmsub213ss xmm3, xmm4, dword ptr [rsi]",
        fs("xmm3", "xmm4", "rsi"), fs("xmm3"),
        memory=(Mem("rsi", 4, R),), zero_extends=fs("xmm3"),
    ),
    # 2. ud1 raises #UD before its ModRM operands are evaluated.
    Row("ud1_operands", X64, "0fb94002", "ud1 eax, dword ptr [rax + 2]", fs(), fs(), TRAP, unread=fs("eax", "rax")),
    # 3. Traps versus system calls.
    Row("int3", X64, "cc", "int3", fs(), fs(), TRAP),
    Row("int_3", X64, "cd03", "int 3", fs(), fs(), TRAP, imms=(3,)),
    Row("int_fastfail", X64, "cd29", "int 41", fs(), fs(), TRAP, imms=(41,)),
    Row("int_0x80_syscall", X64, "cd80", "int 128", fs(), fs(), OTHER, imms=(128,)),
    Row("int_0x2e_syscall", X64, "cd2e", "int 46", fs(), fs(), OTHER, imms=(46,)),
    Row("ud2", X64, "0f0b", "ud2", fs(), fs(), TRAP),
    Row("hlt", X64, "f4", "hlt", fs(), fs(), TRAP),
    Row("into", X86, "ce", "into", fs("flags"), fs(), TRAP, conditional=True),
    # The bit-scan forms read the printed destination too (AMD64 APM:
    # the destination is undefined only when the source is zero).
    Row("bsf_r32", X64, "0fbcc2", "bsf eax, edx", fs("rdx", "rax"), fs("rax", "flags"), zero_extends=fs("rax")),
    Row("bsr_r32", X64, "0fbdc2", "bsr eax, edx", fs("rdx", "rax"), fs("rax", "flags"), zero_extends=fs("rax")),
    # The operand-size prefix narrows the push slot to a word.
    Row("push_imm16", X64, "666a05", "push 5", fs("rsp"), fs("rsp"), memory=(push_slot("rsp", 2),), imms=(5,)),
    Row("popfd_i386", X86, "9d", "popfd", fs("esp"), fs("esp", "flags"), memory=(Mem("esp", 4, R, writeback=POST, wb_offset=4),)),
    # 4. Byte multiply/divide use AX only; wider forms use the rDX:rAX pair.
    Row("div_r8", X64, "f6f1", "div cl", fs("rax", "rcx"), fs("rax", "flags")),
    Row(
        "mul_m8", X64, "f627", "mul byte ptr [rdi]",
        fs("rax", "rdi"), fs("rax", "flags"), memory=(Mem("rdi", 1, R),),
    ),
    Row("imul_r8", X64, "f6e9", "imul cl", fs("rax", "rcx"), fs("rax", "flags")),
    Row(
        "mul_m8_i386", X86, "f627", "mul byte ptr [edi]",
        fs("eax", "edi"), fs("eax", "flags"), memory=(Mem("edi", 1, R),),
    ),
    Row(
        "idiv_m16", X64, "66f73f", "idiv word ptr [rdi]",
        fs("rax", "rdx", "rdi"), fs("rax", "rdx", "flags"), memory=(Mem("rdi", 2, R),),
    ),
    Row(
        "div_r32", X64, "f7f1", "div ecx",
        fs("rax", "rdx", "rcx"), fs("rax", "rdx", "flags"), zero_extends=fs("rax", "rdx"),
    ),
    Row("mul_r64", X64, "48f7e1", "mul rcx", fs("rax", "rcx"), fs("rax", "rdx", "flags")),
    # 5. BMI flag writers, with the memory width taken from the GPR operands.
    Row(
        "andn_mem", X64, "c4e270f207", "andn eax, ecx, dword ptr [rdi]",
        fs("rcx", "rdi"), fs("rax", "flags"), memory=(Mem("rdi", 4, R),), zero_extends=fs("rax"),
    ),
    Row(
        "bextr_mem", X64, "c4e270f707", "bextr eax, dword ptr [rdi], ecx",
        fs("rcx", "rdi"), fs("rax", "flags"), memory=(Mem("rdi", 4, R),), zero_extends=fs("rax"),
    ),
    Row("bzhi_reg", X64, "c4e2f0f5c7", "bzhi rax, rdi, rcx", fs("rdi", "rcx"), fs("rax", "flags")),
    Row(
        "blsr_reg", X64, "c4e278f3c9", "blsr eax, ecx",
        fs("rcx"), fs("rax", "flags"), zero_extends=fs("rax"),
    ),
    # 6. Legacy scalar forms that keep the upper destination bits read it.
    Row("movss_rr", X64, "f30f10c1", "movss xmm0, xmm1", fs("xmm0", "xmm1"), fs("xmm0")),
    Row("movsd_rr", X64, "f20f10c1", "movsd xmm0, xmm1", fs("xmm0", "xmm1"), fs("xmm0")),
    Row(
        "movss_load_zeroes_upper", X64, "f30f1007", "movss xmm0, dword ptr [rdi]",
        fs("rdi"), fs("xmm0"), memory=(Mem("rdi", 4, R),),
    ),
    Row(
        "movss_store", X64, "f30f1107", "movss dword ptr [rdi], xmm0",
        fs("rdi", "xmm0"), fs(), memory=(Mem("rdi", 4, W),),
    ),
    Row("cvtsi2sd_reg", X64, "f2480f2ac0", "cvtsi2sd xmm0, rax", fs("xmm0", "rax"), fs("xmm0")),
    Row(
        "cvtsi2sd_mem", X64, "f2480f2a07", "cvtsi2sd xmm0, qword ptr [rdi]",
        fs("xmm0", "rdi"), fs("xmm0"), memory=(Mem("rdi", 8, R),),
    ),
    Row("cvtss2sd", X64, "f30f5ac1", "cvtss2sd xmm0, xmm1", fs("xmm0", "xmm1"), fs("xmm0")),
    Row("cvtsd2ss", X64, "f20f5ac1", "cvtsd2ss xmm0, xmm1", fs("xmm0", "xmm1"), fs("xmm0")),
    Row("sqrtss", X64, "f30f51c1", "sqrtss xmm0, xmm1", fs("xmm0", "xmm1"), fs("xmm0")),
    Row("roundsd", X64, "660f3a0bc104", "roundsd xmm0, xmm1, 4", fs("xmm0", "xmm1"), fs("xmm0"), imms=(4,)),
    Row(
        "vmovss_3op_upper_from_src1", X64, "c5f210c2", "vmovss xmm0, xmm1, xmm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0"),
    ),
    # 7. 16-bit push/pop use 2-byte stack slots.
    Row(
        "push_r16", X64, "6650", "push ax",
        fs("rax", "rsp"), fs("rsp"), memory=(push_slot("rsp", 2),),
    ),
    Row(
        "push_m16", X64, "66ff37", "push word ptr [rdi]",
        fs("rdi", "rsp"), fs("rsp"),
        memory=(Mem("rdi", 2, R), push_slot("rsp", 2)),
    ),
    Row(
        "pop_r16", X64, "6658", "pop ax",
        fs("rsp"), fs("rax", "rsp"), memory=(Mem("rsp", 2, R, writeback=POST, wb_offset=2),),
    ),
    Row(
        "push_imm16_prefix", X64, "666a01", "push 1",
        fs("rsp"), fs("rsp"), memory=(push_slot("rsp", 2),),
        imms=(1,),
    ),
    Row(
        "push_imm_default", X64, "6a01", "push 1",
        fs("rsp"), fs("rsp"), memory=(push_slot("rsp", 8),),
        imms=(1,),
    ),
    Row(
        "push_fs_default", X64, "0fa0", "push fs",
        fs("fs", "rsp"), fs("rsp"), memory=(push_slot("rsp", 8),),
    ),
    Row(
        "push_fs_prefix", X64, "660fa0", "push fs",
        fs("fs", "rsp"), fs("rsp"), memory=(push_slot("rsp", 2),),
    ),
    Row(
        "push_r16_i386", X86, "6650", "push ax",
        fs("eax", "esp"), fs("esp"), memory=(push_slot("esp", 2),),
    ),
    # 8. enter N, 0 lowers rsp by one slot plus N.
    Row(
        "enter_level0", X64, "c8100000", "enter 16, 0",
        fs("rsp", "rbp"), fs("rsp", "rbp"),
        memory=(Mem("rsp", 8, W, disp=-8, writeback=PRE, wb_offset=-24),),
        imms=(16, 0),
    ),
    Row(
        "enter_level0_i386", X86, "c8080000", "enter 8, 0",
        fs("esp", "ebp"), fs("esp", "ebp"),
        memory=(Mem("esp", 4, W, disp=-4, writeback=PRE, wb_offset=-12),),
        imms=(8, 0),
    ),
    # enter 16, 2: push rbp; copy [rbp - 8]; push the new frame pointer. The
    # writeback is recorded as unknown for a non-zero nesting level.
    Row(
        "enter_level2", X64, "c8100002", "enter 16, 2",
        fs("rsp", "rbp"), fs("rsp", "rbp"),
        memory=(
            Mem("rsp", 8, W, disp=-8, writeback=PRE, wb_offset=None),
            Mem("rbp", 8, R, disp=-8),
            Mem("rsp", 16, W, disp=-24),
        ),
        imms=(16, 2),
    ),
    # 10. eiz/riz mean "no index".
    Row(
        "riz_load", X64, "8b0426", "mov eax, dword ptr [rsi + riz]",
        fs("rsi"), fs("rax"), memory=(Mem("rsi", 4, R),), zero_extends=fs("rax"),
    ),
    Row("riz_lea", X64, "488d0420", "lea rax, [rax + riz]", fs("rax"), fs("rax")),
    # From gcc/linux-i686-gnu plain-O2 padding.
    Row("eiz_lea", X86, "2e8db42600000000", "lea esi, cs:[esi + eiz]", fs("esi"), fs("esi")),
    # rep string operations carry their count register.
    Row(
        "rep_stosq", X64, "f348ab", "rep  stosq qword ptr es:[rdi], rax",
        fs("rdi", "rax", "rcx", "flags"), fs("rdi", "rcx"),
        memory=(Mem("rdi", 8, W, segment="es", count="rcx"),),
    ),
    Row(
        "rep_movsb", X64, "f3a4", "rep  movsb byte ptr es:[rdi], byte ptr [rsi]",
        fs("rdi", "rsi", "rcx", "flags"), fs("rdi", "rsi", "rcx"),
        memory=(
            Mem("rdi", 1, W, segment="es", count="rcx"),
            Mem("rsi", 1, R, count="rcx"),
        ),
    ),
    # Bit tests with a register offset can reach outside [base].
    Row(
        "bt_reg_offset", X64, "0fa307", "bt dword ptr [rdi], eax",
        fs("rdi", "rax"), fs("flags"), memory=(Mem("rdi", 4, R, address_unknown=True),),
    ),
    Row(
        "bt_imm_offset", X64, "0fba2703", "bt dword ptr [rdi], 3",
        fs("rdi"), fs("flags"), memory=(Mem("rdi", 4, R),),
        imms=(3,),
    ),
    Row(
        "bts_reg_offset", X64, "480fab07", "bts qword ptr [rdi], rax",
        fs("rdi", "rax"), fs("flags"), memory=(Mem("rdi", 8, RW, address_unknown=True),),
    ),
    # Zero idioms read nothing.
    Row("xor_zero", X64, "31c0", "xor eax, eax", fs(), fs("rax", "flags"), zero_extends=fs("rax")),
    Row("sub_zero", X64, "4829c0", "sub rax, rax", fs(), fs("rax", "flags")),
    Row("pxor_zero", X64, "660fefc0", "pxor xmm0, xmm0", fs(), fs("xmm0")),
    Row(
        "vpxor_zero", X64, "c5f1efc1", "vpxor xmm0, xmm1, xmm1",
        fs(), fs("xmm0"), zero_extends=fs("xmm0"), unread=fs("xmm1"),
    ),
    Row("xorps_zero", X64, "0f57c9", "xorps xmm1, xmm1", fs(), fs("xmm1")),
    Row("psubb_zero", X64, "660ff8d2", "psubb xmm2, xmm2", fs(), fs("xmm2")),
    Row(
        "sbb_same_reads_cf", X64, "19c0", "sbb eax, eax",
        fs("rax", "flags"), fs("rax", "flags"), zero_extends=fs("rax"),
    ),
    Row(
        "xor_distinct", X64, "31c8", "xor eax, ecx",
        fs("rax", "rcx"), fs("rax", "flags"), zero_extends=fs("rax"),
    ),
    # Full-width unary vector operations do not read the destination.
    Row("sqrtps", X64, "0f51c1", "sqrtps xmm0, xmm1", fs("xmm1"), fs("xmm0")),
    Row("rcpps", X64, "0f53c1", "rcpps xmm0, xmm1", fs("xmm1"), fs("xmm0")),
    Row("pabsd", X64, "660f381ec1", "pabsd xmm0, xmm1", fs("xmm1"), fs("xmm0")),
    Row("aesimc", X64, "660f38dbc1", "aesimc xmm0, xmm1", fs("xmm1"), fs("xmm0")),
    # cmov reads its destination (it is kept when the condition is false).
    Row("cmovne", X64, "480f45c1", "cmovne rax, rcx", fs("rax", "rcx", "flags"), fs("rax")),
    # vzeroupper keeps bits 127:0 (read and write); vzeroall clears all.
    Row(
        "vzeroupper", X64, "c5f877", "vzeroupper",
        _X64_VEC, _X64_VEC, zero_extends=_X64_VEC,
    ),
    Row("vzeroall", X64, "c5fc77", "vzeroall", fs(), _X64_VEC, zero_extends=_X64_VEC),
    Row(
        "vzeroupper_i386", X86, "c5f877", "vzeroupper",
        _X86_VEC, _X86_VEC, zero_extends=_X86_VEC,
    ),
    # syscall saves rip in rcx and rflags in r11, then masks rflags.
    Row(
        "syscall", X64, "0f05", "syscall",
        fs("rax", "flags"), fs("rax", "rcx", "r11", "flags"),
    ),
    # Far returns default to 32-bit slots in 64-bit mode; iret pops 5 slots
    # in 64-bit mode and loads rsp from the stack.
    Row(
        "retf", X64, "cb", "retf", fs("rsp"), fs("rsp"), RETURN,
        memory=(Mem("rsp", 8, R, writeback=POST, wb_offset=8),),
    ),
    Row(
        "retfq", X64, "48cb", "retfq", fs("rsp"), fs("rsp"), RETURN,
        memory=(Mem("rsp", 16, R, writeback=POST, wb_offset=16),),
    ),
    Row(
        "retf_imm", X64, "ca0800", "retf 8", fs("rsp"), fs("rsp"), RETURN,
        memory=(Mem("rsp", 8, R, writeback=POST, wb_offset=16),),
        imms=(8,),
    ),
    Row(
        "iretq", X64, "48cf", "iretq", fs("rsp"), fs("rsp", "flags"), RETURN,
        memory=(Mem("rsp", 40, R, writeback=POST, wb_offset=None),),
    ),
    Row(
        "iretd_i386", X86, "cf", "iretd", fs("esp"), fs("esp", "flags"), RETURN,
        memory=(Mem("esp", 12, R, writeback=POST, wb_offset=None),),
    ),
    # Far-pointer loads read offset plus a 2-byte selector.
    Row(
        "lfs_r32", X64, "0fb407", "lfs eax, [rdi]",
        fs("rdi"), fs("rax", "fs"), memory=(Mem("rdi", 6, R),), zero_extends=fs("rax"),
    ),
    Row(
        "lss_r64", X64, "480fb227", "lss rsp, [rdi]",
        fs("rdi"), fs("rsp", "ss"), memory=(Mem("rdi", 10, R),),
    ),
    Row(
        "lds_i386", X86, "c537", "lds esi, [edi]",
        fs("edi"), fs("esi", "ds"), memory=(Mem("edi", 6, R),),
    ),
    # Processor state save and restore.
    Row(
        "fxsave64", X64, "480fae07", "fxsave64 [rdi]",
        fs("rdi"), fs(), memory=(Mem("rdi", 512, W),),
    ),
    Row(
        "xsave", X64, "0fae27", "xsave [rdi]",
        fs("rdi", "rax", "rdx"), fs(), memory=(Mem("rdi", None, W),),
    ),
    Row(
        "xrstor", X64, "0fae2f", "xrstor [rdi]",
        fs("rdi", "rax", "rdx"), fs(), memory=(Mem("rdi", None, R),),
    ),
    # fs/gs overrides read the segment register.
    Row(
        "fs_canary_load", X64, "64488b0c2528000000", "mov rcx, qword ptr fs:[40]",
        fs("fs"), fs("rcx"), memory=(Mem(None, 8, R, disp=40, segment="fs"),),
    ),
    Row(
        "gs_load_i386", X86, "65a114000000", "mov eax, dword ptr gs:[20]",
        fs("gs"), fs("eax"), memory=(Mem(None, 4, R, disp=20, segment="gs"),),
    ),
    # Zero extension of 32-bit GPR and VEX vector writes.
    Row("mov_r32", X64, "89c8", "mov eax, ecx", fs("rcx"), fs("rax"), zero_extends=fs("rax")),
    Row("mov_r16", X64, "6689c8", "mov ax, cx", fs("rcx"), fs("rax")),
    Row("mov_r8", X64, "88c8", "mov al, cl", fs("rcx"), fs("rax")),
    Row("mov_r32_i386", X86, "89c8", "mov eax, ecx", fs("ecx"), fs("eax")),
    Row("cdq", X64, "99", "cdq", fs("rax"), fs("rdx"), zero_extends=fs("rdx")),
    Row(
        "vaddps_xmm", X64, "c5f058c2", "vaddps xmm0, xmm1, xmm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0"),
    ),
    Row(
        "vaddps_ymm", X64, "c5f458c2", "vaddps ymm0, ymm1, ymm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0"),
    ),
    Row("addps_legacy", X64, "0f58c1", "addps xmm0, xmm1", fs("xmm0", "xmm1"), fs("xmm0")),
    # Sign-extending loads.
    Row(
        "movsx_load", X64, "0fbe07", "movsx eax, byte ptr [rdi]",
        fs("rdi"), fs("rax"), memory=(Mem("rdi", 1, R, signed=True),), zero_extends=fs("rax"),
    ),
    Row(
        "movzx_load", X64, "0fb607", "movzx eax, byte ptr [rdi]",
        fs("rdi"), fs("rax"), memory=(Mem("rdi", 1, R),), zero_extends=fs("rax"),
    ),
    Row(
        "movsxd_load", X64, "486307", "movsxd rax, dword ptr [rdi]",
        fs("rdi"), fs("rax"), memory=(Mem("rdi", 4, R, signed=True),),
    ),
    # Prefetches name an address but do not access it.
    Row(
        "prefetchw", X64, "0f0d0f", "prefetchw byte ptr [rdi]",
        fs("rdi"), fs(), memory=(Mem("rdi", 1, PF),),
    ),
    Row(
        "prefetcht0", X64, "0f180f", "prefetcht0 byte ptr [rdi]",
        fs("rdi"), fs(), memory=(Mem("rdi", 1, PF),),
    ),
    # rip-relative operands resolve with the instruction length (7 bytes).
    Row(
        "rip_load", X64, "488b0510000000", "mov rax, qword ptr [rip + 16]",
        fs("rip"), fs("rax"), memory=(Mem("rip", 8, R, disp=16),),
        pc_relative_target=ADDR + 7 + 16,
    ),
)
# fmt: on
ROWS = tuple(with_implicit(row) for row in ROWS)


def _parse(row: Row):
    raw = bytes.fromhex(row.raw_hex)
    return parse_instruction(row.text, arch=row.arch, address=ADDR, size=len(raw), raw_bytes=raw)


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r.label)
def test_x86_semantics(row: Row) -> None:
    check_x86_row(row, _parse(row))


_REGISTER_TOKEN = re.compile(
    r"\b(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp|ip)|[abcd][lh]|[sd]il|[sb]pl|r(?:8|9|1[0-5])[dwb]?"
    r"|[xyz]mm\d+|mm\d|k[0-7]|[cdefgs]s)\b|\bst\(\d\)|\bst\b"
)
# The segment registers and the SIB placeholders appear in the text without
# being read: the string destination es, the segment of lea and the missing index.
_UNREAD_TOKENS = frozenset({"cs", "ds", "es", "ss", "eiz", "riz"})


def _width_of(name: str) -> int:
    """The width in bits that the architectural name of a register states."""
    if name.startswith("st"):
        return 80
    if name.startswith("zmm"):
        return 512
    if name.startswith("ymm"):
        return 256
    if name.startswith("xmm"):
        return 128
    if re.fullmatch(r"mm\d", name):
        return 64
    if re.fullmatch(r"k\d", name):
        return 64
    if name in ("rflags", "eflags"):
        return 0
    if name in ("cs", "ds", "es", "fs", "gs", "ss"):
        return 16
    if name in ("al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "spl", "bpl"):
        return 8
    if re.fullmatch(r"r\d+b", name):
        return 8
    if re.fullmatch(r"r\d+w", name):
        return 16
    if re.fullmatch(r"r\d+d", name):
        return 32
    if re.fullmatch(r"r\d+", name) or (name.startswith("r") and len(name) == 3):
        return 64
    if name.startswith("e"):
        return 32
    return 16


def _expand_implicit(entries: tuple[str, ...], arch: str) -> set[tuple[str, int]]:
    """The (name, width) pairs an ``IMPLICIT`` entry list stands for."""
    out: set[tuple[str, int]] = set()
    for entry in entries:
        if entry == "flags":
            out.add(("rflags" if arch == X64 else "eflags", 0))
        elif entry == "ymm*":
            out.update((f"ymm{i}", 256) for i in range(16 if arch == X64 else 8))
        else:
            name, width = entry.split(":")
            out.add((name, int(width)))
    return out


def check_x86_row(row: Row, ins) -> None:
    """Compare a decoded record with the row's hand-checked fields."""
    assert ins.parsed, ins.not_parsed_detail
    assert ins.kind == row.kind
    assert ins.conditional is row.conditional
    assert {r.family for r in ins.regs_read} == row.reads
    assert {r.family for r in ins.regs_written} == row.writes
    assert {r.family for r in ins.regs_written if r.zero_extends} == row.zero_extends
    # Every register the text names is explicit and keeps its printed name;
    # the rest are implicit, with the names and widths the row lists.
    tokens = {
        "st(0)" if t == "st" else t
        for t in _REGISTER_TOKEN.findall(row.text.lower())
    }
    explicit = {r.name for r in (*ins.regs_read, *ins.regs_written) if not r.implicit}
    assert explicit <= tokens, (explicit, tokens)
    assert tokens - explicit <= _UNREAD_TOKENS | row.unread, (explicit, tokens)
    for regs, implicit in ((ins.regs_read, row.imp_reads), (ins.regs_written, row.imp_writes)):
        for reg in regs:
            if not reg.implicit:
                assert reg.width == _width_of(reg.name), (reg.name, reg.width)
        got = {(r.name, r.width) for r in regs if r.implicit}
        assert got == _expand_implicit(implicit or (), row.arch), (got, implicit)
    assert [imm.value for imm in ins.immediates] == list(row.imms)
    assert ins.target == row.target
    assert ins.pc_relative_target == row.pc_relative_target
    assert ins.extras.locked is False
    assert len(ins.memory) == len(row.memory)
    for got, want in zip(ins.memory, row.memory, strict=True):
        assert (got.base.family if got.base else None) == want.base
        assert (got.index.family if got.index else None) == want.index
        assert got.scale == want.scale
        assert got.displacement == want.disp
        assert got.width == want.width
        assert got.direction == want.direction
        assert got.segment == want.segment
        assert got.writeback == want.writeback
        assert got.writeback_offset == want.wb_offset
        assert (got.count_register.family if got.count_register else None) == want.count
        assert got.signed is want.signed
        assert got.address_unknown is want.address_unknown
    if ins.address_operand is not None:
        assert ins.address_operand.index is None


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("ud0 eax, dword ptr [eax]", TRAP),
        ("int 0x29", TRAP),
        ("int 0x80", OTHER),
        ("into", TRAP),
    ],
)
def test_x86_trap_forms_without_bytes(text: str, kind: InstructionKind) -> None:
    ins = parse_instruction(text, arch=X86, address=ADDR, size=2)
    assert ins.parsed
    assert ins.kind == kind
    assert ins.memory == ()


def test_x86_lock_record_marks_next_instruction() -> None:
    """f0 01 07 is printed as ``lock`` (1 byte) then ``add dword ptr [rdi], eax``."""
    parsed = parse_instructions(
        [
            ("lock", ADDR, 1, b"\xf0"),
            ("add dword ptr [rdi], eax", ADDR + 1, 2, b"\x01\x07"),
            ("add dword ptr [rdi], eax", ADDR + 3, 2, b"\x01\x07"),
        ],
        arch=X64,
    )
    out = apply_x86_prefix_records(parsed)
    assert [i.mnemonic for i in out] == ["lock", "add", "add"]
    assert out[0].parsed and out[0].kind == OTHER and out[0].extras.locked is False
    assert out[1].extras.locked is True
    assert out[2].extras.locked is False
    assert out[1].memory[0].direction == RW
    # Applying it again changes nothing.
    assert apply_x86_prefix_records(out) == out


def test_x86_lock_record_needs_adjacent_instruction() -> None:
    parsed = parse_instructions(
        [("lock", ADDR, 1, b"\xf0"), ("add dword ptr [rdi], eax", ADDR + 8, 2, b"\x01\x07")],
        arch=X64,
    )
    assert apply_x86_prefix_records(parsed)[1].extras.locked is False


def test_x86_inline_lock_prefix() -> None:
    ins = parse_instruction("lock cmpxchg qword ptr [rdi], rcx", arch=X64, size=5)
    assert ins.parsed
    assert ins.extras.locked is True


def test_x86_relative_targets_need_size() -> None:
    """Without a size or bytes the rip-relative and branch targets are unknown."""
    load = parse_instruction("mov rax, qword ptr [rip + 16]", arch=X64, address=ADDR)
    assert load.parsed
    assert load.pc_relative_target is None
    assert load.memory[0].pc_relative_address is None
    call = parse_instruction("call -167", arch=X64, address=ADDR)
    assert call.parsed
    assert call.target is None
    sized = parse_instruction("call -167", arch=X64, address=ADDR, size=5)
    assert sized.target == ADDR + 5 - 167


def test_x86_relative_targets_wrap_at_the_address_size() -> None:
    """A rel32 branch whose sum goes below zero wraps modulo 2**32 on i386."""
    # windows-i386-gnu binary__bin08_cpp_families.dll at 0x1004ea45 (bytes
    # inside a data run that nyxstone decodes as a jmp).
    jmp = parse_instruction("jmp -378073084", arch=X86, address=0x1004EA45, size=5)
    assert jmp.target == 0xF97BFA4E
    back = parse_instruction("jmp -16", arch=X64, address=0, size=5)
    assert back.target == (1 << 64) - 11


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("row", ROWS, ids=lambda r: r.label)
def test_nyxstone_prints_recorded_text(row: Row) -> None:
    triple = "x86_64-unknown-linux-gnu" if row.arch == X64 else "i686-unknown-linux-gnu"
    decoded = decode_function_bytes(bytes.fromhex(row.raw_hex), address=ADDR, arch_target=triple, source="text")
    assert len(decoded) == 1
    rendered = " ".join(f"{decoded[0].mnemonic} {decoded[0].operand_text}".split())
    assert rendered == " ".join(row.text.split())


@pytest.mark.needs_disassembler
def test_nyxstone_prints_lock_as_own_record() -> None:
    decoded = decode_function_bytes(
        bytes.fromhex("f00107"), address=ADDR, arch_target="x86_64-unknown-linux-gnu", source="text")
    assert [(i.mnemonic, i.operand_text, i.size) for i in decoded] == [
        ("lock", "", 1),
        ("add", "dword ptr [rdi], eax", 2),
    ]
    assert apply_x86_prefix_records(decoded)[1].extras.locked is True

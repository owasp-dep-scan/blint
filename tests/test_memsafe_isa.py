"""Table-driven and negative-control tests for the structured operand model.

Every corpus row below was extracted from a tier-1 ``plain-O2`` (or
``hardened-O2`` for the x86-64 ``fs:`` stack canary) build, recording the
build identifier, instruction address, raw bytes, nyxstone's rendered text,
and ``llvm-objdump``'s rendered text beside it.

The main parser tests feed the recorded nyxstone text directly into
``blint.lib.memsafe.isa`` so they require no disassembler and run on every
platform (including Windows CI). A separate test marked ``needs_disassembler``
re-decodes the recorded bytes with nyxstone to catch syntax changes across
nyxstone or LLVM upgrades.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from blint.lib.memsafe.isa import (
    UNSUPPORTED_INSTRUCTION_REASON,
    Instruction,
    InstructionKind,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
    decode_binary_function,
    decode_function_bytes,
    normalize_arch,
    parse_instruction,
    parse_instructions,
    parse_memory_operand,
)
from blint.lib.memsafe.model import NotAssessedReason


@dataclass(frozen=True)
class CorpusRow:
    """One instruction captured from a tier-1 corpus build."""

    label: str
    arch: str
    triple: str
    build: str
    address: int
    raw_hex: str
    nyxstone: str
    objdump: str
    mode: str | None = None
    # Hand-checked expected model fields
    kind: InstructionKind = InstructionKind.OTHER
    read_families: tuple[str, ...] = ()
    write_families: tuple[str, ...] = ()
    implicit_reads: tuple[str, ...] = ()
    implicit_writes: tuple[str, ...] = ()
    mem_base: str | None = None
    mem_index: str | None = None
    mem_scale: int = 1
    mem_disp: int = 0
    mem_width: int | None = None
    mem_dir: MemoryDirection | None = None
    mem_segment: str | None = None
    mem_wb: WritebackMode = WritebackMode.NONE
    mem_wb_offset: int | None = None
    mem_pcrel: int | None = None
    addr_base: str | None = None
    addr_disp: int = 0
    addr_pcrel: int | None = None
    target: int | None = None
    pc_relative_target: int | None = None
    immediates: tuple[int, ...] = ()
    has_delay_slot: bool = False
    condition: str | None = None


X86_64_ROWS: tuple[CorpusRow, ...] = (
    CorpusRow(
        label="x86_64_load_sib",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin02_format_strings.so",
        address=0x11DB,
        raw_hex="488b3cf8",
        nyxstone="mov rdi, qword ptr [rax + 8*rdi]",
        objdump="mov rdi, qword ptr [rax + 8*rdi]",
        kind=InstructionKind.OTHER,
        read_families=("rax", "rdi"),
        write_families=("rdi",),
        mem_base="rax",
        mem_index="rdi",
        mem_scale=8,
        mem_disp=0,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="x86_64_load_rip",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1004,
        raw_hex="488b05c52f0000",
        nyxstone="mov rax, qword ptr [rip + 12229]",
        objdump="mov rax, qword ptr [rip + 0x2fc5] # 0x3fd0",
        kind=InstructionKind.OTHER,
        read_families=("rip",),
        write_families=("rax",),
        mem_base="rip",
        mem_disp=12229,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
        mem_pcrel=0x3FD0,
        pc_relative_target=0x3FD0,
    ),
    CorpusRow(
        label="x86_64_load_fs_canary",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/hardened-O2/binary__bin01_libc_call_sizes.so",
        address=0x121E,
        raw_hex="64488b342528000000",
        nyxstone="mov rsi, qword ptr fs:[40]",
        objdump="mov rsi, qword ptr fs:[0x28]",
        kind=InstructionKind.OTHER,
        write_families=("rsi",),
        mem_disp=40,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
        mem_segment="fs",
    ),
    CorpusRow(
        label="x86_64_store_disp",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x11B3,
        raw_hex="884424ff",
        nyxstone="mov byte ptr [rsp - 1], al",
        objdump="mov byte ptr [rsp - 0x1], al",
        kind=InstructionKind.OTHER,
        read_families=("rsp", "rax"),
        mem_base="rsp",
        mem_disp=-1,
        mem_width=1,
        mem_dir=MemoryDirection.WRITE,
    ),
    CorpusRow(
        label="x86_64_lea_rip",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x10F0,
        raw_hex="488d3d692f0000",
        nyxstone="lea rdi, [rip + 12137]",
        objdump="lea rdi, [rip + 0x2f69] # 0x4060 <completed.0>",
        kind=InstructionKind.OTHER,
        read_families=("rip",),
        write_families=("rdi",),
        addr_base="rip",
        addr_disp=12137,
        addr_pcrel=0x4060,
        pc_relative_target=0x4060,
    ),
    CorpusRow(
        label="x86_64_call_direct",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1182,
        raw_hex="e859ffffff",
        nyxstone="call -167",
        objdump="call 0x10e0 <__cxa_finalize@plt>",
        kind=InstructionKind.CALL,
        implicit_reads=("rsp",),
        implicit_writes=("rsp",),
        mem_base="rsp",
        mem_disp=-8,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-8,
        target=0x10E0,
        immediates=(-167,),
    ),
    CorpusRow(
        label="x86_64_call_indirect",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1010,
        raw_hex="ffd0",
        nyxstone="call rax",
        objdump="call rax",
        kind=InstructionKind.INDIRECT_CALL,
        read_families=("rax",),
        implicit_reads=("rsp",),
        implicit_writes=("rsp",),
        mem_base="rsp",
        mem_disp=-8,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-8,
    ),
    CorpusRow(
        label="x86_64_ret",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1016,
        raw_hex="c3",
        nyxstone="ret",
        objdump="ret",
        kind=InstructionKind.RETURN,
        implicit_reads=("rsp",),
        implicit_writes=("rsp",),
        mem_base="rsp",
        mem_disp=0,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
        mem_wb=WritebackMode.POST,
        mem_wb_offset=8,
    ),
    CorpusRow(
        label="x86_64_jmp_direct",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x11A4,
        raw_hex="e977ffffff",
        nyxstone="jmp -137",
        objdump="jmp 0x1120 <register_tm_clones>",
        kind=InstructionKind.JUMP,
        target=0x1120,
        immediates=(-137,),
    ),
    CorpusRow(
        label="x86_64_cond_branch",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x100E,
        raw_hex="7402",
        nyxstone="je 2",
        objdump="je 0x1012 <_init+0x12>",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("flags",),
        target=0x1012,
        immediates=(2,),
    ),
    CorpusRow(
        label="x86_64_stack_sub",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1000,
        raw_hex="4883ec08",
        nyxstone="sub rsp, 8",
        objdump="sub rsp, 0x8",
        kind=InstructionKind.OTHER,
        read_families=("rsp",),
        write_families=("rsp",),
        implicit_writes=("flags",),
        immediates=(8,),
    ),
    CorpusRow(
        label="x86_64_push",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x116D,
        raw_hex="55",
        nyxstone="push rbp",
        objdump="push rbp",
        kind=InstructionKind.OTHER,
        read_families=("rbp",),
        implicit_reads=("rsp",),
        implicit_writes=("rsp",),
        mem_base="rsp",
        mem_disp=-8,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-8,
    ),
    CorpusRow(
        label="x86_64_pop",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1193,
        raw_hex="5d",
        nyxstone="pop rbp",
        objdump="pop rbp",
        kind=InstructionKind.OTHER,
        write_families=("rbp",),
        implicit_reads=("rsp",),
        implicit_writes=("rsp",),
        mem_base="rsp",
        mem_disp=0,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
        mem_wb=WritebackMode.POST,
        mem_wb_offset=8,
    ),
    CorpusRow(
        label="x86_64_idiv_implicit",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/c__cwe369_divide_by_zero.so",
        address=0x116E,
        raw_hex="f7f9",
        nyxstone="idiv ecx",
        objdump="idiv ecx",
        kind=InstructionKind.OTHER,
        read_families=("rcx",),
        implicit_reads=("rax", "rdx"),
        implicit_writes=("rax", "rdx", "flags"),
    ),
    CorpusRow(
        label="x86_64_trap",
        arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        build="gcc/linux-x86_64-gnu/plain-O2/c__cwe369_divide_by_zero.so",
        address=0x1220,
        raw_hex="0f0b",
        nyxstone="ud2",
        objdump="ud2",
        kind=InstructionKind.TRAP,
    ),
)

I386_ROWS: tuple[CorpusRow, ...] = (
    CorpusRow(
        label="i386_load",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x100F,
        raw_hex="8b83f8ffffff",
        nyxstone="mov eax, dword ptr [ebx - 8]",
        objdump="mov eax, dword ptr [ebx - 0x8]",
        kind=InstructionKind.OTHER,
        read_families=("ebx",),
        write_families=("eax",),
        mem_base="ebx",
        mem_disp=-8,
        mem_width=4,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="i386_store",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x125A,
        raw_hex="894c240c",
        nyxstone="mov dword ptr [esp + 12], ecx",
        objdump="mov dword ptr [esp + 0xc], ecx",
        kind=InstructionKind.OTHER,
        read_families=("esp", "ecx"),
        mem_base="esp",
        mem_disp=12,
        mem_width=4,
        mem_dir=MemoryDirection.WRITE,
    ),
    CorpusRow(
        label="i386_call_direct",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1004,
        raw_hex="e8e7000000",
        nyxstone="call 231",
        objdump="call 0x10f0 <__x86.get_pc_thunk.bx>",
        kind=InstructionKind.CALL,
        implicit_reads=("esp",),
        implicit_writes=("esp",),
        mem_base="esp",
        mem_disp=-4,
        mem_width=4,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-4,
        target=0x10F0,
        immediates=(231,),
    ),
    CorpusRow(
        label="i386_call_indirect",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1019,
        raw_hex="ffd0",
        nyxstone="call eax",
        objdump="call eax",
        kind=InstructionKind.INDIRECT_CALL,
        read_families=("eax",),
        implicit_reads=("esp",),
        implicit_writes=("esp",),
        mem_base="esp",
        mem_disp=-4,
        mem_width=4,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-4,
    ),
    CorpusRow(
        label="i386_ret",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x101F,
        raw_hex="c3",
        nyxstone="ret",
        objdump="ret",
        kind=InstructionKind.RETURN,
        implicit_reads=("esp",),
        implicit_writes=("esp",),
        mem_base="esp",
        mem_disp=0,
        mem_width=4,
        mem_dir=MemoryDirection.READ,
        mem_wb=WritebackMode.POST,
        mem_wb_offset=4,
    ),
    CorpusRow(
        label="i386_jmp_direct",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x11E0,
        raw_hex="e95bffffff",
        nyxstone="jmp -165",
        objdump="jmp 0x1140 <register_tm_clones>",
        kind=InstructionKind.JUMP,
        target=0x1140,
        immediates=(-165,),
    ),
    CorpusRow(
        label="i386_cond_branch",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1017,
        raw_hex="7402",
        nyxstone="je 2",
        objdump="je 0x101b <_init+0x1b>",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("flags",),
        target=0x101B,
        immediates=(2,),
    ),
    CorpusRow(
        label="i386_stack_sub",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1001,
        raw_hex="83ec08",
        nyxstone="sub esp, 8",
        objdump="sub esp, 0x8",
        kind=InstructionKind.OTHER,
        read_families=("esp",),
        write_families=("esp",),
        implicit_writes=("flags",),
        immediates=(8,),
    ),
    CorpusRow(
        label="i386_trap",
        arch="i386",
        triple="i686-unknown-linux-gnu",
        build="gcc/linux-i686-gnu/plain-O2/c__cwe369_divide_by_zero.so",
        address=0x1260,
        raw_hex="0f0b",
        nyxstone="ud2",
        objdump="ud2",
        kind=InstructionKind.TRAP,
    ),
)

AARCH64_ROWS: tuple[CorpusRow, ...] = (
    CorpusRow(
        label="aarch64_load_disp",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC04,
        raw_hex="00ec47f9",
        nyxstone="ldr x0, [x0, #4056]",
        objdump="ldr x0, [x0, #0xfd8]",
        kind=InstructionKind.OTHER,
        read_families=("x0",),
        write_families=("x0",),
        mem_base="x0",
        mem_disp=4056,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="aarch64_load_byte",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xCA0,
        raw_hex="60c24139",
        nyxstone="ldrb w0, [x19, #112]",
        objdump="ldrb w0, [x19, #0x70]",
        kind=InstructionKind.OTHER,
        read_families=("x19",),
        write_families=("x0",),
        mem_base="x19",
        mem_disp=112,
        mem_width=1,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="aarch64_store",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC98,
        raw_hex="f30b00f9",
        nyxstone="str x19, [sp, #16]",
        objdump="str x19, [sp, #0x10]",
        kind=InstructionKind.OTHER,
        read_families=("x19", "sp"),
        mem_base="sp",
        mem_disp=16,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
    ),
    CorpusRow(
        label="aarch64_stp_pre_wb",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xADC,
        raw_hex="fd7bbfa9",
        nyxstone="stp x29, x30, [sp, #-16]!",
        objdump="stp x29, x30, [sp, #-0x10]!",
        kind=InstructionKind.OTHER,
        read_families=("x29", "x30", "sp"),
        write_families=("sp",),
        mem_base="sp",
        mem_disp=-16,
        mem_width=16,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-16,
    ),
    CorpusRow(
        label="aarch64_ldp_post_wb",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xAE8,
        raw_hex="fd7bc1a8",
        nyxstone="ldp x29, x30, [sp], #16",
        objdump="ldp x29, x30, [sp], #0x10",
        kind=InstructionKind.OTHER,
        read_families=("sp",),
        write_families=("x29", "x30", "sp"),
        mem_base="sp",
        mem_disp=0,
        mem_width=16,
        mem_dir=MemoryDirection.READ,
        mem_wb=WritebackMode.POST,
        mem_wb_offset=16,
    ),
    CorpusRow(
        label="aarch64_ldr_post_wb",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin08_cpp_families.so",
        address=0xAC0,
        raw_hex="410442b8",
        nyxstone="ldr w1, [x2], #32",
        objdump="ldr w1, [x2], #0x20",
        kind=InstructionKind.OTHER,
        read_families=("x2",),
        write_families=("x1", "x2"),
        mem_base="x2",
        mem_disp=0,
        mem_width=4,
        mem_dir=MemoryDirection.READ,
        mem_wb=WritebackMode.POST,
        mem_wb_offset=32,
    ),
    CorpusRow(
        label="aarch64_call_direct",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xAE4,
        raw_hex="47000094",
        nyxstone="bl #284",
        objdump="bl 0xc00 <call_weak_fn>",
        kind=InstructionKind.CALL,
        implicit_writes=("x30",),
        target=0xC00,
        immediates=(284,),
    ),
    CorpusRow(
        label="aarch64_call_indirect",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/c__cwe416_reference_release.so",
        address=0xB64,
        raw_hex="20003fd6",
        nyxstone="blr x1",
        objdump="blr x1",
        kind=InstructionKind.INDIRECT_CALL,
        read_families=("x1",),
        implicit_writes=("x30",),
    ),
    CorpusRow(
        label="aarch64_ret",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xAF0,
        raw_hex="c0035fd6",
        nyxstone="ret",
        objdump="ret",
        kind=InstructionKind.RETURN,
        implicit_reads=("x30",),
    ),
    CorpusRow(
        label="aarch64_jmp",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC0C,
        raw_hex="d5ffff17",
        nyxstone="b #-172",
        objdump="b 0xb60 <__gmon_start__@plt>",
        kind=InstructionKind.JUMP,
        target=0xB60,
        immediates=(-172,),
    ),
    CorpusRow(
        label="aarch64_cond_beq",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC34,
        raw_hex="c0000054",
        nyxstone="b.eq #24",
        objdump="b.eq 0xc4c <deregister_tm_clones+0x2c>",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("flags",),
        target=0xC4C,
        immediates=(24,),
        condition="eq",
    ),
    CorpusRow(
        label="aarch64_cbz",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC08,
        raw_hex="400000b4",
        nyxstone="cbz x0, #8",
        objdump="cbz x0, 0xc10 <call_weak_fn+0x10>",
        kind=InstructionKind.COND_BRANCH,
        read_families=("x0",),
        target=0xC10,
        immediates=(8,),
    ),
    CorpusRow(
        label="aarch64_stack_sub",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xD00,
        raw_hex="ff4300d1",
        nyxstone="sub sp, sp, #16",
        objdump="sub sp, sp, #0x10",
        kind=InstructionKind.OTHER,
        read_families=("sp",),
        write_families=("sp",),
        immediates=(16,),
    ),
    CorpusRow(
        label="aarch64_adrp",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC00,
        raw_hex="e00000f0",
        nyxstone="adrp x0, #126976",
        objdump="adrp x0, 0x1f000",
        kind=InstructionKind.OTHER,
        write_families=("x0",),
        pc_relative_target=0x1F000,
        immediates=(126976,),
    ),
    CorpusRow(
        label="aarch64_trap",
        arch="aarch64",
        triple="aarch64-unknown-linux-gnu",
        build="gcc/linux-aarch64-gnu/plain-O2/c__cwe369_divide_by_zero.so",
        address=0xA40,
        raw_hex="007d20d4",
        nyxstone="brk #0x3e8",
        objdump="brk #0x3e8",
        kind=InstructionKind.TRAP,
        immediates=(0x3E8,),
    ),
)

ARM32_ROWS: tuple[CorpusRow, ...] = (
    CorpusRow(
        label="arm32_thumb_load",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x998,
        raw_hex="dcf80410",
        nyxstone="ldr.w r1, [r12, #4]",
        objdump="ldr.w r1, [r12, #0x4]",
        mode="thumb",
        kind=InstructionKind.OTHER,
        read_families=("r12",),
        write_families=("r1",),
        mem_base="r12",
        mem_disp=4,
        mem_width=4,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="arm32_arm_load_pc_literal",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x890,
        raw_hex="14309fe5",
        nyxstone="ldr r3, [pc, #20]",
        objdump="ldr r3, [pc, #0x14] @ 0x8ac <call_weak_fn+0x1c>",
        mode="arm",
        kind=InstructionKind.OTHER,
        read_families=("pc",),
        write_families=("r3",),
        mem_base="pc",
        mem_disp=20,
        mem_width=4,
        mem_dir=MemoryDirection.READ,
        mem_pcrel=0x8AC,
        pc_relative_target=0x8AC,
    ),
    CorpusRow(
        label="arm32_thumb_store",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xA3E,
        raw_hex="0292",
        nyxstone="str r2, [sp, #8]",
        objdump="str r2, [sp, #0x8]",
        mode="thumb",
        kind=InstructionKind.OTHER,
        read_families=("r2", "sp"),
        mem_base="sp",
        mem_disp=8,
        mem_width=4,
        mem_dir=MemoryDirection.WRITE,
    ),
    CorpusRow(
        label="arm32_arm_str_pre_wb",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x7D4,
        raw_hex="04e02de5",
        nyxstone="str lr, [sp, #-4]!",
        objdump="str lr, [sp, #-0x4]!",
        mode="arm",
        kind=InstructionKind.OTHER,
        read_families=("lr", "sp"),
        write_families=("sp",),
        mem_base="sp",
        mem_disp=-4,
        mem_width=4,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-4,
    ),
    CorpusRow(
        label="arm32_push_reglist",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x7C8,
        raw_hex="08402de9",
        nyxstone="push {r3, lr}",
        objdump="push {r3, lr}",
        mode="arm",
        kind=InstructionKind.OTHER,
        read_families=("r3", "lr"),
        implicit_reads=("sp",),
        implicit_writes=("sp",),
        mem_base="sp",
        mem_disp=-8,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-8,
    ),
    CorpusRow(
        label="arm32_pop_pc_ret",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x7D0,
        raw_hex="0880bde8",
        nyxstone="pop {r3, pc}",
        objdump="pop {r3, pc}",
        mode="arm",
        kind=InstructionKind.RETURN,
        write_families=("r3", "pc"),
        implicit_reads=("sp",),
        implicit_writes=("sp",),
        mem_base="sp",
        mem_disp=0,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
        mem_wb=WritebackMode.POST,
        mem_wb_offset=8,
    ),
    CorpusRow(
        label="arm32_cond_bxeq_lr",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x8A4,
        raw_hex="1eff2f01",
        nyxstone="bxeq lr",
        objdump="bxeq lr",
        mode="arm",
        kind=InstructionKind.RETURN,
        read_families=("lr",),
        implicit_reads=("flags",),
        condition="eq",
    ),
    CorpusRow(
        label="arm32_arm_bl",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x7CC,
        raw_hex="2f0000eb",
        nyxstone="bl #188",
        objdump="bl 0x890 <call_weak_fn> @ imm = #0xbc",
        mode="arm",
        kind=InstructionKind.CALL,
        implicit_writes=("lr",),
        target=0x890,
        immediates=(188,),
    ),
    CorpusRow(
        label="arm32_thumb_blx_imm",
        arch="arm32",
        triple="arm-unknown-linux-android",
        build="ndk/android-armv7/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x1924,
        raw_hex="00f062e9",
        nyxstone="blx #708",
        objdump="blx 0x1bec <__aeabi_memcpy8> @ imm = #0x2c4",
        mode="thumb",
        kind=InstructionKind.CALL,
        implicit_writes=("lr",),
        target=0x1BEC,
        immediates=(708,),
    ),
    CorpusRow(
        label="arm32_thumb_blx_reg",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/c__cwe416_reference_release.so",
        address=0x74A,
        raw_hex="8847",
        nyxstone="blx r1",
        objdump="blx r1",
        mode="thumb",
        kind=InstructionKind.INDIRECT_CALL,
        read_families=("r1",),
        implicit_writes=("lr",),
    ),
    CorpusRow(
        label="arm32_arm_b_uncond",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x8A8,
        raw_hex="e0ffffea",
        nyxstone="b #-128",
        objdump="b 0x830 <__gmon_start__@plt> @ imm = #-0x80",
        mode="arm",
        kind=InstructionKind.JUMP,
        target=0x830,
        immediates=(-128,),
    ),
    CorpusRow(
        label="arm32_thumb_beq",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x8C2,
        raw_hex="03d0",
        nyxstone="beq #6",
        objdump="beq 0x8cc <deregister_tm_clones+0x18> @ imm = #0x6",
        mode="thumb",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("flags",),
        target=0x8CC,
        immediates=(6,),
        condition="eq",
    ),
    CorpusRow(
        label="arm32_thumb_cbz",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x8C8,
        raw_hex="03b1",
        nyxstone="cbz r3, #0",
        objdump="cbz r3, 0x8cc <deregister_tm_clones+0x18> @ imm = #0x0",
        mode="thumb",
        kind=InstructionKind.COND_BRANCH,
        read_families=("r3",),
        target=0x8CC,
        immediates=(0,),
    ),
    CorpusRow(
        label="arm32_thumb_stack_sub",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0x958,
        raw_hex="82b0",
        nyxstone="sub sp, #8",
        objdump="sub sp, #0x8",
        mode="thumb",
        kind=InstructionKind.OTHER,
        read_families=("sp",),
        write_families=("sp",),
        immediates=(8,),
    ),
    CorpusRow(
        label="arm32_thumb_tbb",
        arch="arm32",
        triple="arm-unknown-linux-android",
        build="ndk/android-armv7/plain-O2/binary__bin07_compiler_idioms.so",
        address=0x15F8,
        raw_hex="dfe800f0",
        nyxstone="tbb [pc, r0]",
        objdump="tbb [pc, r0]",
        mode="thumb",
        kind=InstructionKind.INDIRECT_JUMP,
        read_families=("pc", "r0"),
        mem_base="pc",
        mem_index="r0",
        mem_scale=1,
        mem_disp=0,
        mem_width=1,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="arm32_thumb_trap",
        arch="arm32",
        triple="arm-unknown-linux-gnu",
        build="gcc/linux-armhf-gnu/plain-O2/c__cwe369_divide_by_zero.so",
        address=0x740,
        raw_hex="ffde",
        nyxstone="udf #255",
        objdump="udf #0xff",
        mode="thumb",
        kind=InstructionKind.TRAP,
        immediates=(255,),
    ),
)

RISCV64_ROWS: tuple[CorpusRow, ...] = (
    CorpusRow(
        label="riscv64_load_compressed",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC14,
        raw_hex="a260",
        nyxstone="ld ra, 8(sp)",
        objdump="ld ra, 0x8(sp)",
        kind=InstructionKind.OTHER,
        read_families=("x2",),
        write_families=("x1",),
        mem_base="x2",
        mem_disp=8,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="riscv64_load_byte",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xBF2,
        raw_hex="83c7a747",
        nyxstone="lbu a5, 1146(a5)",
        objdump="lbu a5, 0x47a(a5)",
        kind=InstructionKind.OTHER,
        read_families=("x15",),
        write_families=("x15",),
        mem_base="x15",
        mem_disp=1146,
        mem_width=1,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="riscv64_store_compressed",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xBFA,
        raw_hex="06e4",
        nyxstone="sd ra, 8(sp)",
        objdump="sd ra, 0x8(sp)",
        kind=InstructionKind.OTHER,
        read_families=("x1", "x2"),
        mem_base="x2",
        mem_disp=8,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
    ),
    CorpusRow(
        label="riscv64_call_direct",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC10,
        raw_hex="eff01ff9",
        nyxstone="jal -112",
        objdump="jal 0xba0 <deregister_tm_clones>",
        kind=InstructionKind.CALL,
        implicit_writes=("x1",),
        target=0xBA0,
        immediates=(-112,),
    ),
    CorpusRow(
        label="riscv64_call_indirect",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC0E,
        raw_hex="8297",
        nyxstone="jalr a5",
        objdump="jalr a5",
        kind=InstructionKind.INDIRECT_CALL,
        read_families=("x15",),
        implicit_writes=("x1",),
    ),
    CorpusRow(
        label="riscv64_ret",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xBC0,
        raw_hex="8280",
        nyxstone="ret",
        objdump="ret",
        kind=InstructionKind.RETURN,
        implicit_reads=("x1",),
    ),
    CorpusRow(
        label="riscv64_jump",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xC26,
        raw_hex="71bf",
        nyxstone="j -100",
        objdump="j 0xbc2 <register_tm_clones>",
        kind=InstructionKind.JUMP,
        target=0xBC2,
        immediates=(-100,),
    ),
    CorpusRow(
        label="riscv64_cond_beq",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xBB0,
        raw_hex="6388a700",
        nyxstone="beq a5, a0, 16",
        objdump="beq a5, a0, 0xbc0 <deregister_tm_clones+0x20>",
        kind=InstructionKind.COND_BRANCH,
        read_families=("x15", "x10"),
        target=0xBC0,
        immediates=(16,),
    ),
    CorpusRow(
        label="riscv64_cond_beqz",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xBBC,
        raw_hex="91c3",
        nyxstone="beqz a5, 4",
        objdump="beqz a5, 0xbc0 <deregister_tm_clones+0x20>",
        kind=InstructionKind.COND_BRANCH,
        read_families=("x15",),
        target=0xBC0,
        immediates=(4,),
    ),
    CorpusRow(
        label="riscv64_stack_sub",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xBF8,
        raw_hex="4111",
        nyxstone="addi sp, sp, -16",
        objdump="addi sp, sp, -0x10",
        kind=InstructionKind.OTHER,
        read_families=("x2",),
        write_families=("x2",),
        immediates=(-16,),
    ),
    CorpusRow(
        label="riscv64_auipc",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xBA0,
        raw_hex="17250000",
        nyxstone="auipc a0, 2",
        objdump="auipc a0, 0x2",
        kind=InstructionKind.OTHER,
        write_families=("x10",),
        pc_relative_target=0x2BA0,
        # The immediate holds the offset auipc adds: 2 << 12.
        immediates=(0x2000,),
    ),
    CorpusRow(
        label="riscv64_trap",
        arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        build="gcc/linux-riscv64-gnu/plain-O2/c__cwe369_divide_by_zero.so",
        address=0x8D8,
        raw_hex="0290",
        nyxstone="ebreak",
        objdump="ebreak",
        kind=InstructionKind.TRAP,
    ),
)

MIPS64_ROWS: tuple[CorpusRow, ...] = (
    CorpusRow(
        label="mips64_load",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xD00,
        raw_hex="988082df",
        nyxstone="ld $2, -32616($gp)",
        objdump="ld $2, -0x7f68($gp)",
        kind=InstructionKind.OTHER,
        read_families=("gp",),
        write_families=("r2",),
        mem_base="gp",
        mem_disp=-32616,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="mips64_load_byte",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xDD8,
        raw_hex="30180292",
        nyxstone="lbu $2, 6192($16)",
        objdump="lbu $2, 0x1830($16)",
        kind=InstructionKind.OTHER,
        read_families=("r16",),
        write_families=("r2",),
        mem_base="r16",
        mem_disp=6192,
        mem_width=1,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="mips64_store",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xCEC,
        raw_hex="0000bcff",
        nyxstone="sd $gp, 0($sp)",
        objdump="sd $gp, 0x0($sp)",
        kind=InstructionKind.OTHER,
        read_families=("gp", "sp"),
        mem_base="sp",
        mem_disp=0,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
    ),
    CorpusRow(
        label="mips64_call_indirect",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xD10,
        raw_hex="09f82003",
        nyxstone="jalr $25",
        objdump="jalr $25",
        kind=InstructionKind.INDIRECT_CALL,
        read_families=("r25",),
        implicit_writes=("ra",),
        has_delay_slot=True,
    ),
    CorpusRow(
        label="mips64_ret",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xD20,
        raw_hex="0800e003",
        nyxstone="jr $ra",
        objdump="jr $ra",
        kind=InstructionKind.RETURN,
        read_families=("ra",),
        has_delay_slot=True,
    ),
    CorpusRow(
        label="mips64_jump",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xE3C,
        raw_hex="caff0010",
        nyxstone="b -212",
        objdump="b 0xd68 <register_tm_clones>",
        kind=InstructionKind.JUMP,
        target=0xD68,
        immediates=(-212,),
        has_delay_slot=True,
    ),
    CorpusRow(
        label="mips64_cond_beq",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xD48,
        raw_hex="05004410",
        nyxstone="beq $2, $4, 24",
        objdump="beq $2, $4, 0xd60 <deregister_tm_clones+0x30>",
        kind=InstructionKind.COND_BRANCH,
        read_families=("r2", "r4"),
        target=0xD60,
        immediates=(24,),
        has_delay_slot=True,
    ),
    CorpusRow(
        label="mips64_cond_beqz",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xD04,
        raw_hex="04004010",
        nyxstone="beqz $2, 20",
        objdump="beqz $2, 0xd18 <_init+0x30>",
        kind=InstructionKind.COND_BRANCH,
        read_families=("r2",),
        target=0xD18,
        immediates=(20,),
        has_delay_slot=True,
    ),
    CorpusRow(
        label="mips64_stack_sub",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xCE8,
        raw_hex="f0ffbd67",
        nyxstone="daddiu $sp, $sp, -16",
        objdump="daddiu $sp, $sp, -0x10",
        kind=InstructionKind.OTHER,
        read_families=("sp",),
        write_families=("sp",),
        immediates=(-16,),
    ),
    CorpusRow(
        label="mips64_trap",
        arch="mips64",
        triple="mips64el-unknown-linux-gnu",
        build="gcc/linux-mips64el-gnu/plain-O2/c__cwe369_divide_by_zero.so",
        address=0xB7C,
        raw_hex="f4014000",
        nyxstone="teq $2, $zero, 7",
        objdump="teq $2, $zero, 0x7",
        kind=InstructionKind.TRAP,
        # $zero is the constant 0, not a register read.
        read_families=("r2",),
        immediates=(7,),
    ),
)

PPC64LE_ROWS: tuple[CorpusRow, ...] = (
    CorpusRow(
        label="ppc64le_load",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xB58,
        raw_hex="088002e8",
        nyxstone="ld 0, -32760(2)",
        objdump="ld 0, -32760(2)",
        kind=InstructionKind.OTHER,
        read_families=("r2",),
        write_families=("r0",),
        mem_base="r2",
        mem_disp=-32760,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="ppc64le_load_indexed",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin02_format_strings.so",
        address=0xBFC,
        raw_hex="2a48687c",
        nyxstone="ldx 3, 8, 9",
        objdump="ldx 3, 8, 9",
        kind=InstructionKind.OTHER,
        read_families=("r8", "r9"),
        write_families=("r3",),
        mem_base="r8",
        mem_index="r9",
        mem_scale=1,
        mem_disp=0,
        mem_width=8,
        mem_dir=MemoryDirection.READ,
    ),
    CorpusRow(
        label="ppc64le_store",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xB4C,
        raw_hex="100001f8",
        nyxstone="std 0, 16(1)",
        objdump="std 0, 16(1)",
        kind=InstructionKind.OTHER,
        read_families=("r0", "r1"),
        mem_base="r1",
        mem_disp=16,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
    ),
    CorpusRow(
        label="ppc64le_stdu_update",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xB50,
        raw_hex="91ff21f8",
        nyxstone="stdu 1, -112(1)",
        objdump="stdu 1, -112(1)",
        kind=InstructionKind.OTHER,
        read_families=("r1",),
        write_families=("r1",),
        mem_base="r1",
        mem_disp=-112,
        mem_width=8,
        mem_dir=MemoryDirection.WRITE,
        mem_wb=WritebackMode.PRE,
        mem_wb_offset=-112,
    ),
    CorpusRow(
        label="ppc64le_call_direct",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xB64,
        raw_hex="bdffff4b",
        nyxstone="bl .-68",
        objdump="bl 0xb20 <0000001e.plt_call.__gmon_start__>",
        kind=InstructionKind.CALL,
        implicit_writes=("lr",),
        target=0xB20,
        immediates=(-68,),
    ),
    CorpusRow(
        label="ppc64le_call_indirect",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xD64,
        raw_hex="2104804e",
        nyxstone="bctrl",
        objdump="bctrl",
        kind=InstructionKind.INDIRECT_CALL,
        implicit_reads=("ctr",),
        implicit_writes=("lr",),
    ),
    CorpusRow(
        label="ppc64le_ret",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xB78,
        raw_hex="2000804e",
        nyxstone="blr",
        objdump="blr",
        kind=InstructionKind.RETURN,
        implicit_reads=("lr",),
    ),
    CorpusRow(
        label="ppc64le_jump",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xE68,
        raw_hex="20ffff4b",
        nyxstone="b .-224",
        objdump="b 0xd88 <register_tm_clones+0x8>",
        kind=InstructionKind.JUMP,
        target=0xD88,
        immediates=(-224,),
    ),
    CorpusRow(
        label="ppc64le_cond_bt",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xB60,
        raw_hex="0c00fe41",
        nyxstone="bt+ 30, .+12",
        objdump="bt+ 30, 0xb6c <_init+0x2c>",
        kind=InstructionKind.COND_BRANCH,
        read_families=("cr",),
        target=0xB6C,
        immediates=(12,),
    ),
    CorpusRow(
        label="ppc64le_mflr",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xB48,
        raw_hex="a602087c",
        nyxstone="mflr 0",
        objdump="mflr 0",
        kind=InstructionKind.OTHER,
        write_families=("r0",),
        implicit_reads=("lr",),
    ),
    CorpusRow(
        label="ppc64le_stack_add",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/binary__bin01_libc_call_sizes.so",
        address=0xB6C,
        raw_hex="70002138",
        nyxstone="addi 1, 1, 112",
        objdump="addi 1, 1, 112",
        kind=InstructionKind.OTHER,
        read_families=("r1",),
        write_families=("r1",),
        immediates=(112,),
    ),
    CorpusRow(
        label="ppc64le_trap",
        arch="ppc64le",
        triple="ppc64le-unknown-linux-gnu",
        build="gcc/linux-ppc64le-gnu/plain-O2/c__cwe369_divide_by_zero.so",
        address=0xBC0,
        raw_hex="0800e07f",
        nyxstone="trap",
        objdump="trap",
        kind=InstructionKind.TRAP,
    ),
)

ALL_CORPUS_ROWS: tuple[CorpusRow, ...] = (
    X86_64_ROWS + I386_ROWS + AARCH64_ROWS + ARM32_ROWS + RISCV64_ROWS + MIPS64_ROWS + PPC64LE_ROWS
)


def _assert_corpus_row(row: CorpusRow) -> None:
    raw = bytes.fromhex(row.raw_hex)
    ins = parse_instruction(
        row.nyxstone,
        arch=row.arch,
        address=row.address,
        size=len(raw),
        raw_bytes=raw,
        mode=row.mode,
    )
    check_corpus_row(row, ins)


def check_corpus_row(row: CorpusRow, ins: Instruction) -> None:
    """Compare a decoded record with the row's hand-checked fields."""
    raw = bytes.fromhex(row.raw_hex)
    assert ins.parsed is True, f"{row.label}: unexpected not_parsed ({ins.not_parsed_detail})"
    assert ins.address == row.address
    assert ins.size == len(raw)
    assert ins.bytes == raw
    assert ins.kind == row.kind
    assert ins.noreturn is None
    assert ins.not_parsed_reason is None

    read_fams = {r.family for r in ins.regs_read}
    write_fams = {r.family for r in ins.regs_written}
    imp_read_fams = {r.family for r in ins.regs_read if r.implicit}
    imp_write_fams = {r.family for r in ins.regs_written if r.implicit}

    for fam in row.read_families:
        assert fam in read_fams, f"{row.label}: expected {fam} in regs_read {read_fams}"
    for fam in row.write_families:
        assert fam in write_fams, f"{row.label}: expected {fam} in regs_written {write_fams}"
    for fam in row.implicit_reads:
        assert fam in imp_read_fams, (
            f"{row.label}: expected implicit read {fam}, got {imp_read_fams}"
        )
    for fam in row.implicit_writes:
        assert fam in imp_write_fams, (
            f"{row.label}: expected implicit write {fam}, got {imp_write_fams}"
        )

    if row.mem_dir is not None:
        assert ins.memory, f"{row.label}: expected memory access"
        mem = ins.memory[0]
        assert (mem.base.family if mem.base else None) == row.mem_base
        assert (mem.index.family if mem.index else None) == row.mem_index
        assert mem.scale == row.mem_scale
        assert mem.displacement == row.mem_disp
        assert mem.width == row.mem_width
        assert mem.direction == row.mem_dir
        assert mem.segment == row.mem_segment
        assert mem.writeback == row.mem_wb
        assert mem.writeback_offset == row.mem_wb_offset
        assert mem.pc_relative_address == row.mem_pcrel
    else:
        assert ins.memory == (), f"{row.label}: unexpected memory access {ins.memory}"

    if row.addr_base is not None:
        assert ins.address_operand is not None
        assert ins.address_operand.base is not None
        assert ins.address_operand.base.family == row.addr_base
        assert ins.address_operand.displacement == row.addr_disp
        assert ins.address_operand.width is None
        assert ins.address_operand.pc_relative_address == row.addr_pcrel
    else:
        assert ins.address_operand is None

    assert ins.target == row.target
    assert ins.pc_relative_target == row.pc_relative_target
    if row.immediates:
        assert tuple(im.value for im in ins.immediates) == row.immediates
    assert ins.extras.has_delay_slot is row.has_delay_slot
    assert ins.extras.condition == row.condition
    if row.mode is not None:
        assert ins.extras.isa_mode == row.mode


@pytest.mark.parametrize("row", ALL_CORPUS_ROWS, ids=lambda r: r.label)
def test_corpus_rows_parse_without_disassembler(row: CorpusRow) -> None:
    _assert_corpus_row(row)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("row", ALL_CORPUS_ROWS, ids=lambda r: r.label)
def test_nyxstone_still_matches_recorded_corpus_rows(row: CorpusRow) -> None:
    """Guard against nyxstone/LLVM syntax drift across upgrades."""
    raw = bytes.fromhex(row.raw_hex)
    decoded = decode_function_bytes(
        raw,
        address=row.address,
        arch_target=row.triple,
        mode=row.mode, source="text")
    assert len(decoded) == 1
    ins = decoded[0]
    rendered = f"{ins.mnemonic} {ins.operand_text}".strip()
    assert rendered == row.nyxstone
    assert ins.parsed is True
    assert ins.kind == row.kind


def test_arm32_it_block_propagation() -> None:
    """IT blocks propagate the Then/Else condition onto each guarded instruction."""
    # From gcc/linux-armhf-gnu/plain-O2/binary__bin03_integer_sizes.so (0x5f6..0x5f8)
    # followed by an ite eq pair and an unguarded instruction.
    seq = [
        ("it hs", 0x5F6, 2, bytes.fromhex("28bf"), "thumb"),
        ("movhs r5, #0", 0x5F8, 2, bytes.fromhex("0025"), "thumb"),
        ("ite eq", 0x5FA, 2, bytes.fromhex("0cbf"), "thumb"),
        ("moveq r0, #1", 0x5FC, 2, bytes.fromhex("0120"), "thumb"),
        ("movne r0, #0", 0x5FE, 2, bytes.fromhex("0020"), "thumb"),
        ("add r0, r1", 0x600, 2, bytes.fromhex("0844"), "thumb"),
    ]
    parsed = parse_instructions(seq, arch="arm32", mode="thumb")
    assert len(parsed) == 6
    assert all(p.parsed for p in parsed)

    # The it instruction itself is not guarded and reads no flags; its base
    # condition stays in the operand text.
    assert parsed[0].extras.it_mask == "t"
    assert parsed[0].extras.condition is None
    assert parsed[0].operand_text == "hs"
    assert parsed[0].regs_read == ()
    assert parsed[1].extras.condition == "hs"
    assert parsed[1].extras.in_it_block is True

    assert parsed[2].extras.it_mask == "te"
    assert parsed[2].extras.condition is None
    assert parsed[3].extras.condition == "eq"
    assert parsed[3].extras.in_it_block is True
    assert parsed[4].extras.condition == "ne"
    assert parsed[4].extras.in_it_block is True

    # Guard ends after the IT block's 2 instructions
    assert parsed[5].extras.condition is None
    assert parsed[5].extras.in_it_block is False


def test_mips32_big_and_little_endian_and_jal() -> None:
    """MIPS32 uses 32-bit registers and marks delay slots on jal/j/beq/jr."""
    ins_addiu = parse_instruction(
        "addiu $sp, $sp, -32", arch="mips", address=0x1000, size=4
    )
    assert ins_addiu.parsed
    assert ins_addiu.arch == "mips32"
    assert ins_addiu.regs_written[0].family == "sp"
    assert ins_addiu.regs_written[0].width == 32

    ins_jal = parse_instruction("jal 4160", arch="mipsel", address=0x100C, size=4)
    assert ins_jal.parsed
    assert ins_jal.kind == InstructionKind.CALL
    assert ins_jal.target == 0x1040
    assert ins_jal.extras.has_delay_slot is True
    assert any(r.family == "ra" and r.implicit for r in ins_jal.regs_written)

    ins_jr_t9 = parse_instruction("jr $25", arch="mips", address=0x1020, size=4)
    assert ins_jr_t9.parsed
    assert ins_jr_t9.kind == InstructionKind.INDIRECT_JUMP
    assert ins_jr_t9.extras.has_delay_slot is True


def test_register_families_and_subregister_aliasing() -> None:
    """Sub-registers map to their architectural parent family and width."""
    x64_ah = parse_instruction("mov ah, byte ptr [rbx + 4]", arch="x86_64", address=0x100, size=3)
    assert x64_ah.parsed
    w = x64_ah.regs_written[0]
    assert (w.name, w.family, w.width, w.high_byte) == ("ah", "rax", 8, True)

    x64_eax = parse_instruction("mov eax, 1", arch="x86_64", address=0x100, size=5)
    assert (x64_eax.regs_written[0].family, x64_eax.regs_written[0].width) == ("rax", 32)

    x32_al = parse_instruction("mov al, 1", arch="i386", address=0x100, size=2)
    assert (x32_al.regs_written[0].family, x32_al.regs_written[0].width) == ("eax", 8)

    arm64_w = parse_instruction("mov w0, w1", arch="aarch64", address=0x100, size=4)
    assert (arm64_w.regs_written[0].family, arm64_w.regs_written[0].width) == ("x0", 32)
    assert (arm64_w.regs_read[0].family, arm64_w.regs_read[0].width) == ("x1", 32)

    rv_a0 = parse_instruction("mv a0, s0", arch="riscv64", address=0x100, size=2)
    assert (rv_a0.regs_written[0].family, rv_a0.regs_read[0].family) == ("x10", "x8")


def test_not_parsed_contract_and_no_partial_model() -> None:
    """Unknown mnemonics, bad operands, and unknown arches yield clean not_parsed records."""
    assert UNSUPPORTED_INSTRUCTION_REASON == NotAssessedReason.UNSUPPORTED_INSTRUCTION.value

    for asm, arch in [
        ("totally_unknown_op rax, rbx", "x86_64"),
        ("mov rax, [unbalanced", "x86_64"),
        ("bogus_arm_op r0, r1", "arm32"),
        ("ldr x0, [x1", "aarch64"),
        ("unknown_rv a0, a1", "riscv64"),
        ("bad_mips $2, $3", "mips64"),
        ("bad_ppc 3, 4", "ppc64le"),
        ("mov r0, r1", "s390x"),
    ]:
        ins = parse_instruction(asm, arch=arch, address=0x2000, size=4, raw_bytes=b"\x00\x00\x00\x00")
        assert ins.parsed is False
        assert ins.not_parsed_reason == UNSUPPORTED_INSTRUCTION_REASON
        assert ins.not_parsed_detail
        assert ins.kind == InstructionKind.OTHER
        assert ins.regs_read == ()
        assert ins.regs_written == ()
        assert ins.memory == ()
        assert ins.immediates == ()
        assert ins.target is None
        assert ins.pc_relative_target is None
        assert ins.address_operand is None

    # Constructing a not-parsed record with a partial model is forbidden.
    with pytest.raises(ValueError, match="partial model"):
        Instruction(
            address=0x1000,
            size=4,
            bytes=b"\x00\x00\x00\x00",
            mnemonic="bad",
            operand_text="rax",
            arch="x86_64",
            parsed=False,
            regs_read=(RegisterUse("rax", "rax", 64),),
        )


def test_normalize_arch_and_parse_memory_operand() -> None:
    assert normalize_arch("x86_64-apple-macosx") == "x86_64"
    assert normalize_arch("i686-unknown-linux-gnu") == "i386"
    assert normalize_arch("arm64e-apple-darwin") == "aarch64"
    assert normalize_arch("thumbv7-unknown-linux-android") == "arm32"
    assert normalize_arch("riscv64-unknown-linux-gnu") == "riscv64"
    assert normalize_arch("mips64el-unknown-linux-gnu") == "mips64"
    assert normalize_arch("mips-unknown-linux-gnu") == "mips32"
    assert normalize_arch("powerpc64le-unknown-linux-gnu") == "ppc64le"
    assert normalize_arch("s390x-unknown-linux-gnu") == "s390x"
    assert normalize_arch("systemz-unknown-linux-gnu") == "s390x"

    assert parse_memory_operand("x86_64", "qword ptr [rax + rcx*8 - 16]") == ("rax", "rcx", 8, -16)
    assert parse_memory_operand("aarch64", "[sp, #-16]!") == ("sp", None, 1, -16)
    assert parse_memory_operand("riscv64", "24(sp)") == ("x2", None, 1, 24)
    assert parse_memory_operand("mips64", "-32616($gp)") == ("gp", None, 1, -32616)
    assert parse_memory_operand("ppc64le", "-112(1)") == ("r1", None, 1, -112)
    assert parse_memory_operand("s390x", "240(%r3)") == ("r3", None, 1, 240)


# ---------------------------------------------------------------------------
# Negative controls: data inside code sections must not become confident code
# ---------------------------------------------------------------------------


class _FakeSection:
    def __init__(self, va: int, size: int) -> None:
        self.virtual_address = va
        self.size = size


class _FakeSymbol:
    def __init__(self, name: str, value: int, shndx: int = 1) -> None:
        self.name = name
        self.value = value
        self.shndx = shndx


class _FakeArm32Binary:
    """Minimal stand-in for an ARM32 ELF with ``$t`` and ``$d`` mapping symbols."""

    def __init__(self, base_va: int, payload: bytes, symbols: list[_FakeSymbol]) -> None:
        self._base_va = base_va
        self._payload = payload
        self.sections = [_FakeSection(0, 0), _FakeSection(base_va, len(payload))]
        self.symtab_symbols = symbols

    def get_content_from_virtual_address(self, va: int, size: int) -> bytes:
        off = va - self._base_va
        if off < 0 or off >= len(self._payload):
            return b""
        return self._payload[off : off + size]


@pytest.mark.needs_disassembler
def test_negative_control_arm32_inline_jump_table_excluded_by_mapping_symbols() -> None:
    """An ARM32 ``$d`` inline tbb jump table is skipped rather than decoded as code.

    Bytes taken from ``good_switch_slots`` at 0x15f8..0x1608 in
    ``ndk/android-armv7/plain-O2/binary__bin07_compiler_idioms.so``:
      0x15f8: tbb [pc, r0]        (df e8 00 f0)  [$t]
      0x15fc: .word 0x0a080e04    (04 0e 08 0a)  [$d inline jump table]
      0x1600: .word 0x00121006    (06 10 12 00)  [$d inline jump table]
      0x1604: str r1, [sp]        (00 91)        [$t]
      0x1606: b #24               (0c e0)        [$t]
    """
    payload = bytes.fromhex("dfe800f0" + "040e080a" + "06101200" + "0091" + "0ce0")
    fake = _FakeArm32Binary(
        0x15F8,
        payload,
        [
            _FakeSymbol("$t.0", 0x15F8),
            _FakeSymbol("$d.1", 0x15FC),
            _FakeSymbol("$t.2", 0x1604),
        ],
    )
    insns = decode_binary_function(
        fake,
        address=0x15F8,
        size=len(payload),
        arch_target="arm-unknown-linux-android",
        raw_address=0x15F9,  # Thumb symbol parity
    )
    addrs = [i.address for i in insns]
    assert addrs == [0x15F8, 0x1604, 0x1606]
    # None of the $d jump-table addresses (0x15fc..0x1603) enter the stream.
    assert all(not (0x15FC <= a < 0x1604) for a in addrs)
    assert insns[0].kind == InstructionKind.INDIRECT_JUMP
    assert insns[1].memory[0].direction == MemoryDirection.WRITE
    assert insns[2].kind == InstructionKind.JUMP


@pytest.mark.needs_disassembler
def test_negative_control_arm32_literal_pool_excluded() -> None:
    """An ARM32 ``$d`` literal pool word at the end of a function is excluded.

    Constructed with a real Thumb ``ldr r3, [pc, #0]; bx lr`` followed by a
    4-byte ``$d`` literal pool word ``0xdeadbeef``.
    """
    # 0x4b00 = ldr r3, [pc, #0]; 0x4770 = bx lr; 0xefbeadde = literal pool data
    payload = bytes.fromhex("004b7047efbeadde")
    fake = _FakeArm32Binary(
        0x1000,
        payload,
        [_FakeSymbol("$t.0", 0x1000), _FakeSymbol("$d.1", 0x1004)],
    )
    insns = decode_binary_function(
        fake,
        address=0x1000,
        size=len(payload),
        arch_target="arm-unknown-linux-gnu",
        raw_address=0x1001,
    )
    assert [i.address for i in insns] == [0x1000, 0x1002]
    assert insns[0].pc_relative_target == 0x1004
    assert insns[1].kind == InstructionKind.RETURN


@pytest.mark.needs_disassembler
def test_negative_control_undecodable_data_in_code_is_not_parsed() -> None:
    """Data bytes in code that fail to decode become ``not parsed`` records.

    1. x86-64: ``ret`` followed by 0x06 0x07 0x37 0x60 (invalid opcodes in 64-bit mode).
    2. PPC64LE: ``blr`` followed by data and then more code, as after an
       inline jump table. A trailing ELFv2 traceback table after the final
       ``blr`` (``00000000 00000001 80000000`` from ``bad_memcpy_large_const``)
       is left out instead.
    """
    x64_insns = decode_function_bytes(
        bytes.fromhex("c306073760"),
        address=0x1000,
        arch_target="x86_64-unknown-linux-gnu", source="text")
    assert len(x64_insns) == 2
    assert x64_insns[0].parsed is True
    assert x64_insns[0].kind == InstructionKind.RETURN
    assert x64_insns[1].parsed is False
    assert x64_insns[1].not_parsed_reason == UNSUPPORTED_INSTRUCTION_REASON
    assert x64_insns[1].address == 0x1001

    # blr; two jump-table words (0x84, 0xb4); blr.
    ppc_data = decode_function_bytes(
        bytes.fromhex("2000804e" "84000000" "b4000000" "2000804e"),
        address=0xED0,
        arch_target="ppc64le-unknown-linux-gnu", source="text")
    assert [(i.address, i.size, i.parsed) for i in ppc_data] == [
        (0xED0, 4, True),
        (0xED4, 8, False),
        (0xEDC, 4, True),
    ]
    assert ppc_data[1].not_parsed_reason == UNSUPPORTED_INSTRUCTION_REASON

    ppc_bytes = bytes.fromhex("2000804e000000000000000180000000")
    for stop in (False, True):
        ppc_trimmed = decode_function_bytes(
            ppc_bytes,
            address=0xED0,
            arch_target="ppc64le-unknown-linux-gnu",
            stop_at_undecodable=stop, source="text")
        assert len(ppc_trimmed) == 1
        assert ppc_trimmed[0].kind == InstructionKind.RETURN


def test_instruction_to_dict_json_serializable() -> None:
    """``Instruction.to_dict()`` returns plain JSON-serializable values."""
    import json

    ins = parse_instruction(
        "mov rax, qword ptr [rip + 12229]",
        arch="x86_64",
        address=0x1004,
        size=7,
        raw_bytes=bytes.fromhex("488b05c52f0000"),
    )
    payload: dict[str, Any] = ins.to_dict()
    encoded = json.dumps(payload)
    assert '"pc_relative_target": "0x3fd0"' in encoded
    assert '"parsed": true' in encoded

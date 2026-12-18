"""Table-driven tests for the AArch64 and ARM32 operand model.

Each row records the instruction bytes (assembled with ``llvm-mc`` 18 for
``-triple=aarch64``, ``-triple=armv7`` or ``-triple=thumbv7``), the text
nyxstone prints for them, and the expected model written by hand from the
Arm Architecture Reference Manual. The parser tests feed the recorded text
to the pure-text entry points and need no disassembler; a separate test
marked ``needs_disassembler`` checks that nyxstone still prints that text.
"""

from __future__ import annotations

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

ADDR = 0x1000
R = MemoryDirection.READ
W = MemoryDirection.WRITE
P = MemoryDirection.PREFETCH
NONE = WritebackMode.NONE
PRE = WritebackMode.PRE
POST = WritebackMode.POST
K = InstructionKind


@dataclass(frozen=True)
class Mem:
    """Expected fields of one memory access."""

    base: str | None
    disp: int = 0
    width: int | None = None
    direction: MemoryDirection = R
    index: str | None = None
    scale: int = 1
    wb: WritebackMode = NONE
    wb_offset: int | None = None
    offset_register: str | None = None
    offset_subtract: bool = False
    shift_op: str | None = None
    signed: bool = False
    tag_only: bool = False
    pcrel: int | None = None


@dataclass(frozen=True)
class Row:
    """One instruction and its expected model."""

    label: str
    arch: str
    raw_hex: str | None
    text: str
    reads: tuple[str, ...] = ()
    writes: tuple[str, ...] = ()
    mode: str | None = None
    kind: InstructionKind = K.OTHER
    mem: tuple[Mem, ...] = ()
    conditional: bool = False
    # Written families whose write zeroes the rest of the register; every
    # other write must leave zero_extends False.
    zero_extended: tuple[str, ...] = ()
    pc_value: int | None = None
    pc_relative_target: int | None = None
    target: int | None = None
    condition: str | None = None
    # Optional fields: None leaves the record's value unchecked.
    # The values of ``Instruction.immediates``, in order.
    imms: tuple[int, ...] | None = None
    # Every register use as ``name:width``, ``*`` after the name for an
    # implicit one, sorted; ``reads`` and ``writes`` give the families.
    read_regs: tuple[str, ...] | None = None
    write_regs: tuple[str, ...] | None = None
    # Families of the implicit register uses.
    implicit_reads: tuple[str, ...] | None = None
    implicit_writes: tuple[str, ...] | None = None
    # ``ArchExtras.operand_shift`` as ``(op, amount)``; ``()`` expects none.
    operand_shift: tuple = None  # type: ignore[assignment]


def a64(label: str, raw_hex: str | None, text: str, **kw) -> Row:
    return Row(label=label, arch="aarch64", raw_hex=raw_hex, text=text, **kw)


def arm(label: str, raw_hex: str | None, text: str, **kw) -> Row:
    return Row(label=label, arch="arm32", raw_hex=raw_hex, text=text, mode="arm", **kw)


def thumb(label: str, raw_hex: str | None, text: str, **kw) -> Row:
    return Row(label=label, arch="arm32", raw_hex=raw_hex, text=text, mode="thumb", **kw)


AARCH64_ROWS: tuple[Row, ...] = (
    # Partial vector writes keep the rest of Vd, so they read it.
    a64(
        "ins_gpr_lane",
        "201c0c4e",
        "mov v0.s[1], w1",
        reads=("v0", "x1"),
        writes=("v0",),
        read_regs=("v0.s[1]:32", "w1:32"),
        write_regs=("v0.s[1]:32",),
        imms=(),
    ),
    a64(
        "ins_elem_lane",
        "012c056e",
        "mov v1.b[2], v0.b[5]",
        reads=("v0", "v1"),
        writes=("v1",),
        read_regs=("v0.b[5]:8", "v1.b[2]:8"),
        write_regs=("v1.b[2]:8",),
        imms=(),
    ),
    a64(
        "fmov_upper_d",
        "2000af9e",
        "fmov v0.d[1], x1",
        reads=("v0", "x1"),
        writes=("v0",),
        read_regs=("v0.d[1]:64", "x1:64"),
        write_regs=("v0.d[1]:64",),
        imms=(),
    ),
    a64(
        "xtn2",
        "2028214e",
        "xtn2 v0.16b, v1.8h",
        reads=("v0", "v1"),
        writes=("v0",),
        read_regs=("v0.16b:128", "v1.8h:128"),
        write_regs=("v0.16b:128",),
        imms=(),
    ),
    a64(
        "sqxtn2",
        "2048214e",
        "sqxtn2 v0.16b, v1.8h",
        reads=("v0", "v1"),
        writes=("v0", "fpsr"),
        read_regs=("v0.16b:128", "v1.8h:128"),
        write_regs=("fpsr*:64", "v0.16b:128"),
        imms=(),
    ),
    a64(
        "uqxtn2",
        "2048216e",
        "uqxtn2 v0.16b, v1.8h",
        reads=("v0", "v1"),
        writes=("v0", "fpsr"),
        read_regs=("v0.16b:128", "v1.8h:128"),
        write_regs=("fpsr*:64", "v0.16b:128"),
        imms=(),
    ),
    a64(
        "rshrn2",
        "208c0d4f",
        "rshrn2 v0.16b, v1.8h, #3",
        reads=("v0", "v1"),
        writes=("v0",),
        read_regs=("v0.16b:128", "v1.8h:128"),
        write_regs=("v0.16b:128",),
        imms=(3,),
    ),
    a64(
        "fcvtxn2",
        "2068616e",
        "fcvtxn2 v0.4s, v1.2d",
        reads=("v0", "v1", "fpcr"),
        writes=("v0", "fpsr"),
        read_regs=("fpcr*:64", "v0.4s:128", "v1.2d:128"),
        write_regs=("fpsr*:64", "v0.4s:128"),
        imms=(),
    ),
    a64(
        "addhn2",
        "2040224e",
        "addhn2 v0.16b, v1.8h, v2.8h",
        reads=("v0", "v1", "v2"),
        writes=("v0",),
        read_regs=("v0.16b:128", "v1.8h:128", "v2.8h:128"),
        write_regs=("v0.16b:128",),
        imms=(),
    ),
    a64(
        "subhn2",
        "2060224e",
        "subhn2 v0.16b, v1.8h, v2.8h",
        reads=("v0", "v1", "v2"),
        writes=("v0",),
        read_regs=("v0.16b:128", "v1.8h:128", "v2.8h:128"),
        write_regs=("v0.16b:128",),
        imms=(),
    ),
    # Bitfield moves insert into Rd.
    a64(
        "bfm_as_bfxil",
        "201043b3",
        "bfxil x0, x1, #3, #2",
        reads=("x0", "x1"),
        writes=("x0",),
        read_regs=("x0:64", "x1:64"),
        write_regs=("x0:64",),
        imms=(3, 2),
    ),
    a64(
        "bfi_w",
        "200c1d33",
        "bfi w0, w1, #3, #4",
        reads=("x0", "x1"),
        writes=("x0",),
        zero_extended=("x0",),
        read_regs=("w0:32", "w1:32"),
        write_regs=("w0:32",),
        imms=(3, 4),
    ),
    a64(
        "bfc_w",
        "e00f1d33",
        "bfc w0, #3, #4",
        reads=("x0",),
        writes=("x0",),
        zero_extended=("x0",),
        read_regs=("w0:32",),
        write_regs=("w0:32",),
        imms=(3, 4),
    ),
    # Prefetch names an address but touches no bytes.
    a64(
        "prfm_imm",
        "000480f9",
        "prfm pldl1keep, [x0, #8]",
        reads=("x0",),
        mem=(Mem("x0", disp=8, direction=P),),
        read_regs=("x0:64",),
        write_regs=(),
        imms=(0,),
    ),
    a64(
        "prfum",
        "001080f8",
        "prfum pldl1keep, [x0, #1]",
        reads=("x0",),
        mem=(Mem("x0", disp=1, direction=P),),
        read_regs=("x0:64",),
        write_regs=(),
        imms=(0,),
    ),
    a64(
        "prfm_literal",
        "000200d8",
        "prfm pldl1keep, #64",
        reads=("pc",),
        mem=(Mem("pc", disp=64, direction=P, pcrel=ADDR + 64),),
        pc_relative_target=ADDR + 64,
        read_regs=("pc*:64",),
        write_regs=(),
        imms=(0,),
    ),
    # Load-and-replicate reads one structure: N elements.
    a64(
        "ld1r",
        "00c8404d",
        "ld1r { v0.4s }, [x0]",
        reads=("x0",),
        writes=("v0",),
        mem=(Mem("x0", width=4),),
        read_regs=("x0:64",),
        write_regs=("v0.4s:128",),
        imms=(),
    ),
    a64(
        "ld2r",
        "00c8604d",
        "ld2r { v0.4s, v1.4s }, [x0]",
        reads=("x0",),
        writes=("v0", "v1"),
        mem=(Mem("x0", width=8),),
        read_regs=("x0:64",),
        write_regs=("v0.4s:128", "v1.4s:128"),
        imms=(),
    ),
    a64(
        "ld3r_post_imm",
        "00e0df0d",
        "ld3r { v0.8b, v1.8b, v2.8b }, [x0], #3",
        reads=("x0",),
        writes=("v0", "v1", "v2", "x0"),
        mem=(Mem("x0", width=3, wb=POST, wb_offset=3),),
        zero_extended=("v0", "v1", "v2"),
        read_regs=("x0:64",),
        write_regs=("v0.8b:64", "v1.8b:64", "v2.8b:64", "x0:64"),
        imms=(),
    ),
    a64(
        "ld4r_post_reg",
        "00ece24d",
        "ld4r { v0.2d, v1.2d, v2.2d, v3.2d }, [x0], x2",
        reads=("x0", "x2"),
        writes=("v0", "v1", "v2", "v3", "x0"),
        mem=(Mem("x0", width=32, wb=POST, offset_register="x2"),),
        read_regs=("x0:64", "x2:64"),
        write_regs=("v0.2d:128", "v1.2d:128", "v2.2d:128", "v3.2d:128", "x0:64"),
        imms=(),
    ),
    a64(
        "ld1_lane",
        "0090400d",
        "ld1 { v0.s }[1], [x0]",
        reads=("v0", "x0"),
        writes=("v0",),
        mem=(Mem("x0", width=4),),
        read_regs=("v0.s:32", "x0:64"),
        write_regs=("v0.s:32",),
        imms=(),
    ),
    a64(
        "st1_post_reg",
        "0078824c",
        "st1 { v0.4s }, [x0], x2",
        reads=("v0", "x0", "x2"),
        writes=("x0",),
        mem=(Mem("x0", width=16, direction=W, wb=POST, offset_register="x2"),),
        read_regs=("v0.4s:128", "x0:64", "x2:64"),
        write_regs=("x0:64",),
        imms=(),
    ),
    # RCpc loads.
    a64(
        "ldapr",
        "20c0bff8",
        "ldapr x0, [x1]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", width=8),),
        read_regs=("x1:64",),
        write_regs=("x0:64",),
        imms=(),
    ),
    a64(
        "ldaprb",
        "20c0bf38",
        "ldaprb w0, [x1]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", width=1),),
        zero_extended=("x0",),
        read_regs=("x1:64",),
        write_regs=("w0:32",),
        imms=(),
    ),
    a64(
        "ldaprh",
        "20c0bf78",
        "ldaprh w0, [x1]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", width=2),),
        zero_extended=("x0",),
        read_regs=("x1:64",),
        write_regs=("w0:32",),
        imms=(),
    ),
    a64(
        "ldapur",
        "20805fd9",
        "ldapur x0, [x1, #-8]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", disp=-8, width=8),),
        read_regs=("x1:64",),
        write_regs=("x0:64",),
        imms=(),
    ),
    a64(
        "ldapursb",
        "20108019",
        "ldapursb x0, [x1, #1]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", disp=1, width=1, signed=True),),
        read_regs=("x1:64",),
        write_regs=("x0:64",),
        imms=(),
    ),
    a64(
        "ldapursw",
        "20408099",
        "ldapursw x0, [x1, #4]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", disp=4, width=4, signed=True),),
        read_regs=("x1:64",),
        write_regs=("x0:64",),
        imms=(),
    ),
    # Pointer-authenticated loads.
    a64(
        "ldraa",
        "201420f8",
        "ldraa x0, [x1, #8]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", disp=8, width=8),),
        read_regs=("x1:64",),
        write_regs=("x0:64",),
        imms=(),
    ),
    a64(
        "ldrab_pre",
        "20fcfff8",
        "ldrab x0, [x1, #-8]!",
        reads=("x1",),
        writes=("x0", "x1"),
        mem=(Mem("x1", disp=-8, width=8, wb=PRE, wb_offset=-8),),
        read_regs=("x1:64",),
        write_regs=("x0:64", "x1:64"),
        imms=(),
    ),
    # Branches.
    a64(
        "bc_eq",
        "50000054",
        "bc.eq #8",
        reads=("flags",),
        kind=K.COND_BRANCH,
        target=ADDR + 8,
        condition="eq",
        read_regs=("nzcv*:0",),
        write_regs=(),
        imms=(8,),
    ),
    a64(
        "b_al",
        "4e000054",
        "b.al #8",
        kind=K.COND_BRANCH,
        target=ADDR + 8,
        condition="al",
        read_regs=(),
        write_regs=(),
        imms=(8,),
    ),
    # Cache, TLB and system instructions.
    a64(
        "dc_zva",
        "20740bd5",
        "dc zva, x0",
        reads=("x0",),
        mem=(Mem("x0", width=None, direction=W),),
        read_regs=("x0:64",),
        write_regs=(),
        imms=(),
    ),
    a64(
        "dc_civac",
        "207e0bd5",
        "dc civac, x0",
        reads=("x0",),
        read_regs=("x0:64",),
        write_regs=(),
        imms=(),
    ),
    a64(
        "ic_ivau",
        "20750bd5",
        "ic ivau, x0",
        reads=("x0",),
        read_regs=("x0:64",),
        write_regs=(),
        imms=(),
    ),
    a64(
        "ic_iallu",
        "1f7508d5",
        "ic iallu",
        read_regs=(),
        write_regs=(),
        imms=(),
    ),
    a64(
        "tlbi_reg",
        "208708d5",
        "tlbi vae1, x0",
        reads=("x0",),
        read_regs=("x0:64",),
        write_regs=(),
        imms=(),
    ),
    a64(
        "tlbi_noreg",
        "1f8308d5",
        "tlbi vmalle1is",
        read_regs=(),
        write_regs=(),
        imms=(),
    ),
    a64(
        "sys",
        "00f20bd5",
        "sys #3, c15, c2, #0, x0",
        reads=("x0",),
        read_regs=("x0:64",),
        write_regs=(),
        imms=(3, 0),
    ),
    a64(
        "sysl",
        "00f22bd5",
        "sysl x0, #3, c15, c2, #0",
        writes=("x0",),
        read_regs=(),
        write_regs=("x0:64",),
        imms=(3, 0),
    ),
    # SIMD arithmetic that was not parsed before.
    a64(
        "sdot",
        "2094824e",
        "sdot v0.4s, v1.16b, v2.16b",
        reads=("v0", "v1", "v2"),
        writes=("v0",),
        read_regs=("v0.4s:128", "v1.16b:128", "v2.16b:128"),
        write_regs=("v0.4s:128",),
        imms=(),
    ),
    a64(
        "udot_indexed",
        "20e0a26f",
        "udot v0.4s, v1.16b, v2.4b[1]",
        reads=("v0", "v1", "v2"),
        writes=("v0",),
        read_regs=("v0.4s:128", "v1.16b:128", "v2.4b[1]:32"),
        write_regs=("v0.4s:128",),
        imms=(),
    ),
    a64(
        "umaxp",
        "20a4a26e",
        "umaxp v0.4s, v1.4s, v2.4s",
        reads=("v1", "v2"),
        writes=("v0",),
        read_regs=("v1.4s:128", "v2.4s:128"),
        write_regs=("v0.4s:128",),
        imms=(),
    ),
    a64(
        "sminp",
        "20aca24e",
        "sminp v0.4s, v1.4s, v2.4s",
        reads=("v1", "v2"),
        writes=("v0",),
        read_regs=("v1.4s:128", "v2.4s:128"),
        write_regs=("v0.4s:128",),
        imms=(),
    ),
    a64(
        "uaddw",
        "2010222e",
        "uaddw v0.8h, v1.8h, v2.8b",
        reads=("v1", "v2"),
        writes=("v0",),
        read_regs=("v1.8h:128", "v2.8b:64"),
        write_regs=("v0.8h:128",),
        imms=(),
    ),
    a64(
        "saddw2",
        "2010224e",
        "saddw2 v0.8h, v1.8h, v2.16b",
        reads=("v1", "v2"),
        writes=("v0",),
        read_regs=("v1.8h:128", "v2.16b:128"),
        write_regs=("v0.8h:128",),
        imms=(),
    ),
    a64(
        "usubw",
        "2030222e",
        "usubw v0.8h, v1.8h, v2.8b",
        reads=("v1", "v2"),
        writes=("v0",),
        read_regs=("v1.8h:128", "v2.8b:64"),
        write_regs=("v0.8h:128",),
        imms=(),
    ),
    a64(
        "ssubw2",
        "2030224e",
        "ssubw2 v0.8h, v1.8h, v2.16b",
        reads=("v1", "v2"),
        writes=("v0",),
        read_regs=("v1.8h:128", "v2.16b:128"),
        write_regs=("v0.8h:128",),
        imms=(),
    ),
    # Memory tagging.
    a64(
        "stg",
        "201820d9",
        "stg x0, [x1, #16]",
        reads=("x0", "x1"),
        mem=(Mem("x1", disp=16, width=16, direction=W, tag_only=True),),
        read_regs=("x0:64", "x1:64"),
        write_regs=(),
        imms=(),
    ),
    a64(
        "st2g_pre",
        "202ca0d9",
        "st2g x0, [x1, #32]!",
        reads=("x0", "x1"),
        writes=("x1",),
        mem=(Mem("x1", disp=32, width=32, direction=W, wb=PRE, wb_offset=32, tag_only=True),),
        read_regs=("x0:64", "x1:64"),
        write_regs=("x1:64",),
        imms=(),
    ),
    a64(
        "stzg_post",
        "201460d9",
        "stzg x0, [x1], #16",
        reads=("x0", "x1"),
        writes=("x1",),
        mem=(Mem("x1", width=16, direction=W, wb=POST, wb_offset=16),),
        read_regs=("x0:64", "x1:64"),
        write_regs=("x1:64",),
        imms=(),
    ),
    a64(
        "stz2g",
        "2008e0d9",
        "stz2g x0, [x1]",
        reads=("x0", "x1"),
        mem=(Mem("x1", width=32, direction=W),),
        read_regs=("x0:64", "x1:64"),
        write_regs=(),
        imms=(),
    ),
    a64(
        "ldg",
        "201060d9",
        "ldg x0, [x1, #16]",
        reads=("x0", "x1"),
        writes=("x0",),
        mem=(Mem("x1", disp=16, width=16, tag_only=True),),
        read_regs=("x0:64", "x1:64"),
        write_regs=("x0:64",),
        imms=(),
    ),
    # SVE fills: the size depends on the vector length.
    a64(
        "ldr_pred",
        "00008085",
        "ldr p0, [x0]",
        reads=("x0",),
        writes=("p0",),
        mem=(Mem("x0", width=None),),
        read_regs=("x0:64",),
        write_regs=("p0:16",),
        imms=(),
    ),
    a64(
        "ldr_zreg",
        "00408085",
        "ldr z0, [x0]",
        reads=("x0",),
        writes=("z0",),
        mem=(Mem("x0", width=None),),
        read_regs=("x0:64",),
        write_regs=("z0:128",),
        imms=(),
    ),
    # Writes that zero the rest of the register.
    a64(
        "mov_w",
        "e003012a",
        "mov w0, w1",
        reads=("x1",),
        writes=("x0",),
        zero_extended=("x0",),
        read_regs=("w1:32",),
        write_regs=("w0:32",),
        imms=(),
    ),
    a64(
        "fmov_s_w",
        "2000271e",
        "fmov s0, w1",
        reads=("x1",),
        writes=("v0",),
        zero_extended=("v0",),
        read_regs=("w1:32",),
        write_regs=("s0:32",),
        imms=(),
    ),
    a64(
        "fmov_d_x",
        "2000679e",
        "fmov d0, x1",
        reads=("x1",),
        writes=("v0",),
        zero_extended=("v0",),
        read_regs=("x1:64",),
        write_regs=("d0:64",),
        imms=(),
    ),
    a64(
        "add_2s",
        "2084a20e",
        "add v0.2s, v1.2s, v2.2s",
        reads=("v1", "v2"),
        writes=("v0",),
        zero_extended=("v0",),
        read_regs=("v1.2s:64", "v2.2s:64"),
        write_regs=("v0.2s:64",),
        imms=(),
    ),
    a64(
        "add_4s",
        "2084a24e",
        "add v0.4s, v1.4s, v2.4s",
        reads=("v1", "v2"),
        writes=("v0",),
        read_regs=("v1.4s:128", "v2.4s:128"),
        write_regs=("v0.4s:128",),
        imms=(),
    ),
    a64(
        "ldr_s",
        "000040bd",
        "ldr s0, [x0]",
        reads=("x0",),
        writes=("v0",),
        mem=(Mem("x0", width=4),),
        zero_extended=("v0",),
        read_regs=("x0:64",),
        write_regs=("s0:32",),
        imms=(),
    ),
    a64(
        "ldr_q",
        "0000c03d",
        "ldr q0, [x0]",
        reads=("x0",),
        writes=("v0",),
        mem=(Mem("x0", width=16),),
        read_regs=("x0:64",),
        write_regs=("q0:128",),
        imms=(),
    ),
    # Sign-extending loads.
    a64(
        "ldrsb_x",
        "20008039",
        "ldrsb x0, [x1]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", width=1, signed=True),),
        read_regs=("x1:64",),
        write_regs=("x0:64",),
        imms=(),
    ),
    a64(
        "ldrsh_w",
        "2000c079",
        "ldrsh w0, [x1]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", width=2, signed=True),),
        zero_extended=("x0",),
        read_regs=("x1:64",),
        write_regs=("w0:32",),
        imms=(),
    ),
    a64(
        "ldrsw_literal",
        "40000098",
        "ldrsw x0, #8",
        reads=("pc",),
        writes=("x0",),
        mem=(Mem("pc", disp=8, width=4, signed=True, pcrel=ADDR + 8),),
        pc_relative_target=ADDR + 8,
        read_regs=("pc*:64",),
        write_regs=("x0:64",),
        imms=(),
    ),
    a64(
        "ldrb_w",
        "20004039",
        "ldrb w0, [x1]",
        reads=("x1",),
        writes=("x0",),
        mem=(Mem("x1", width=1),),
        zero_extended=("x0",),
        read_regs=("x1:64",),
        write_regs=("w0:32",),
        imms=(),
    ),
    a64(
        "ldpsw",
        "40044069",
        "ldpsw x0, x1, [x2]",
        reads=("x2",),
        writes=("x0", "x1"),
        mem=(Mem("x2", width=8, signed=True),),
        read_regs=("x2:64",),
        write_regs=("x0:64", "x1:64"),
        imms=(),
    ),
)

ARM32_ROWS: tuple[Row, ...] = (
    # Block transfers: displacement gives the lowest address of the range.
    arm(
        "stmib",
        "03008de9",
        "stmib sp, {r0, r1}",
        reads=("r0", "r1", "sp"),
        mem=(Mem("sp", disp=4, width=8, direction=W),),
        read_regs=("r0:32", "r1:32", "sp:32"),
        write_regs=(),
        imms=(),
    ),
    arm(
        "ldmib_wb",
        "0e00b0e9",
        "ldmib r0!, {r1, r2, r3}",
        reads=("r0",),
        writes=("r0", "r1", "r2", "r3"),
        mem=(Mem("r0", disp=4, width=12, wb=PRE, wb_offset=12),),
        read_regs=("r0:32",),
        write_regs=("r0:32", "r1:32", "r2:32", "r3:32"),
        imms=(),
    ),
    arm(
        "ldmda_wb",
        "060030e8",
        "ldmda r0!, {r1, r2}",
        reads=("r0",),
        writes=("r0", "r1", "r2"),
        mem=(Mem("r0", disp=-4, width=8, wb=POST, wb_offset=-8),),
        read_regs=("r0:32",),
        write_regs=("r0:32", "r1:32", "r2:32"),
        imms=(),
    ),
    arm(
        "stmda",
        "060000e8",
        "stmda r0, {r1, r2}",
        reads=("r0", "r1", "r2"),
        mem=(Mem("r0", disp=-4, width=8, direction=W),),
        read_regs=("r0:32", "r1:32", "r2:32"),
        write_regs=(),
        imms=(),
    ),
    arm(
        "ldmdb",
        "000516e9",
        "ldmdb r6, {r8, r10}",
        reads=("r6",),
        writes=("r8", "r10"),
        mem=(Mem("r6", disp=-8, width=8),),
        read_regs=("r6:32",),
        write_regs=("r10:32", "r8:32"),
        imms=(),
    ),
    arm(
        "stmdb_wb",
        "060020e9",
        "stmdb r0!, {r1, r2}",
        reads=("r0", "r1", "r2"),
        writes=("r0",),
        mem=(Mem("r0", disp=-8, width=8, direction=W, wb=PRE, wb_offset=-8),),
        read_regs=("r0:32", "r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "ldmia_wb",
        "0600b0e8",
        "ldm r0!, {r1, r2}",
        reads=("r0",),
        writes=("r0", "r1", "r2"),
        mem=(Mem("r0", width=8, wb=POST, wb_offset=8),),
        read_regs=("r0:32",),
        write_regs=("r0:32", "r1:32", "r2:32"),
        imms=(),
    ),
    arm(
        "push",
        "10402de9",
        "push {r4, lr}",
        reads=("r4", "lr", "sp"),
        writes=("sp",),
        mem=(Mem("sp", disp=-8, width=8, direction=W, wb=PRE, wb_offset=-8),),
        read_regs=("lr:32", "r4:32", "sp*:32"),
        write_regs=("sp*:32",),
        imms=(),
    ),
    arm(
        "pop_pc",
        "1080bde8",
        "pop {r4, pc}",
        reads=("sp",),
        writes=("r4", "pc", "sp"),
        kind=K.RETURN,
        mem=(Mem("sp", width=8, wb=POST, wb_offset=8),),
        read_regs=("sp*:32",),
        write_regs=("pc:32", "r4:32", "sp*:32"),
        imms=(),
    ),
    arm(
        "vldmia_wb",
        "048bb0ec",
        "vldmia r0!, {d8, d9}",
        reads=("r0",),
        writes=("r0", "q4"),
        mem=(Mem("r0", width=16, wb=POST, wb_offset=16),),
        read_regs=("r0:32",),
        write_regs=("d8:64", "d9:64", "r0:32"),
        imms=(),
    ),
    arm(
        "vstmdb_wb",
        "030a20ed",
        "vstmdb r0!, {s0, s1, s2}",
        reads=("r0", "q0"),
        writes=("r0",),
        mem=(Mem("r0", disp=-12, width=12, direction=W, wb=PRE, wb_offset=-12),),
        read_regs=("r0:32", "s0:32", "s1:32", "s2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "vpush",
        "048b2ded",
        "vpush {d8, d9}",
        reads=("q4", "sp"),
        writes=("sp",),
        mem=(Mem("sp", disp=-16, width=16, direction=W, wb=PRE, wb_offset=-16),),
        read_regs=("d8:64", "d9:64", "sp*:32"),
        write_regs=("sp*:32",),
        imms=(),
    ),
    # llvm.trap encodings.
    arm(
        "trap_arm",
        "fedeffe7",
        "trap",
        kind=K.TRAP,
        read_regs=(),
        write_regs=(),
        imms=(),
    ),
    thumb(
        "trap_thumb",
        "fede",
        "trap",
        kind=K.TRAP,
        read_regs=(),
        write_regs=(),
        imms=(),
    ),
    # NEON single-lane and all-lanes structure loads move N elements.
    arm(
        "vld1_all_lanes_two_regs",
        "af0ce0f4",
        "vld1.32 {d16[], d17[]}, [r0]",
        reads=("r0",),
        writes=("q8",),
        mem=(Mem("r0", width=4),),
        read_regs=("r0:32",),
        write_regs=("d16:64", "d17:64"),
        imms=(),
    ),
    arm(
        "vld1_all_lanes_wb",
        "8d0ce0f4",
        "vld1.32 {d16[]}, [r0]!",
        reads=("r0",),
        writes=("r0", "q8"),
        mem=(Mem("r0", width=4, wb=POST, wb_offset=4),),
        read_regs=("r0:32",),
        write_regs=("d16:64", "r0:32"),
        imms=(),
    ),
    arm(
        "vld2_all_lanes",
        "4f0da0f4",
        "vld2.16 {d0[], d1[]}, [r0]",
        reads=("r0",),
        writes=("q0",),
        mem=(Mem("r0", width=4),),
        read_regs=("r0:32",),
        write_regs=("d0:64", "d1:64"),
        imms=(),
    ),
    arm(
        "vld3_all_lanes",
        "0f0ea0f4",
        "vld3.8 {d0[], d1[], d2[]}, [r0]",
        reads=("r0",),
        writes=("q0", "q1"),
        mem=(Mem("r0", width=3),),
        read_regs=("r0:32",),
        write_regs=("d0:64", "d1:64", "d2:64"),
        imms=(),
    ),
    arm(
        "vld4_all_lanes_spaced",
        "af0fa0f4",
        "vld4.32 {d0[], d2[], d4[], d6[]}, [r0]",
        reads=("r0",),
        writes=("q0", "q1", "q2", "q3"),
        mem=(Mem("r0", width=16),),
        read_regs=("r0:32",),
        write_regs=("d0:64", "d2:64", "d4:64", "d6:64"),
        imms=(),
    ),
    arm(
        "vld1_one_lane",
        "8f08e0f4",
        "vld1.32 {d16[1]}, [r0]",
        reads=("r0", "q8"),
        writes=("q8",),
        mem=(Mem("r0", width=4),),
        read_regs=("d16:64", "r0:32"),
        write_regs=("d16:64",),
        imms=(),
    ),
    arm(
        "vld2_one_lane_post_reg",
        "8205a0f4",
        "vld2.16 {d0[2], d1[2]}, [r0], r2",
        reads=("r0", "r2", "q0"),
        writes=("r0", "q0"),
        mem=(Mem("r0", width=4, wb=POST, offset_register="r2"),),
        read_regs=("d0:64", "d1:64", "r0:32", "r2:32"),
        write_regs=("d0:64", "d1:64", "r0:32"),
        imms=(),
    ),
    # Post-indexed register increments are offset_register, not index.
    arm(
        "vst1_post_reg",
        "c10a42f4",
        "vst1.64 {d16, d17}, [r2], r1",
        reads=("r1", "r2", "q8"),
        writes=("r2",),
        mem=(Mem("r2", width=16, direction=W, wb=POST, offset_register="r1"),),
        read_regs=("d16:64", "d17:64", "r1:32", "r2:32"),
        write_regs=("r2:32",),
        imms=(),
    ),
    arm(
        "vld1_post_reg",
        "030a64f4",
        "vld1.8 {d16, d17}, [r4], r3",
        reads=("r3", "r4"),
        writes=("r4", "q8"),
        mem=(Mem("r4", width=16, wb=POST, offset_register="r3"),),
        read_regs=("r3:32", "r4:32"),
        write_regs=("d16:64", "d17:64", "r4:32"),
        imms=(),
    ),
    arm(
        "str_post_reg_shift",
        "845186e6",
        "str r5, [r6], r4, lsl #3",
        reads=("r4", "r5", "r6"),
        writes=("r6",),
        mem=(
            Mem(
                "r6",
                width=4,
                direction=W,
                wb=POST,
                offset_register="r4",
                scale=8,
                shift_op="lsl",
            ),
        ),
        read_regs=("r4:32", "r5:32", "r6:32"),
        write_regs=("r6:32",),
        imms=(),
    ),
    arm(
        "ldr_post_neg_reg",
        "020011e6",
        "ldr r0, [r1], -r2",
        reads=("r1", "r2"),
        writes=("r0", "r1"),
        mem=(Mem("r1", width=4, wb=POST, offset_register="r2", offset_subtract=True),),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32", "r1:32"),
        imms=(),
    ),
    arm(
        "ldr_neg_index",
        "020011e7",
        "ldr r0, [r1, -r2]",
        reads=("r1", "r2"),
        writes=("r0",),
        mem=(Mem("r1", width=4, index="r2", offset_subtract=True),),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "ldr_pre_neg_index_shift",
        "020131e7",
        "ldr r0, [r1, -r2, lsl #2]!",
        reads=("r1", "r2"),
        writes=("r0", "r1"),
        mem=(
            Mem(
                "r1",
                width=4,
                index="r2",
                scale=4,
                shift_op="lsl",
                offset_subtract=True,
                wb=PRE,
            ),
        ),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32", "r1:32"),
        imms=(),
    ),
    arm(
        "ldr_index_rrx",
        "620091e7",
        "ldr r0, [r1, r2, rrx]",
        reads=("r1", "r2", "flags"),
        writes=("r0",),
        mem=(Mem("r1", width=4, index="r2", shift_op="rrx"),),
        read_regs=("flags*:0", "r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    # Sign-extending loads.
    arm(
        "ldrsb",
        "d000d1e1",
        "ldrsb r0, [r1]",
        reads=("r1",),
        writes=("r0",),
        mem=(Mem("r1", width=1, signed=True),),
        read_regs=("r1:32",),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "ldrsh",
        "f200d1e1",
        "ldrsh r0, [r1, #2]",
        reads=("r1",),
        writes=("r0",),
        mem=(Mem("r1", disp=2, width=2, signed=True),),
        read_regs=("r1:32",),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "ldrb_unsigned",
        "0000d1e5",
        "ldrb r0, [r1]",
        reads=("r1",),
        writes=("r0",),
        mem=(Mem("r1", width=1),),
        read_regs=("r1:32",),
        write_regs=("r0:32",),
        imms=(),
    ),
    # PC as a source operand.
    arm(
        "add_pc_reg_arm",
        "00008fe0",
        "add r0, pc, r0",
        reads=("pc", "r0"),
        writes=("r0",),
        pc_value=ADDR + 8,
        read_regs=("pc:32", "r0:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "sub_pc_imm_arm",
        "08004fe2",
        "sub r0, pc, #8",
        reads=("pc",),
        writes=("r0",),
        pc_value=ADDR + 8,
        pc_relative_target=ADDR,
        read_regs=("pc:32",),
        write_regs=("r0:32",),
        imms=(8,),
    ),
    arm(
        "add_pc_pc_jump_table",
        "00f18fe0",
        "add pc, pc, r0, lsl #2",
        reads=("pc", "r0"),
        writes=("pc",),
        kind=K.INDIRECT_JUMP,
        pc_value=ADDR + 8,
        read_regs=("pc:32", "r0:32"),
        write_regs=("pc:32",),
        imms=(),
    ),
    thumb(
        "add_pc_thumb",
        "7844",
        "add r0, pc",
        reads=("pc", "r0"),
        writes=("r0",),
        pc_value=ADDR + 4,
        read_regs=("pc:32", "r0:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    thumb(
        "tbb_pc",
        "dfe804f0",
        "tbb [pc, r4]",
        reads=("pc", "r4"),
        kind=K.INDIRECT_JUMP,
        mem=(Mem("pc", width=1, index="r4"),),
        pc_value=ADDR + 4,
        read_regs=("pc:32", "r4:32"),
        write_regs=(),
        imms=(),
    ),
    arm(
        "ldr_literal_no_pc_value",
        "08009fe5",
        "ldr r0, [pc, #8]",
        reads=("pc",),
        writes=("r0",),
        mem=(Mem("pc", disp=8, width=4, pcrel=ADDR + 16),),
        pc_relative_target=ADDR + 16,
        read_regs=("pc:32",),
        write_regs=("r0:32",),
        imms=(),
    ),
    # Preload hints.
    arm(
        "pld",
        "40f0d0f5",
        "pld [r0, #64]",
        reads=("r0",),
        mem=(Mem("r0", disp=64, direction=P),),
        read_regs=("r0:32",),
        write_regs=(),
        imms=(),
    ),
    # pldw needs the MP extension, which blint's ARM32 features turn on
    # (bytes from ``llvm-mc -mattr=+mp``).
    arm(
        "pldw_reg",
        "01f090f7",
        "pldw [r0, r1]",
        reads=("r0", "r1"),
        mem=(Mem("r0", index="r1", direction=P),),
        read_regs=("r0:32", "r1:32"),
        write_regs=(),
        imms=(),
    ),
    arm(
        "pli_neg",
        "04f050f4",
        "pli [r0, #-4]",
        reads=("r0",),
        mem=(Mem("r0", disp=-4, direction=P),),
        read_regs=("r0:32",),
        write_regs=(),
        imms=(),
    ),
    arm(
        "pld_literal",
        "08f05ff5",
        "pld [pc, #-8]",
        reads=("pc",),
        mem=(Mem("pc", disp=-8, direction=P, pcrel=ADDR),),
        pc_relative_target=ADDR,
        read_regs=("pc:32",),
        write_regs=(),
        imms=(),
    ),
    thumb(
        "pld_thumb",
        "90f804f0",
        "pld [r0, #4]",
        reads=("r0",),
        mem=(Mem("r0", disp=4, direction=P),),
        read_regs=("r0:32",),
        write_regs=(),
        imms=(),
    ),
    # Exception returns.
    arm(
        "subs_pc_lr_arm",
        "04f05ee2",
        "subs pc, lr, #4",
        reads=("lr", "spsr"),
        writes=("pc", "flags"),
        kind=K.RETURN,
        read_regs=("lr:32", "spsr*:0"),
        write_regs=("flags*:0", "pc:32"),
        imms=(4,),
    ),
    thumb(
        "subs_pc_lr_thumb",
        "def3048f",
        "subs pc, lr, #4",
        reads=("lr", "spsr"),
        writes=("pc", "flags"),
        kind=K.RETURN,
        read_regs=("lr:32", "spsr*:0"),
        write_regs=("flags*:0", "pc:32"),
        imms=(4,),
    ),
    arm(
        "movs_pc_lr",
        "0ef0b0e1",
        "movs pc, lr",
        reads=("lr", "spsr"),
        writes=("pc", "flags"),
        kind=K.RETURN,
        read_regs=("lr:32", "spsr*:0"),
        write_regs=("flags*:0", "pc:32"),
        imms=(),
    ),
    # Conditional control flow may fall through.
    arm(
        "bxne_lr",
        "1eff2f11",
        "bxne lr",
        reads=("lr", "flags"),
        kind=K.RETURN,
        conditional=True,
        condition="ne",
        read_regs=("flags*:0", "lr:32"),
        write_regs=(),
        imms=(),
    ),
    arm(
        "blne",
        "0200001b",
        "blne #8",
        reads=("flags",),
        writes=("lr",),
        kind=K.CALL,
        conditional=True,
        condition="ne",
        target=ADDR + 16,
        read_regs=("flags*:0",),
        write_regs=("lr*:32",),
        imms=(8,),
    ),
    arm(
        "popne_pc",
        "1080bd18",
        "popne {r4, pc}",
        reads=("sp", "flags"),
        writes=("r4", "pc", "sp"),
        kind=K.RETURN,
        conditional=True,
        condition="ne",
        mem=(Mem("sp", width=8, wb=POST, wb_offset=8),),
        read_regs=("flags*:0", "sp*:32"),
        write_regs=("pc:32", "r4:32", "sp*:32"),
        imms=(),
    ),
    arm(
        "beq_cond_branch",
        "0200000a",
        "beq #8",
        reads=("flags",),
        kind=K.COND_BRANCH,
        condition="eq",
        target=ADDR + 16,
        read_regs=("flags*:0",),
        write_regs=(),
        imms=(8,),
    ),
    arm(
        "svcne",
        "0000001f",
        "svcne #0",
        reads=("flags",),
        condition="ne",
        read_regs=("flags*:0",),
        write_regs=(),
        imms=(0,),
    ),
    # Parallel add and subtract.
    arm(
        "uadd8",
        "920f51e6",
        "uadd8 r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0", "flags"),
        read_regs=("r1:32", "r2:32"),
        write_regs=("flags*:0", "r0:32"),
        imms=(),
    ),
    arm(
        "uqsub8",
        "f20f61e6",
        "uqsub8 r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0",),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "sadd8",
        "920f11e6",
        "sadd8 r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0", "flags"),
        read_regs=("r1:32", "r2:32"),
        write_regs=("flags*:0", "r0:32"),
        imms=(),
    ),
    arm(
        "shadd8",
        "920f31e6",
        "shadd8 r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0",),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "uhsub16",
        "720f71e6",
        "uhsub16 r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0",),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "qasx",
        "320f21e6",
        "qasx r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0",),
        read_regs=("r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    arm(
        "usax",
        "520f51e6",
        "usax r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0", "flags"),
        read_regs=("r1:32", "r2:32"),
        write_regs=("flags*:0", "r0:32"),
        imms=(),
    ),
    thumb(
        "uadd8_thumb",
        "81fa42f0",
        "uadd8 r0, r1, r2",
        reads=("r1", "r2"),
        writes=("r0", "flags"),
        read_regs=("r1:32", "r2:32"),
        write_regs=("flags*:0", "r0:32"),
        imms=(),
    ),
    arm(
        "sel",
        "b20f81e6",
        "sel r0, r1, r2",
        reads=("r1", "r2", "flags"),
        writes=("r0",),
        read_regs=("flags*:0", "r1:32", "r2:32"),
        write_regs=("r0:32",),
        imms=(),
    ),
    # LLVM prints this encoding as ``rsbs``; ``negs`` is accepted as text.
    thumb(
        "negs_text",
        None,
        "negs r0, r1",
        reads=("r1",),
        writes=("r0", "flags"),
        read_regs=("r1:32",),
        write_regs=("flags*:0", "r0:32"),
        imms=(),
    ),
    # The it instruction itself reads nothing.
    thumb(
        "it",
        "08bf",
        "it eq",
        read_regs=(),
        write_regs=(),
        imms=(),
    ),
    # Coprocessor register transfers: MRRC writes both printed registers
    # and MCRR reads both (the review's mrrc finding).
    arm(
        "mrrc_p15",
        "072f53ec",
        "mrrc p15, #0, r2, r3, c7",
        reads=(),
        writes=("r2", "r3"),
        read_regs=(),
        write_regs=("r2:32", "r3:32"),
        imms=(0,),
    ),
    arm(
        "mcrr_p15",
        "072f43ec",
        "mcrr p15, #0, r2, r3, c7",
        reads=("r2", "r3"),
        writes=(),
        read_regs=("r2:32", "r3:32"),
        write_regs=(),
        imms=(0,),
    ),
    # The vector accumulate forms read the destination they add to.
    arm(
        "vsra_u32",
        "1101bcf3",
        "vsra.u32 d0, d1, #4",
        reads=("q0",),
        writes=("q0",),
        read_regs=("d0:64", "d1:64"),
        write_regs=("d0:64",),
        imms=(4,),
    ),
    # The SVE merging forms keep the destination where the predicate is
    # false, so they read it.
    a64(
        "sve_mov_merging",
        "20c0a005",
        "mov z0.s, p0/m, z1.s",
        reads=("z0", "p0", "z1"),
        writes=("z0",),
        read_regs=("p0/m:16", "z0.s:128", "z1.s:128"),
        write_regs=("z0.s:128",),
        imms=(),
    ),
)

ALL_ROWS = AARCH64_ROWS + ARM32_ROWS


def _parse(row: Row):
    raw = bytes.fromhex(row.raw_hex) if row.raw_hex else b""
    return parse_instruction(
        row.text,
        arch=row.arch,
        address=ADDR,
        size=len(raw) or (2 if row.mode == "thumb" else 4),
        raw_bytes=raw,
        mode=row.mode,
    )


@pytest.mark.parametrize("row", ALL_ROWS, ids=lambda r: f"{r.arch}_{r.label}")
def test_arm_rows(row: Row) -> None:
    check_arm_row(row, _parse(row))


def spell_regs(regs) -> tuple[str, ...]:
    """The register uses as ``name:width`` (``name*`` when implicit), sorted."""
    return tuple(sorted(f"{r.name}{'*' if r.implicit else ''}:{r.width}" for r in regs))


def check_arm_row(row: Row, ins) -> None:
    """Compare a decoded record with the row's hand-checked fields."""
    assert ins.parsed is True, ins.not_parsed_detail
    assert ins.kind == row.kind
    assert ins.conditional is row.conditional
    assert {r.family for r in ins.regs_read} == set(row.reads)
    assert {r.family for r in ins.regs_written} == set(row.writes)
    assert {r.family for r in ins.regs_written if r.zero_extends} == set(row.zero_extended)
    if row.read_regs is not None:
        assert spell_regs(ins.regs_read) == row.read_regs
    if row.write_regs is not None:
        assert spell_regs(ins.regs_written) == row.write_regs
    assert ins.target == row.target
    assert ins.pc_relative_target == row.pc_relative_target
    assert ins.extras.pc_value == row.pc_value
    assert ins.extras.condition == row.condition
    if row.imms is not None:
        assert tuple(im.value for im in ins.immediates) == row.imms
    if row.implicit_reads is not None:
        assert {r.family for r in ins.regs_read if r.implicit} == set(row.implicit_reads)
    if row.implicit_writes is not None:
        assert {r.family for r in ins.regs_written if r.implicit} == set(row.implicit_writes)
    if row.operand_shift is not None:
        assert (ins.extras.operand_shift or ()) == row.operand_shift
    assert len(ins.memory) == len(row.mem)
    for got, want in zip(ins.memory, row.mem):
        assert (got.base.family if got.base else None) == want.base
        assert (got.index.family if got.index else None) == want.index
        assert got.scale == want.scale
        assert got.displacement == want.disp
        assert got.width == want.width
        assert got.direction == want.direction
        assert got.writeback == want.wb
        assert got.writeback_offset == want.wb_offset
        assert (
            got.offset_register.family if got.offset_register else None
        ) == want.offset_register
        assert got.offset_subtract is want.offset_subtract
        assert got.shift_op == want.shift_op
        assert got.signed is want.signed
        assert got.tag_only is want.tag_only
        assert got.pc_relative_address == want.pcrel


_TRIPLES = {"aarch64": "aarch64-linux-gnu", "arm32": "armv7-linux-gnueabihf"}


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    "row", [r for r in ALL_ROWS if r.raw_hex], ids=lambda r: f"{r.arch}_{r.label}"
)
def test_nyxstone_prints_recorded_text(row: Row) -> None:
    assert row.raw_hex is not None
    decoded = decode_function_bytes(
        bytes.fromhex(row.raw_hex),
        address=ADDR,
        arch_target=_TRIPLES[row.arch],
        mode=row.mode,
        source="text",
    )
    assert len(decoded) == 1
    ins = decoded[0]
    assert f"{ins.mnemonic} {ins.operand_text}".strip() == row.text
    assert ins.parsed is True


def test_every_row_states_its_registers_and_immediates() -> None:
    """Rows name every register use and give the immediates, so a dropped one fails."""
    for row in ALL_ROWS:
        assert row.read_regs is not None, row.label
        assert row.write_regs is not None, row.label
        assert row.imms is not None, row.label


def test_arm32_unknown_mode_leaves_pc_values_unset() -> None:
    """Without a known ARM or Thumb state the PC value is not guessed."""
    for text in ("add r0, pc, r0", "b #8", "bl #8", "adr r0, #8", "ldr r0, [pc, #8]"):
        ins = parse_instruction(text, arch="arm32", address=ADDR, size=4, mode=None)
        assert ins.parsed is True
        assert ins.extras.pc_value is None
        assert ins.pc_relative_target is None
        assert ins.target is None
        assert all(m.pc_relative_address is None for m in ins.memory)
        assert all(im.resolved_address is None for im in ins.immediates)


def test_arm32_it_guarded_control_flow_is_conditional() -> None:
    """A return guarded by an IT block may fall through; the it itself reads no flags."""
    seq = [
        ("ite eq", ADDR, 2, bytes.fromhex("0cbf"), "thumb"),
        ("bxeq lr", ADDR + 2, 2, bytes.fromhex("7047"), "thumb"),
        ("movne r0, #1", ADDR + 4, 2, bytes.fromhex("0120"), "thumb"),
        ("bx lr", ADDR + 6, 2, bytes.fromhex("7047"), "thumb"),
    ]
    it, bxeq, movne, bx = parse_instructions(seq, arch="arm32")
    assert it.extras.condition is None
    assert it.regs_read == ()
    assert it.conditional is False
    assert bxeq.kind == K.RETURN
    assert bxeq.extras.condition == "eq"
    assert bxeq.conditional is True
    assert movne.extras.condition == "ne"
    assert movne.kind == K.OTHER
    assert movne.conditional is False
    assert bx.kind == K.RETURN
    assert bx.extras.condition is None
    assert bx.conditional is False
    assert "flags" not in {r.family for r in bx.regs_read}


def test_aarch64_sve_vector_length_store_records_the_scaling() -> None:
    """The SVE spill states its displacement in vector lengths and no width.

    ``str z0, [x0, #1, mul vl]`` writes one vector at an address that
    moves with the vector length: the access keeps the displacement in
    its units and leaves the byte width unset, which the engine reads
    as a known-unknown extent.
    """
    ins = parse_instruction("str z0, [x0, #1, mul vl]", arch="aarch64", address=ADDR, size=4)
    assert ins.parsed is True, ins.not_parsed_detail
    assert len(ins.memory) == 1
    (acc,) = ins.memory
    # The count stays in its units; no byte displacement is kept.
    assert acc.displacement == 0
    assert acc.displacement_in_vl_units is True
    assert acc.vl_scaled is True
    assert acc.width is None
    assert sorted(r.name for r in ins.regs_read) == ["x0", "z0"]

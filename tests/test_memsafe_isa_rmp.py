"""Operand-model tests for RISC-V 64, MIPS and PowerPC 64.

Every row holds the bytes ``llvm-mc`` 18 encodes for the instruction
(``-triple=riscv64 -mattr=+c,+zba,+zicond,+zicbom,+zicboz,+zicbop,+zfa``,
``-triple=mips64el -mcpu=mips64r2``, ``-triple=powerpc64le -mcpu=pwr9``) or
that a corpus binary holds, the text nyxstone prints for them, and the
expected operand model worked out from the RISC-V, MIPS64 and Power ISA
manuals. The text rows run without nyxstone; the byte rows check that
nyxstone still prints that text and that the decode path gives the same
model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import lief
import pytest

from blint.lib.memsafe.isa import (
    UNSUPPORTED_INSTRUCTION_REASON,
    Instruction,
    InstructionKind,
    MemoryDirection,
    decode_binary_function,
    decode_function_bytes,
    normalize_arch,
    parse_instruction,
    parse_instructions,
)
from blint.lib.memsafe.isa.model import WritebackMode

DATA = Path(__file__).parent / "data" / "elf-triples"

RV = "riscv64-unknown-linux-gnu"
MIPS64EL = "mips64el-unknown-linux-gnu"
MIPS64BE = "mips64-unknown-linux-gnu"
MIPS32EL = "mipsel-unknown-linux-gnu"
PPC = "ppc64le-unknown-linux-gnu"

K = InstructionKind
R = MemoryDirection.READ
W = MemoryDirection.WRITE
P = MemoryDirection.PREFETCH


# The registers the printed form omits, by row label, for the MIPS and RISC-V
# rows: the link register of the alias forms, the condition code of the short
# compare and branch, and the control registers and accumulators the table
# adds. Every other register on those rows is explicit.
IMPLICIT_REGISTERS: dict[str, tuple[str, ...]] = {
    "rv_jalr_via_t0": ("ra",),
    "rv_jal_ra": ("ra",),
    "rv_jalr_ra_disp": ("ra",),
    "rv_jalr_x0_base_ra": ("ra",),
    "rv_jalr_x0_base_disp": ("ra",),
    "rv_rdtime": ("time",),
    "rv_rdcycle": ("cycle",),
    "rv_rdinstret": ("instret",),
    "rv_fsrmi": ("frm",),
    "rv_fsrm": ("frm",),
    "rv_frrm": ("frm",),
    "rv_fsflags": ("fflags",),
    "rv_fsflagsi": ("fflags",),
    "rv_fadd_d_dynamic": ("fflags", "frm"),
    "rv_fadd_d_rtz": ("fflags",),
    "rv_feq_d_flags_only": ("fflags",),
    "rv_fcvt_w_d_dynamic": ("fflags", "frm"),
    "rv_fmax_d_flags_only": ("fflags",),
    "rv_fsqrt_d_dynamic": ("fflags", "frm"),
    "rv_fcvt_d_s_flags_only": ("fflags",),
    "mips_c_eq_d_fcc": ("$fcsr",),
    "mips_c_eq_s_fcc0": ("$fcc0", "$fcsr"),
    "mips_c_eq_s_fcc7": ("$fcsr",),
    "mips_bc1t_fcc0": ("$fcc0",),
    "mips_madd": ("hi", "lo"),
    "mips_msubu": ("hi", "lo"),
    "mips_mul_writes_hi_lo": ("hi", "lo"),
    "mips_bgezal": ("$ra",),
    "mips_bltzal": ("$ra",),
    "mips_bal": ("$ra",),
    "mips_jalr_hb": ("$ra",),
    "mips_jalr_ra_alias": ("$ra",),
    "mips_mul_s_reads_fcsr": ("$fcsr",),
    "mips_add_d_reads_fcsr": ("$fcsr",),
    "mips_sqrt_s_reads_fcsr": ("$fcsr",),
    "mips_cvt_s_d_reads_fcsr": ("$fcsr",),
    "mips_madd_s_reads_fcsr": ("$fcsr",),
    "mips_trunc_w_s_no_fcsr": ("$fcsr",),
}


@dataclass(frozen=True)
class Mem:
    base: str | None
    disp: int
    width: int | None
    direction: MemoryDirection
    index: str | None = None
    signed: bool = False
    partial: str | None = None
    writeback: WritebackMode = WritebackMode.NONE
    writeback_offset: int | None = None


@dataclass(frozen=True)
class Row:
    label: str
    triple: str
    address: int
    raw_hex: str
    text: str
    kind: InstructionKind = K.OTHER
    reads: tuple[str, ...] = ()
    writes: tuple[str, ...] = ()
    mem: tuple[Mem, ...] = ()
    imms: tuple[int, ...] | None = ()
    target: int | None = None
    pcrel: int | None = None
    conditional: bool = False
    delay: bool | None = None


ROWS: tuple[Row, ...] = (
    # RISC-V: auipc adds sign_extend(imm20 << 12); 1048575 is -1 page. From
    # zig/linux-riscv64-gnu/plain-O2/binary__bin01_libc_call_sizes.so,
    # bad_strcat_param.
    Row(
        "rv_auipc_negative",
        RV,
        0x2216,
        "17f5ffff",
        "auipc a0, 1048575",
        writes=("a0",),
        imms=(-4096,),
        pcrel=0x1216,
    ),
    Row("rv_lui_negative", RV, 0x1000, "7d75", "lui a0, 1048575", writes=("a0",), imms=(-4096,)),
    # x5 (t0) is the alternate link register: jr t0 returns, jalr t0 calls.
    Row("rv_jr_t0_return", RV, 0x1000, "8282", "jr t0", K.RETURN, reads=("t0",)),
    Row("rv_jalr_via_t0", RV, 0x1000, "8292", "jalr t0", K.INDIRECT_CALL, ("t0",), ("ra",)),
    Row(
        "rv_jalr_link_t0",
        RV,
        0x1000,
        "e7828200",
        "jalr t0, 8(t0)",
        K.INDIRECT_CALL,
        ("t0",),
        ("t0",),
        imms=(8,),
    ),
    # x0 is the constant 0: never a read, a write, or a memory base.
    Row(
        "rv_load_zero_base",
        RV,
        0x1000,
        "03254000",
        "lw a0, 4(zero)",
        writes=("a0",),
        mem=(Mem(None, 4, 4, R, signed=True),),
    ),
    Row(
        "rv_store_zero",
        RV,
        0x1000,
        "02e4",
        "sd zero, 8(sp)",
        reads=("sp",),
        mem=(Mem("sp", 8, 8, W),),
    ),
    Row("rv_write_zero", RV, 0x1000, "13001500", "addi zero, a0, 1", reads=("a0",), imms=(1,)),
    # Sign-extending loads on RV64.
    Row(
        "rv_lb",
        RV,
        0x1000,
        "0385f5ff",
        "lb a0, -1(a1)",
        reads=("a1",),
        writes=("a0",),
        mem=(Mem("a1", -1, 1, R, signed=True),),
    ),
    Row(
        "rv_lbu",
        RV,
        0x1000,
        "03c50500",
        "lbu a0, 0(a1)",
        reads=("a1",),
        writes=("a0",),
        mem=(Mem("a1", 0, 1, R),),
    ),
    Row(
        "rv_lh",
        RV,
        0x1000,
        "03952500",
        "lh a0, 2(a1)",
        reads=("a1",),
        writes=("a0",),
        mem=(Mem("a1", 2, 2, R, signed=True),),
    ),
    Row(
        "rv_lhu",
        RV,
        0x1000,
        "03d52500",
        "lhu a0, 2(a1)",
        reads=("a1",),
        writes=("a0",),
        mem=(Mem("a1", 2, 2, R),),
    ),
    Row(
        "rv_lw",
        RV,
        0x1000,
        "c841",
        "lw a0, 4(a1)",
        reads=("a1",),
        writes=("a0",),
        mem=(Mem("a1", 4, 4, R, signed=True),),
    ),
    Row(
        "rv_lwu",
        RV,
        0x1000,
        "03e54500",
        "lwu a0, 4(a1)",
        reads=("a1",),
        writes=("a0",),
        mem=(Mem("a1", 4, 4, R),),
    ),
    Row(
        "rv_ld",
        RV,
        0x1000,
        "8865",
        "ld a0, 8(a1)",
        reads=("a1",),
        writes=("a0",),
        mem=(Mem("a1", 8, 8, R),),
    ),
    Row("rv_addw", RV, 0x1000, "3b85c500", "addw a0, a1, a2", reads=("a1", "a2"), writes=("a0",)),
    # Counter reads and FP environment pseudoinstructions.
    Row("rv_rdtime", RV, 0x1000, "732510c0", "rdtime a0", reads=("time",), writes=("a0",)),
    Row("rv_rdcycle", RV, 0x1000, "732500c0", "rdcycle a0", reads=("cycle",), writes=("a0",)),
    Row(
        "rv_rdinstret", RV, 0x1000, "732520c0", "rdinstret a0", reads=("instret",), writes=("a0",)
    ),
    Row(
        "rv_fsrmi",
        RV,
        0x1000,
        "73d52000",
        "fsrmi a0, 1",
        reads=("frm",),
        writes=("a0", "frm"),
        imms=(1,),
    ),
    Row(
        "rv_fsrm",
        RV,
        0x1000,
        "73952500",
        "fsrm a0, a1",
        reads=("a1", "frm"),
        writes=("a0", "frm"),
    ),
    Row("rv_frrm", RV, 0x1000, "73252000", "frrm a0", reads=("frm",), writes=("a0",)),
    Row("rv_fsflags", RV, 0x1000, "73101500", "fsflags a0", reads=("a0",), writes=("fflags",)),
    # The FP compare forms write the printed condition-code register,
    # the trap comparisons are traps, and the bitfield insert reads the
    # destination it modifies.
    Row(
        "mips_c_eq_d_fcc",
        MIPS64EL,
        0x1000,
        "32222646",
        "c.eq.d $fcc2, $f4, $f6",
        reads=("$f4", "$f6"),
        writes=("$fcc2", "$fcsr"),
    ),
    Row("mips_tltiu", MIPS64EL, 0x1000, "08008b04", "tltiu $4, 8", reads=("$4",), imms=(8,), kind=K.TRAP, conditional=True),
    Row(
        "mips_dins",
        MIPS64EL,
        0x1000,
        "4771627c",
        "dins $2, $3, 5, 10",
        reads=("$2", "$3"),
        writes=("$2",),
        imms=(5, 10),
    ),
    # Zba .uw, Zicond.
    Row(
        "rv_add_uw",
        RV,
        0x1000,
        "3b85c508",
        "add.uw a0, a1, a2",
        reads=("a1", "a2"),
        writes=("a0",),
    ),
    Row(
        "rv_sh1add_uw",
        RV,
        0x1000,
        "3ba5c520",
        "sh1add.uw a0, a1, a2",
        reads=("a1", "a2"),
        writes=("a0",),
    ),
    Row(
        "rv_slli_uw",
        RV,
        0x1000,
        "1b952508",
        "slli.uw a0, a1, 2",
        reads=("a1",),
        writes=("a0",),
        imms=(2,),
    ),
    Row(
        "rv_czero_eqz",
        RV,
        0x1000,
        "33d5c50e",
        "czero.eqz a0, a1, a2",
        reads=("a1", "a2"),
        writes=("a0",),
    ),
    Row(
        "rv_czero_nez",
        RV,
        0x1000,
        "33f5c50e",
        "czero.nez a0, a1, a2",
        reads=("a1", "a2"),
        writes=("a0",),
    ),
    # Cache-block operations and prefetch hints.
    Row("rv_cbo_clean", RV, 0x1000, "0f201500", "cbo.clean (a0)", reads=("a0",), mem=(Mem("a0", 0, None, W),)),
    Row("rv_cbo_flush", RV, 0x1000, "0f202500", "cbo.flush (a0)", reads=("a0",), mem=(Mem("a0", 0, None, W),)),
    Row("rv_cbo_inval", RV, 0x1000, "0f200500", "cbo.inval (a0)", reads=("a0",), mem=(Mem("a0", 0, None, W),)),
    Row(
        "rv_cbo_zero",
        RV,
        0x1000,
        "0f204500",
        "cbo.zero (a0)",
        reads=("a0",),
        mem=(Mem("a0", 0, None, W),),
    ),
    Row(
        "rv_prefetch_r",
        RV,
        0x1000,
        "13601502",
        "prefetch.r 32(a0)",
        reads=("a0",),
        mem=(Mem("a0", 32, None, P),),
    ),
    Row(
        "rv_prefetch_w",
        RV,
        0x1000,
        "13603500",
        "prefetch.w 0(a0)",
        reads=("a0",),
        mem=(Mem("a0", 0, None, P),),
    ),
    Row(
        "rv_prefetch_i",
        RV,
        0x1000,
        "13600504",
        "prefetch.i 64(a0)",
        reads=("a0",),
        mem=(Mem("a0", 64, None, P),),
    ),
    Row("rv_fli", RV, 0x1000, "530518f2", "fli.d fa0, 1.0", writes=("fa0",)),
    Row("rv_ebreak", RV, 0x1000, "0290", "ebreak", K.TRAP),
    Row("rv_unimp", RV, 0x1000, "0000", "unimp", K.TRAP),
    # MIPS little endian: lwl/ldl/swl/sdl touch the word start up to EA,
    # lwr/ldr/swr/sdr EA up to the word end. Partial loads merge into rt.
    Row(
        "mips_lwl_le",
        MIPS64EL,
        0x1000,
        "03008288",
        "lwl $2, 3($4)",
        reads=("$4", "$2"),
        writes=("$2",),
        mem=(Mem("$4", 3, 4, R, partial="to-ea"),),
    ),
    Row(
        "mips_lwr_le",
        MIPS64EL,
        0x1000,
        "00008298",
        "lwr $2, 0($4)",
        reads=("$4", "$2"),
        writes=("$2",),
        mem=(Mem("$4", 0, 4, R, partial="from-ea"),),
    ),
    Row(
        "mips_ldl_le",
        MIPS64EL,
        0x1000,
        "07008268",
        "ldl $2, 7($4)",
        reads=("$4", "$2"),
        writes=("$2",),
        mem=(Mem("$4", 7, 8, R, partial="to-ea"),),
    ),
    Row(
        "mips_ldr_le",
        MIPS64EL,
        0x1000,
        "0000826c",
        "ldr $2, 0($4)",
        reads=("$4", "$2"),
        writes=("$2",),
        mem=(Mem("$4", 0, 8, R, partial="from-ea"),),
    ),
    Row(
        "mips_swl_le",
        MIPS64EL,
        0x1000,
        "030082a8",
        "swl $2, 3($4)",
        reads=("$4", "$2"),
        mem=(Mem("$4", 3, 4, W, partial="to-ea"),),
    ),
    Row(
        "mips_swr_le",
        MIPS64EL,
        0x1000,
        "000082b8",
        "swr $2, 0($4)",
        reads=("$4", "$2"),
        mem=(Mem("$4", 0, 4, W, partial="from-ea"),),
    ),
    Row(
        "mips_sdl_le",
        MIPS64EL,
        0x1000,
        "070082b0",
        "sdl $2, 7($4)",
        reads=("$4", "$2"),
        mem=(Mem("$4", 7, 8, W, partial="to-ea"),),
    ),
    Row(
        "mips_sdr_le",
        MIPS64EL,
        0x1000,
        "000082b4",
        "sdr $2, 0($4)",
        reads=("$4", "$2"),
        mem=(Mem("$4", 0, 8, W, partial="from-ea"),),
    ),
    # Big endian swaps the sides: lwl $2, 0(A); lwr $2, 3(A) reads A..A+3.
    Row(
        "mips_lwl_be",
        MIPS64BE,
        0x1000,
        "88820000",
        "lwl $2, 0($4)",
        reads=("$4", "$2"),
        writes=("$2",),
        mem=(Mem("$4", 0, 4, R, partial="from-ea"),),
    ),
    Row(
        "mips_lwr_be",
        MIPS64BE,
        0x1000,
        "98820003",
        "lwr $2, 3($4)",
        reads=("$4", "$2"),
        writes=("$2",),
        mem=(Mem("$4", 3, 4, R, partial="to-ea"),),
    ),
    Row(
        "mips_sdl_be",
        MIPS64BE,
        0x1000,
        "b0820000",
        "sdl $2, 0($4)",
        reads=("$4", "$2"),
        mem=(Mem("$4", 0, 8, W, partial="from-ea"),),
    ),
    # Conditional moves keep rd when the condition fails, so rd is read.
    Row(
        "mips_movn",
        MIPS64EL,
        0x1000,
        "0b106400",
        "movn $2, $3, $4",
        reads=("$2", "$3", "$4"),
        writes=("$2",),
    ),
    Row(
        "mips_movz",
        MIPS64EL,
        0x1000,
        "0a106400",
        "movz $2, $3, $4",
        reads=("$2", "$3", "$4"),
        writes=("$2",),
    ),
    Row(
        "mips_movf",
        MIPS64EL,
        0x1000,
        "01106000",
        "movf $2, $3, $fcc0",
        reads=("$2", "$3", "$fcc0"),
        writes=("$2",),
    ),
    Row(
        "mips_movt",
        MIPS64EL,
        0x1000,
        "01106500",
        "movt $2, $3, $fcc1",
        reads=("$2", "$3", "$fcc1"),
        writes=("$2",),
    ),
    Row(
        "mips_movn_s",
        MIPS64EL,
        0x1000,
        "13100446",
        "movn.s $f0, $f2, $4",
        reads=("$f0", "$f2", "$4"),
        writes=("$f0",),
    ),
    Row(
        "mips_movt_d",
        MIPS64EL,
        0x1000,
        "11102146",
        "movt.d $f0, $f2, $fcc0",
        reads=("$f0", "$f2", "$fcc0"),
        writes=("$f0",),
    ),
    # Multiply-accumulate reads and writes HI/LO.
    Row(
        "mips_madd",
        MIPS64EL,
        0x1000,
        "00004370",
        "madd $2, $3",
        reads=("$2", "$3", "hi", "lo"),
        writes=("hi", "lo"),
    ),
    Row(
        "mips_msubu",
        MIPS64EL,
        0x1000,
        "05004370",
        "msubu $2, $3",
        reads=("$2", "$3", "hi", "lo"),
        writes=("hi", "lo"),
    ),
    # Branch-likely: offset field 4 -> target = PC + 4 + 16.
    Row(
        "mips_bnezl",
        MIPS64EL,
        0x1000,
        "04004054",
        "bnezl $2, 20",
        K.COND_BRANCH,
        reads=("$2",),
        imms=(20,),
        target=0x1014,
        delay=True,
    ),
    Row(
        "mips_beqzl",
        MIPS64EL,
        0x1000,
        "04004050",
        "beqzl $2, 20",
        K.COND_BRANCH,
        reads=("$2",),
        imms=(20,),
        target=0x1014,
        delay=True,
    ),
    # bgezal/bltzal call conditionally; ra is written either way.
    Row(
        "mips_bgezal",
        MIPS64EL,
        0x1000,
        "04005104",
        "bgezal $2, 20",
        K.CALL,
        reads=("$2",),
        writes=("$ra",),
        imms=(20,),
        target=0x1014,
        conditional=True,
        delay=True,
    ),
    Row(
        "mips_bltzal",
        MIPS64EL,
        0x1000,
        "04005004",
        "bltzal $2, 20",
        K.CALL,
        reads=("$2",),
        writes=("$ra",),
        imms=(20,),
        target=0x1014,
        conditional=True,
        delay=True,
    ),
    Row(
        "mips_bal",
        MIPS64EL,
        0x1000,
        "04001104",
        "bal 20",
        K.CALL,
        writes=("$ra",),
        imms=(20,),
        target=0x1014,
        delay=True,
    ),
    Row(
        "mips_jalr_hb",
        MIPS64EL,
        0x1000,
        "09fc2003",
        "jalr.hb $25",
        K.INDIRECT_CALL,
        reads=("$25",),
        writes=("$ra",),
        delay=True,
    ),
    Row(
        "mips_jr_hb",
        MIPS64EL,
        0x1000,
        "0804e003",
        "jr.hb $ra",
        K.RETURN,
        reads=("$ra",),
        delay=True,
    ),
    # rdhwr $3, $29 reads hardware register 29 (the TLS pointer), not $sp.
    Row(
        "mips_rdhwr",
        MIPS64EL,
        0x1000,
        "3be8037c",
        ".set push\n .set mips32r2\n rdhwr $3, $29\n .set pop",
        reads=("hwr29",),
        writes=("$3",),
    ),
    Row("mips_lui", MIPS64EL, 0x1000, "ffff023c", "lui $2, 65535", writes=("$2",), imms=(-65536,)),
    Row(
        "mips_teq",
        MIPS64EL,
        0x1000,
        "f4014000",
        "teq $2, $zero, 7",
        K.TRAP,
        reads=("$2",),
        imms=(7,),
        conditional=True,
    ),
    Row(
        "mips_tne",
        MIPS64EL,
        0x1000,
        "36004300",
        "tne $2, $3",
        K.TRAP,
        reads=("$2", "$3"),
        conditional=True,
    ),
    Row(
        "mips_tgei",
        MIPS64EL,
        0x1000,
        "05004804",
        "tgei $2, 5",
        K.TRAP,
        reads=("$2",),
        imms=(5,),
        conditional=True,
    ),
    Row("mips_break", MIPS64EL, 0x1000, "0d000000", "break", K.TRAP),
    Row("mips_write_zero", MIPS64EL, 0x1000, "21004300", "addu $zero, $2, $3", reads=("$2", "$3")),
    Row(
        "mips_load_zero_base",
        MIPS64EL,
        0x1000,
        "1000028c",
        "lw $2, 16($zero)",
        writes=("$2",),
        mem=(Mem(None, 16, 4, R, signed=True),),
    ),
    # Sign extension: lb/lh always, lw and ll on MIPS64 only.
    Row(
        "mips_lb",
        MIPS64EL,
        0x1000,
        "ffff8280",
        "lb $2, -1($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", -1, 1, R, signed=True),),
    ),
    Row(
        "mips_lbu",
        MIPS64EL,
        0x1000,
        "00008290",
        "lbu $2, 0($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", 0, 1, R),),
    ),
    Row(
        "mips_lh",
        MIPS64EL,
        0x1000,
        "02008284",
        "lh $2, 2($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", 2, 2, R, signed=True),),
    ),
    Row(
        "mips_lw64",
        MIPS64EL,
        0x1000,
        "0400828c",
        "lw $2, 4($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", 4, 4, R, signed=True),),
    ),
    Row(
        "mips_lwu",
        MIPS64EL,
        0x1000,
        "0400829c",
        "lwu $2, 4($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", 4, 4, R),),
    ),
    Row(
        "mips_ll",
        MIPS64EL,
        0x1000,
        "000082c0",
        "ll $2, 0($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", 0, 4, R, signed=True),),
    ),
    Row(
        "mips_ld",
        MIPS64EL,
        0x1000,
        "080082dc",
        "ld $2, 8($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", 8, 8, R),),
    ),
    Row(
        "mips32_lw",
        MIPS32EL,
        0x1000,
        "0400828c",
        "lw $2, 4($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", 4, 4, R),),
    ),
    Row(
        "mips32_lb",
        MIPS32EL,
        0x1000,
        "04008280",
        "lb $2, 4($4)",
        reads=("$4",),
        writes=("$2",),
        mem=(Mem("$4", 4, 1, R, signed=True),),
    ),
    # PowerPC conditional returns and register branches. BO = 12 tests a CR
    # bit; BO = 20 branches always; BO = 16/18 decrement CTR.
    Row(
        "ppc_bclr_eq",
        PPC,
        0x10000,
        "2000824d",
        "bclr 12, 2",
        K.RETURN,
        reads=("cr0", "lr"),
        imms=(12, 2),
        conditional=True,
    ),
    Row(
        "ppc_bclr_cr7",
        PPC,
        0x10000,
        "20009e4c",
        "bclr 4, 30",
        K.RETURN,
        reads=("cr7", "lr"),
        imms=(4, 30),
        conditional=True,
    ),
    Row("ppc_blr", PPC, 0x10000, "2000804e", "blr", K.RETURN, reads=("lr",)),
    Row(
        "ppc_bdnzlr",
        PPC,
        0x10000,
        "2000004e",
        "bdnzlr",
        K.RETURN,
        reads=("lr", "ctr"),
        writes=("ctr",),
        conditional=True,
    ),
    Row(
        "ppc_bdzlr",
        PPC,
        0x10000,
        "2000404e",
        "bdzlr",
        K.RETURN,
        reads=("lr", "ctr"),
        writes=("ctr",),
        conditional=True,
    ),
    Row("ppc_blrl", PPC, 0x10000, "2100804e", "blrl", K.INDIRECT_CALL, ("lr",), ("lr",)),
    Row(
        "ppc_bcctr_eq",
        PPC,
        0x10000,
        "2004824d",
        "bcctr 12, 2",
        K.INDIRECT_JUMP,
        reads=("cr0", "ctr"),
        imms=(12, 2),
        conditional=True,
    ),
    Row(
        "ppc_bcctrl_ne",
        PPC,
        0x10000,
        "2104864c",
        "bcctrl 4, 6",
        K.INDIRECT_CALL,
        reads=("cr1", "ctr"),
        writes=("lr",),
        imms=(4, 6),
        conditional=True,
    ),
    Row("ppc_bctr", PPC, 0x10000, "2004804e", "bctr", K.INDIRECT_JUMP, reads=("ctr",)),
    Row("ppc_bctrl", PPC, 0x10000, "2104804e", "bctrl", K.INDIRECT_CALL, ("ctr",), ("lr",)),
    # bcl 20, 31, .+4 only puts the next address in lr.
    Row(
        "ppc_bcl_get_pc",
        PPC,
        0x10000,
        "05009f42",
        "bcl 20, 31, .+4",
        writes=("lr",),
        imms=(20, 31, 4),
        pcrel=0x10004,
    ),
    Row(
        "ppc_btl",
        PPC,
        0x10000,
        "11008241",
        "btl 2, .+16",
        K.CALL,
        reads=("cr0",),
        writes=("lr",),
        imms=(16,),
        target=0x10010,
        conditional=True,
    ),
    # Traps: TO = 31 (trap, twu, twui) is unconditional.
    Row("ppc_trap", PPC, 0x10000, "0800e07f", "trap", K.TRAP),
    Row(
        "ppc_tweq",
        PPC,
        0x10000,
        "0820837c",
        "tweq 3, 4",
        K.TRAP,
        reads=("r3", "r4"),
        imms=(4,),
        conditional=True,
    ),
    Row("ppc_twu", PPC, 0x10000, "0820e37f", "twu 3, 4", K.TRAP, reads=("r3", "r4"), imms=(31,)),
    Row(
        "ppc_tw_to12",
        PPC,
        0x10000,
        "0820837d",
        "tw 12, 3, 4",
        K.TRAP,
        reads=("r3", "r4"),
        imms=(12,),
        conditional=True,
    ),
    Row(
        "ppc_tdnei",
        PPC,
        0x10000,
        "0000030b",
        "tdnei 3, 0",
        K.TRAP,
        reads=("r3",),
        imms=(24, 0),
        conditional=True,
    ),
    Row(
        "ppc_twgti",
        PPC,
        0x10000,
        "0700030d",
        "twgti 3, 7",
        K.TRAP,
        reads=("r3",),
        imms=(8, 7),
        conditional=True,
    ),
    Row("ppc_twui", PPC, 0x10000, "0000e00f", "twui 0, 0", K.TRAP, reads=("r0",), imms=(31, 0)),
    Row(
        "ppc_tdi",
        PPC,
        0x10000,
        "0700a308",
        "tdi 5, 3, 7",
        K.TRAP,
        reads=("r3",),
        imms=(5, 7),
        conditional=True,
    ),
    # isel with RA = 0 selects the constant 0.
    Row(
        "ppc_iseleq_ra0",
        PPC,
        0x10000,
        "9e20607c",
        "iseleq 3, 0, 4",
        reads=("r4", "cr0"),
        writes=("r3",),
    ),
    Row(
        "ppc_isel_ra0",
        PPC,
        0x10000,
        "9e27607c",
        "isel 3, 0, 4, 30",
        reads=("r4", "cr7"),
        writes=("r3",),
    ),
    Row(
        "ppc_isel_ra5",
        PPC,
        0x10000,
        "9e27657c",
        "isel 3, 5, 4, 30",
        reads=("r5", "r4", "cr7"),
        writes=("r3",),
    ),
    # Fixed-point compares and record forms copy XER[SO] into the CR field
    # they set (Power ISA 3.0B, 3.3.10 and 3.3.8); floating-point compares do not.
    Row(
        "ppc_cmpdi_reads_so",
        PPC,
        0x10000,
        "0000a32f",
        "cmpdi 7, 3, 0",
        reads=("r3", "xer"),
        writes=("cr7",),
        imms=(0,),
    ),
    Row(
        "ppc_add_record_reads_so",
        PPC,
        0x10000,
        "152a647c",
        "add. 3, 4, 5",
        reads=("r4", "r5", "xer"),
        writes=("r3", "cr0"),
    ),
    Row(
        "ppc_andi_record_reads_so",
        PPC,
        0x10000,
        "01002971",
        "andi. 9, 9, 1",
        reads=("r9", "xer"),
        writes=("r9", "cr0"),
        imms=(1,),
    ),
    Row(
        "ppc_fcmpu_no_so",
        PPC,
        0x10000,
        "001001fc",
        "fcmpu 0, 1, 2",
        reads=("f1", "f2"),
        writes=("cr0",),
    ),
    # lis/addis store si << 16.
    Row("ppc_lis", PPC, 0x10000, "ffff603c", "lis 3, -1", writes=("r3",), imms=(-65536,)),
    Row(
        "ppc_addis",
        PPC,
        0x10000,
        "01004c3c",
        "addis 2, 12, 1",
        reads=("r12",),
        writes=("r2",),
        imms=(65536,),
    ),
    # Load/store multiple word: rt..r31, 4 * (32 - rt) bytes.
    Row(
        "ppc_lmw",
        PPC,
        0x10000,
        "f4ffa1bb",
        "lmw 29, -12(1)",
        reads=("r1",),
        writes=("r29", "r30", "r31"),
        mem=(Mem("r1", -12, 12, R),),
    ),
    Row(
        "ppc_stmw",
        PPC,
        0x10000,
        "f4ffa1bf",
        "stmw 29, -12(1)",
        reads=("r1", "r29", "r30", "r31"),
        mem=(Mem("r1", -12, 12, W),),
    ),
    # VSX/VMX loads and stores; RA = 0 is no base.
    Row(
        "ppc_lxvw4x",
        PPC,
        0x10000,
        "191e407c",
        "lxvw4x 34, 0, 3",
        reads=("r3",),
        writes=("vs34",),
        mem=(Mem(None, 0, 16, R, index="r3"),),
    ),
    Row(
        "ppc_stxvw4x",
        PPC,
        0x10000,
        "191f407c",
        "stxvw4x 34, 0, 3",
        reads=("r3", "vs34"),
        mem=(Mem(None, 0, 16, W, index="r3"),),
    ),
    Row(
        "ppc_stfiwx",
        PPC,
        0x10000,
        "ae1f207c",
        "stfiwx 1, 0, 3",
        reads=("r3", "f1"),
        mem=(Mem(None, 0, 4, W, index="r3"),),
    ),
    Row(
        "ppc_stxsiwx",
        PPC,
        0x10000,
        "1819207c",
        "stxsiwx 1, 0, 3",
        reads=("r3", "vs1"),
        mem=(Mem(None, 0, 4, W, index="r3"),),
    ),
    Row(
        "ppc_xvcvsxwdp",
        PPC,
        0x10000,
        "e31b40f0",
        "xvcvsxwdp 34, 35",
        reads=("vs35",),
        writes=("vs34",),
    ),
    Row("ppc_vupklsw", PPC, 0x10000, "ce1e4010", "vupklsw 2, 3", reads=("v3",), writes=("v2",)),
    Row(
        "ppc_xsmuldp",
        PPC,
        0x10000,
        "801922f0",
        "xsmuldp 1, 2, 3",
        reads=("vs2", "vs3"),
        writes=("vs1",),
    ),
    Row(
        "ppc_lxv",
        PPC,
        0x10000,
        "190043f4",
        "lxv 34, 16(3)",
        reads=("r3",),
        writes=("vs34",),
        mem=(Mem("r3", 16, 16, R),),
    ),
    Row(
        "ppc_stxv",
        PPC,
        0x10000,
        "1d0043f4",
        "stxv 34, 16(3)",
        reads=("r3", "vs34"),
        mem=(Mem("r3", 16, 16, W),),
    ),
    Row(
        "ppc_lxsd",
        PPC,
        0x10000,
        "0a0043e4",
        "lxsd 2, 8(3)",
        reads=("r3",),
        writes=("v2",),
        mem=(Mem("r3", 8, 8, R),),
    ),
    Row(
        "ppc_stxsd",
        PPC,
        0x10000,
        "0a0043f4",
        "stxsd 2, 8(3)",
        reads=("r3", "v2"),
        mem=(Mem("r3", 8, 8, W),),
    ),
    # Byte-reverse loads and stores.
    Row(
        "ppc_lhbrx",
        PPC,
        0x10000,
        "2c26607c",
        "lhbrx 3, 0, 4",
        reads=("r4",),
        writes=("r3",),
        mem=(Mem(None, 0, 2, R, index="r4"),),
    ),
    Row(
        "ppc_ldbrx",
        PPC,
        0x10000,
        "2824607c",
        "ldbrx 3, 0, 4",
        reads=("r4",),
        writes=("r3",),
        mem=(Mem(None, 0, 8, R, index="r4"),),
    ),
    Row(
        "ppc_sthbrx",
        PPC,
        0x10000,
        "2c27607c",
        "sthbrx 3, 0, 4",
        reads=("r3", "r4"),
        mem=(Mem(None, 0, 2, W, index="r4"),),
    ),
    Row(
        "ppc_stwbrx",
        PPC,
        0x10000,
        "2c25607c",
        "stwbrx 3, 0, 4",
        reads=("r3", "r4"),
        mem=(Mem(None, 0, 4, W, index="r4"),),
    ),
    Row(
        "ppc_stdbrx",
        PPC,
        0x10000,
        "2825607c",
        "stdbrx 3, 0, 4",
        reads=("r3", "r4"),
        mem=(Mem(None, 0, 8, W, index="r4"),),
    ),
    # Algebraic (sign-extending) loads.
    Row(
        "ppc_lha",
        PPC,
        0x10000,
        "feff61a8",
        "lha 3, -2(1)",
        reads=("r1",),
        writes=("r3",),
        mem=(Mem("r1", -2, 2, R, signed=True),),
    ),
    Row(
        "ppc_lhax",
        PPC,
        0x10000,
        "ae2a647c",
        "lhax 3, 4, 5",
        reads=("r4", "r5"),
        writes=("r3",),
        mem=(Mem("r4", 0, 2, R, index="r5", signed=True),),
    ),
    Row(
        "ppc_lwa",
        PPC,
        0x10000,
        "0a0064e8",
        "lwa 3, 8(4)",
        reads=("r4",),
        writes=("r3",),
        mem=(Mem("r4", 8, 4, R, signed=True),),
    ),
    Row(
        "ppc_lwax",
        PPC,
        0x10000,
        "aa2a647c",
        "lwax 3, 4, 5",
        reads=("r4", "r5"),
        writes=("r3",),
        mem=(Mem("r4", 0, 4, R, index="r5", signed=True),),
    ),
    Row(
        "ppc_lhz",
        PPC,
        0x10000,
        "020064a0",
        "lhz 3, 2(4)",
        reads=("r4",),
        writes=("r3",),
        mem=(Mem("r4", 2, 2, R),),
    ),
    Row(
        "ppc_lwz",
        PPC,
        0x10000,
        "04006480",
        "lwz 3, 4(4)",
        reads=("r4",),
        writes=("r3",),
        mem=(Mem("r4", 4, 4, R),),
    ),
    Row(
        "ppc_lbz",
        PPC,
        0x10000,
        "00006488",
        "lbz 3, 0(4)",
        reads=("r4",),
        writes=("r3",),
        mem=(Mem("r4", 0, 1, R),),
    ),
)


_RISCV_REGISTER_NAME = re.compile(r"^(x\d+|[astf][a-z]?\d+|zero|ra|sp|gp|tp|fp)$")


def _register_width(triple: str, name: str) -> int:
    """The width in bits the model records for a MIPS or RISC-V register.

    The general-purpose registers, the accumulator halves and the hardware
    registers have the width of the ISA; the FP registers are 64 bits; the
    condition codes, FP control register and CSRs have no width (0).
    """
    if "riscv" in triple:
        return 64 if _RISCV_REGISTER_NAME.match(name) else 0
    if name.startswith(("$fcc", "$fcsr")):
        return 0
    if name.startswith("$f"):
        return 64
    return 32 if triple.startswith(("mipsel", "mips-")) else 64


def _assert_row(row: Row, ins: Instruction) -> None:
    assert ins.parsed is True, f"{row.label}: {ins.not_parsed_detail}"
    assert ins.kind == row.kind
    assert ins.conditional is row.conditional
    read_names = [r.name for r in ins.regs_read]
    write_names = [r.name for r in ins.regs_written]
    assert len(read_names) == len(set(read_names))
    assert len(write_names) == len(set(write_names))
    assert set(read_names) == set(row.reads)
    assert set(write_names) == set(row.writes)
    if "mips" in row.triple or "riscv" in row.triple:
        for reg in (*ins.regs_read, *ins.regs_written):
            assert reg.width == _register_width(row.triple, reg.name), (row.label, reg.name, reg.width)
        implicit = {r.name for r in (*ins.regs_read, *ins.regs_written) if r.implicit}
        assert implicit == set(IMPLICIT_REGISTERS.get(row.label, ())), row.label
    # Every write on these ISAs is a full-register write.
    assert not any(r.zero_extends for r in ins.regs_written)
    assert len(ins.memory) == len(row.mem)
    for got, want in zip(ins.memory, row.mem, strict=True):
        assert (got.base.name if got.base else None) == want.base
        assert (got.index.name if got.index else None) == want.index
        assert got.displacement == want.disp
        assert got.width == want.width
        assert got.direction == want.direction
        assert got.signed is want.signed
        assert got.partial_word == want.partial
        assert got.writeback == want.writeback
        assert got.writeback_offset == want.writeback_offset
        assert got.pc_relative_address is None
    if row.imms is not None:
        assert tuple(im.value for im in ins.immediates) == row.imms
    assert ins.target == row.target
    assert ins.pc_relative_target == row.pcrel
    if row.delay is not None:
        assert ins.extras.has_delay_slot is row.delay


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r.label)
def test_rows_parse_from_text(row: Row) -> None:
    raw = bytes.fromhex(row.raw_hex)
    ins = parse_instruction(row.text, arch=row.triple, address=row.address, raw_bytes=raw)
    _assert_row(row, ins)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("row", ROWS, ids=lambda r: r.label)
def test_rows_decode_from_bytes(row: Row) -> None:
    raw = bytes.fromhex(row.raw_hex)
    decoded = decode_function_bytes(raw, address=row.address, arch_target=row.triple, source="text")
    assert len(decoded) == 1
    ins = decoded[0]
    if "\n" not in row.text:
        assert f"{ins.mnemonic} {ins.operand_text}".strip() == row.text
    _assert_row(row, ins)


# auipc pairs. Each case is (bytes, address, index of the paired
# instruction, expected kind, target, pc_relative_target, memory address).
AUIPC_CASES = (
    # auipc ra, 0; jalr 16(ra): call to 0x1000 + 16.
    ("call", "97000000e7800001", 0x1000, 1, K.CALL, 0x1010, None, None),
    # auipc t1, 1; jr -16(t1): tail call to 0x1000 + 0x1000 - 16.
    ("tail", "17130000670003ff", 0x1000, 1, K.JUMP, 0x1FF0, None, None),
    # auipc t0, 0; jalr t0, 8(t0): millicode call through the alternate link.
    ("millicode", "97020000e7828200", 0x1000, 1, K.CALL, 0x1008, None, None),
    # auipc a0, 2; addi a0, a0, -8: address 0x1000 + 0x2000 - 8.
    ("addi", "172500006115", 0x1000, 1, K.OTHER, None, 0x2FF8, None),
    # auipc a5, 1; ld a5, 24(a5): load from 0x1000 + 0x1000 + 24.
    ("load", "971700009c6f", 0x1000, 1, K.OTHER, None, None, 0x2018),
    # auipc a0, 1048575; ld a0, -1854(a0) from bad_strcat_param (zig
    # riscv64 bin01): 0x2216 - 0x1000 - 1854.
    ("corpus", "17f5ffff0335258c", 0x2216, 1, K.OTHER, None, None, 0xAD8),
)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("case", AUIPC_CASES, ids=lambda c: c[0])
def test_riscv_auipc_pairs(case) -> None:
    _label, raw_hex, address, idx, kind, target, pcrel, mem_addr = case
    insns = decode_function_bytes(bytes.fromhex(raw_hex), address=address, arch_target=RV, source="text")
    assert [i.parsed for i in insns] == [True, True]
    ins = insns[idx]
    assert ins.kind == kind
    assert ins.conditional is False
    assert ins.target == target
    assert ins.pc_relative_target == pcrel
    if mem_addr is None:
        assert all(m.pc_relative_address is None for m in ins.memory)
    else:
        assert len(ins.memory) == 1
        assert ins.memory[0].pc_relative_address == mem_addr


def test_riscv_auipc_pairing_stops_at_redefinition_and_branch_targets() -> None:
    """A value from auipc is only used on the straight-line path that made it."""
    # auipc a0, 2; addi a0, a0, 1; addi a0, a0, -8: the second addi sees the
    # value the first one wrote, which is not the auipc value.
    redefined = parse_instructions(
        [
            ("auipc a0, 2", 0x1000, 4, b""),
            ("addi a0, a0, 1", 0x1004, 2, b""),
            ("addi a0, a0, -8", 0x1006, 2, b""),
        ],
        arch=RV,
    )
    assert redefined[1].pc_relative_target == 0x3001
    assert redefined[2].pc_relative_target is None
    # auipc a0, 2; addi a0, a0, -8 (target of the j below); j -2.
    looped = parse_instructions(
        [
            ("auipc a0, 2", 0x1000, 4, b""),
            ("addi a0, a0, -8", 0x1004, 2, b""),
            ("j -2", 0x1006, 2, b""),
        ],
        arch=RV,
    )
    assert looped[2].target == 0x1004
    assert looped[1].pc_relative_target is None
    # A call between auipc and jalr clobbers ra.
    called = parse_instructions(
        [
            ("auipc ra, 0", 0x1000, 4, b""),
            ("jal 64", 0x1004, 4, b""),
            ("jalr 16(ra)", 0x1008, 4, b""),
        ],
        arch=RV,
    )
    assert called[2].kind == K.INDIRECT_CALL
    assert called[2].target is None


@pytest.mark.needs_disassembler
def test_ppc64_inline_jump_table_keeps_the_code_after_it() -> None:
    """mtctr 9; bctr; three jump-table words; li 3, 1; blr; traceback table.

    The table becomes one not-parsed record, the code after it is decoded,
    and the traceback table after the final blr is left out.
    """
    raw = bytes.fromhex(
        "a603297d"  # mtctr 9
        "2004804e"  # bctr
        "0c000000"  # jump table
        "10000000"
        "14000000"
        "01006038"  # li 3, 1
        "2000804e"  # blr
        "00000000"  # traceback table
        "00000001"
        "80000000"
    )
    insns = decode_function_bytes(raw, address=0x2000, arch_target=PPC, source="text")
    assert [(i.address, i.size, i.parsed, i.mnemonic) for i in insns] == [
        (0x2000, 4, True, "mtctr"),
        (0x2004, 4, True, "bctr"),
        (0x2008, 12, False, ".bytes"),
        (0x2014, 4, True, "li"),
        (0x2018, 4, True, "blr"),
    ]
    assert insns[2].not_parsed_reason == UNSUPPORTED_INSTRUCTION_REASON
    assert insns[2].bytes == raw[8:20]


@pytest.mark.needs_disassembler
def test_ppc64_branch_target_after_the_last_blr_is_not_a_traceback() -> None:
    """A trailing run that a branch in the function targets is kept."""
    # bt 2, .+8 (to 0x3008); blr; one zero word up to the end.
    raw = bytes.fromhex("080082412000804e00000000")
    insns = decode_function_bytes(raw, address=0x3000, arch_target=PPC, source="text")
    assert insns[0].target == 0x3008
    assert [(i.address, i.parsed) for i in insns] == [
        (0x3000, True),
        (0x3004, True),
        (0x3008, False),
    ]


@pytest.mark.needs_disassembler
def test_ppc64_traceback_fixture_functions_end_at_blr() -> None:
    parsed = lief.parse(str(DATA / "ppc64le-traceback.so"))
    # llvm-objdump: copy_name 0x790..0x7d4 (18 words, blr at 0x7d4), then
    # the traceback table 00000000 01000000 00000180 up to 0x7e4.
    insns = decode_binary_function(parsed, address=0x790, size=0x54, arch_target=PPC)
    assert len(insns) == 18
    assert all(i.parsed for i in insns)
    assert insns[-1].address == 0x7D4
    assert insns[-1].mnemonic == "blr"
    assert insns[-1].kind == K.RETURN
    assert insns[0].mnemonic == "addis"
    assert insns[0].immediates[0].value == 1 << 16


@pytest.mark.needs_disassembler
def test_mips64_fixture_decodes_with_the_header_isa_level() -> None:
    parsed = lief.parse(str(DATA / "mips64el-xhash.so"))
    # e_flags 0x80000007: EF_MIPS_ARCH_64R2. llvm-objdump --mcpu=mips64r2:
    # copy_name 0x8b0..0x8f8, 19 words, ending jr $ra / daddiu $sp in its
    # delay slot.
    insns = decode_binary_function(parsed, address=0x8B0, size=0x4C, arch_target=MIPS64EL)
    assert len(insns) == 19
    assert all(i.parsed for i in insns)
    assert insns[0].mnemonic == "daddiu"
    lui = insns[2]
    assert (lui.mnemonic, lui.operand_text) == ("lui", "$gp, 1")
    assert lui.immediates[0].value == 0x10000
    calls = [i for i in insns if i.mnemonic == "jalr"]
    assert len(calls) == 2
    assert all(c.kind == K.INDIRECT_CALL and c.extras.has_delay_slot for c in calls)
    ret = insns[-2]
    assert (ret.address, ret.kind) == (0x8F4, K.RETURN)
    # sll $2, $2, 0 sign-extends the 32-bit strlen result in place.
    sll = insns[-3]
    assert [r.name for r in sll.regs_read] == ["$2"]
    assert [r.name for r in sll.regs_written] == ["$2"]


def test_normalize_arch_aliases() -> None:
    for alias in ("x64", "x86_64h", "amd64", "x86_64-unknown-linux-gnu"):
        assert normalize_arch(alias) == "x86_64"
    for alias in ("x86", "x86_32", "i686-pc-windows-msvc"):
        assert normalize_arch(alias) == "i386"


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("alias", ["x64", "x86", "x86_32", "x86_64h", "amd64-unknown-linux-gnu"])
def test_decode_accepts_every_normalized_alias(alias: str) -> None:
    insns = decode_function_bytes(bytes.fromhex("90c3"), address=0x1000, arch_target=alias, source="text")
    assert [(i.mnemonic, i.parsed) for i in insns] == [("nop", True), ("ret", True)]
    assert insns[1].kind == K.RETURN


@pytest.mark.needs_disassembler
def test_decode_rejected_target_gives_one_not_parsed_record(monkeypatch) -> None:
    from blint.lib.memsafe.isa import decode

    def _reject(*_args, **_kwargs):
        raise ValueError("Invalid architecture / LLVM target triple")

    monkeypatch.setattr(decode, "_nyxstone_instance", _reject)
    insns = decode_function_bytes(bytes(8), address=0x1000, arch_target=RV, source="text")
    assert len(insns) == 1
    assert insns[0].parsed is False
    assert insns[0].size == 8
    assert "rejected" in (insns[0].not_parsed_detail or "")
    unknown = decode_function_bytes(bytes(4), address=0x1000, arch_target="sparc-unknown-linux", source="text")
    assert len(unknown) == 1
    assert unknown[0].parsed is False


@pytest.mark.needs_disassembler
def test_decode_reuses_nyxstone_instances() -> None:
    from blint.lib.memsafe.isa import decode

    decode_function_bytes(bytes.fromhex("2000804e"), address=0, arch_target=PPC, source="text")
    before = decode._nyxstone_instance.cache_info().hits
    decode_function_bytes(bytes.fromhex("2000804e"), address=0, arch_target=PPC, source="text")
    assert decode._nyxstone_instance.cache_info().hits == before + 1


@pytest.mark.needs_disassembler
def test_x86_lock_prefix_is_folded_by_parse_instructions() -> None:
    # lock add dword ptr [rdi], 1
    insns = decode_function_bytes(
        bytes.fromhex("f0830701"), address=0x1000, arch_target="x86_64-unknown-linux-gnu", source="text")
    assert insns[-1].extras.locked is True

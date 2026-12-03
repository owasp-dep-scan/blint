"""Register and instruction semantics tables for MIPS32 and MIPS64."""

from __future__ import annotations

from dataclasses import dataclass

from blint.lib.memsafe.isa.model import InstructionKind, RegisterUse

# Canonical architectural register families across MIPS32 (o32) and MIPS64 (n64).
# Fixed-role registers ($zero, $gp, $sp, $fp, $ra) keep their role names; all
# other GPRs map to r1..r27 so o32 ($t0-$t3) and n64 ($a4-$a7) never collide.
_GPR_FAMILIES: dict[str, str] = {
    "$0": "zero",
    "$zero": "zero",
    "$1": "r1",
    "$at": "r1",
    "$2": "r2",
    "$v0": "r2",
    "$3": "r3",
    "$v1": "r3",
    "$4": "r4",
    "$a0": "r4",
    "$5": "r5",
    "$a1": "r5",
    "$6": "r6",
    "$a2": "r6",
    "$7": "r7",
    "$a3": "r7",
    "$8": "r8",
    "$t0": "r8",
    "$a4": "r8",
    "$9": "r9",
    "$t1": "r9",
    "$a5": "r9",
    "$10": "r10",
    "$t2": "r10",
    "$a6": "r10",
    "$11": "r11",
    "$t3": "r11",
    "$a7": "r11",
    "$12": "r12",
    "$t4": "r12",
    "$13": "r13",
    "$t5": "r13",
    "$14": "r14",
    "$t6": "r14",
    "$15": "r15",
    "$t7": "r15",
    "$16": "r16",
    "$s0": "r16",
    "$17": "r17",
    "$s1": "r17",
    "$18": "r18",
    "$s2": "r18",
    "$19": "r19",
    "$s3": "r19",
    "$20": "r20",
    "$s4": "r20",
    "$21": "r21",
    "$s5": "r21",
    "$22": "r22",
    "$s6": "r22",
    "$23": "r23",
    "$s7": "r23",
    "$24": "r24",
    "$t8": "r24",
    "$25": "r25",
    "$t9": "r25",
    "$26": "r26",
    "$k0": "r26",
    "$27": "r27",
    "$k1": "r27",
    "$28": "gp",
    "$gp": "gp",
    "$29": "sp",
    "$sp": "sp",
    "$30": "fp",
    "$fp": "fp",
    "$s8": "fp",
    "$31": "ra",
    "$ra": "ra",
}

_FPR_FAMILIES: dict[str, str] = {f"$f{i}": f"f{i}" for i in range(32)}
_FCC_FAMILIES: dict[str, str] = {f"$fcc{i}": f"fcc{i}" for i in range(8)}


def lookup_mips_register(token: str, reg_width: int = 64) -> RegisterUse | None:
    """Resolve a MIPS register token (e.g. ``$sp``, ``$4``, ``$f0``, ``$fcc0``)."""
    name = (token or "").strip().lower()
    if not name:
        return None
    if name in _GPR_FAMILIES:
        return RegisterUse(name=name, family=_GPR_FAMILIES[name], width=reg_width)
    if name in _FPR_FAMILIES:
        return RegisterUse(name=name, family=_FPR_FAMILIES[name], width=64)
    if name in _FCC_FAMILIES:
        return RegisterUse(name=name, family=_FCC_FAMILIES[name], width=0)
    return None


def make_implicit_mips_reg(family: str, reg_width: int = 64) -> RegisterUse:
    """Construct an implicit ``RegisterUse`` for MIPS special registers."""
    if family == "ra":
        return RegisterUse(name="$ra", family="ra", width=reg_width, implicit=True)
    if family == "hi":
        return RegisterUse(name="hi", family="hi", width=reg_width, implicit=True)
    if family == "lo":
        return RegisterUse(name="lo", family="lo", width=reg_width, implicit=True)
    if family.startswith("fcc"):
        return RegisterUse(name=f"${family}", family=family, width=0, implicit=True)
    return RegisterUse(name=family, family=family, width=reg_width, implicit=True)


@dataclass(frozen=True)
class MipsSpec:
    """Semantics entry for a single MIPS mnemonic."""

    pattern: str
    kind: InstructionKind = InstructionKind.OTHER
    mem_width: int | None = None
    implicit_reads: tuple[str, ...] = ()
    implicit_writes: tuple[str, ...] = ()
    has_delay_slot: bool = False


def _load(width: int) -> MipsSpec:
    return MipsSpec(pattern="load", mem_width=width)


def _store(width: int) -> MipsSpec:
    return MipsSpec(pattern="store", mem_width=width)


def _store_cond(width: int) -> MipsSpec:
    return MipsSpec(pattern="store_cond", mem_width=width)


MIPS_SPECS: dict[str, MipsSpec] = {
    # Loads
    "lb": _load(1),
    "lbu": _load(1),
    "lh": _load(2),
    "lhu": _load(2),
    "lw": _load(4),
    "lwu": _load(4),
    "ll": _load(4),
    "lwl": _load(4),
    "lwr": _load(4),
    "lwc1": _load(4),
    "lwxc1": _load(4),
    "ld": _load(8),
    "lld": _load(8),
    "ldl": _load(8),
    "ldr": _load(8),
    "ldc1": _load(8),
    "ldxc1": _load(8),
    # Stores
    "sb": _store(1),
    "sh": _store(2),
    "sw": _store(4),
    "swl": _store(4),
    "swr": _store(4),
    "swc1": _store(4),
    "swxc1": _store(4),
    "sd": _store(8),
    "sdl": _store(8),
    "sdr": _store(8),
    "sdc1": _store(8),
    "sdxc1": _store(8),
    "sc": _store_cond(4),
    "scd": _store_cond(8),
    # Arithmetic & logical (3-register)
    "add": MipsSpec(pattern="dst_src_src"),
    "addu": MipsSpec(pattern="dst_src_src"),
    "dadd": MipsSpec(pattern="dst_src_src"),
    "daddu": MipsSpec(pattern="dst_src_src"),
    "sub": MipsSpec(pattern="dst_src_src"),
    "subu": MipsSpec(pattern="dst_src_src"),
    "dsub": MipsSpec(pattern="dst_src_src"),
    "dsubu": MipsSpec(pattern="dst_src_src"),
    "and": MipsSpec(pattern="dst_src_src"),
    "or": MipsSpec(pattern="dst_src_src"),
    "xor": MipsSpec(pattern="dst_src_src"),
    "nor": MipsSpec(pattern="dst_src_src"),
    "slt": MipsSpec(pattern="dst_src_src"),
    "sltu": MipsSpec(pattern="dst_src_src"),
    "sllv": MipsSpec(pattern="dst_src_src"),
    "srlv": MipsSpec(pattern="dst_src_src"),
    "srav": MipsSpec(pattern="dst_src_src"),
    "dsllv": MipsSpec(pattern="dst_src_src"),
    "dsrlv": MipsSpec(pattern="dst_src_src"),
    "dsrav": MipsSpec(pattern="dst_src_src"),
    "rotrv": MipsSpec(pattern="dst_src_src"),
    "drotrv": MipsSpec(pattern="dst_src_src"),
    "mul": MipsSpec(pattern="dst_src_src"),
    "movn": MipsSpec(pattern="dst_src_src"),
    "movz": MipsSpec(pattern="dst_src_src"),
    "movf": MipsSpec(pattern="dst_src_src"),
    "movt": MipsSpec(pattern="dst_src_src"),
    # Arithmetic, logical, shift with immediate (dst, src, imm)
    "addi": MipsSpec(pattern="dst_src_imm"),
    "addiu": MipsSpec(pattern="dst_src_imm"),
    "daddi": MipsSpec(pattern="dst_src_imm"),
    "daddiu": MipsSpec(pattern="dst_src_imm"),
    "andi": MipsSpec(pattern="dst_src_imm"),
    "ori": MipsSpec(pattern="dst_src_imm"),
    "xori": MipsSpec(pattern="dst_src_imm"),
    "slti": MipsSpec(pattern="dst_src_imm"),
    "sltiu": MipsSpec(pattern="dst_src_imm"),
    "sll": MipsSpec(pattern="dst_src_imm"),
    "srl": MipsSpec(pattern="dst_src_imm"),
    "sra": MipsSpec(pattern="dst_src_imm"),
    "dsll": MipsSpec(pattern="dst_src_imm"),
    "dsrl": MipsSpec(pattern="dst_src_imm"),
    "dsra": MipsSpec(pattern="dst_src_imm"),
    "dsll32": MipsSpec(pattern="dst_src_imm"),
    "dsrl32": MipsSpec(pattern="dst_src_imm"),
    "dsra32": MipsSpec(pattern="dst_src_imm"),
    "rotr": MipsSpec(pattern="dst_src_imm"),
    "drotr": MipsSpec(pattern="dst_src_imm"),
    "drotr32": MipsSpec(pattern="dst_src_imm"),
    # Bitfield extract / insert
    "ext": MipsSpec(pattern="bitfield_ext"),
    "dext": MipsSpec(pattern="bitfield_ext"),
    "dextm": MipsSpec(pattern="bitfield_ext"),
    "dextu": MipsSpec(pattern="bitfield_ext"),
    "ins": MipsSpec(pattern="bitfield_ins"),
    "dins": MipsSpec(pattern="bitfield_ins"),
    "dinsm": MipsSpec(pattern="bitfield_ins"),
    "dinsu": MipsSpec(pattern="bitfield_ins"),
    # 2-operand register moves / unary ops
    "move": MipsSpec(pattern="dst_src"),
    "negu": MipsSpec(pattern="dst_src"),
    "neg": MipsSpec(pattern="dst_src"),
    "dnegu": MipsSpec(pattern="dst_src"),
    "not": MipsSpec(pattern="dst_src"),
    "clz": MipsSpec(pattern="dst_src"),
    "dclz": MipsSpec(pattern="dst_src"),
    "clo": MipsSpec(pattern="dst_src"),
    "dclo": MipsSpec(pattern="dst_src"),
    "seb": MipsSpec(pattern="dst_src"),
    "seh": MipsSpec(pattern="dst_src"),
    "wsbh": MipsSpec(pattern="dst_src"),
    "dsbh": MipsSpec(pattern="dst_src"),
    "dshd": MipsSpec(pattern="dst_src"),
    "lui": MipsSpec(pattern="dst_imm"),
    "li": MipsSpec(pattern="dst_imm"),
    # Multiply / divide & HI/LO transfers
    "mult": MipsSpec(pattern="src_src", implicit_writes=("hi", "lo")),
    "multu": MipsSpec(pattern="src_src", implicit_writes=("hi", "lo")),
    "dmult": MipsSpec(pattern="src_src", implicit_writes=("hi", "lo")),
    "dmultu": MipsSpec(pattern="src_src", implicit_writes=("hi", "lo")),
    "div": MipsSpec(pattern="div_op", implicit_writes=("hi", "lo")),
    "divu": MipsSpec(pattern="div_op", implicit_writes=("hi", "lo")),
    "ddiv": MipsSpec(pattern="div_op", implicit_writes=("hi", "lo")),
    "ddivu": MipsSpec(pattern="div_op", implicit_writes=("hi", "lo")),
    "mfhi": MipsSpec(pattern="dst", implicit_reads=("hi",)),
    "mflo": MipsSpec(pattern="dst", implicit_reads=("lo",)),
    "mthi": MipsSpec(pattern="src", implicit_writes=("hi",)),
    "mtlo": MipsSpec(pattern="src", implicit_writes=("lo",)),
    # Coprocessor 1 (FP) transfers & arithmetic
    "mfc1": MipsSpec(pattern="dst_src"),
    "dmfc1": MipsSpec(pattern="dst_src"),
    "mtc1": MipsSpec(pattern="mtc"),
    "dmtc1": MipsSpec(pattern="mtc"),
    "mov.s": MipsSpec(pattern="dst_src"),
    "mov.d": MipsSpec(pattern="dst_src"),
    "abs.s": MipsSpec(pattern="dst_src"),
    "abs.d": MipsSpec(pattern="dst_src"),
    "neg.s": MipsSpec(pattern="dst_src"),
    "neg.d": MipsSpec(pattern="dst_src"),
    "sqrt.s": MipsSpec(pattern="dst_src"),
    "sqrt.d": MipsSpec(pattern="dst_src"),
    "cvt.d.s": MipsSpec(pattern="dst_src"),
    "cvt.s.d": MipsSpec(pattern="dst_src"),
    "cvt.s.w": MipsSpec(pattern="dst_src"),
    "cvt.d.w": MipsSpec(pattern="dst_src"),
    "cvt.w.s": MipsSpec(pattern="dst_src"),
    "cvt.w.d": MipsSpec(pattern="dst_src"),
    "cvt.l.s": MipsSpec(pattern="dst_src"),
    "cvt.l.d": MipsSpec(pattern="dst_src"),
    "cvt.s.l": MipsSpec(pattern="dst_src"),
    "cvt.d.l": MipsSpec(pattern="dst_src"),
    "trunc.w.s": MipsSpec(pattern="dst_src"),
    "trunc.w.d": MipsSpec(pattern="dst_src"),
    "trunc.l.s": MipsSpec(pattern="dst_src"),
    "trunc.l.d": MipsSpec(pattern="dst_src"),
    "add.s": MipsSpec(pattern="dst_src_src"),
    "add.d": MipsSpec(pattern="dst_src_src"),
    "sub.s": MipsSpec(pattern="dst_src_src"),
    "sub.d": MipsSpec(pattern="dst_src_src"),
    "mul.s": MipsSpec(pattern="dst_src_src"),
    "mul.d": MipsSpec(pattern="dst_src_src"),
    "div.s": MipsSpec(pattern="dst_src_src"),
    "div.d": MipsSpec(pattern="dst_src_src"),
    # FP comparisons
    "c.eq.s": MipsSpec(pattern="fp_cmp"),
    "c.eq.d": MipsSpec(pattern="fp_cmp"),
    "c.lt.s": MipsSpec(pattern="fp_cmp"),
    "c.lt.d": MipsSpec(pattern="fp_cmp"),
    "c.le.s": MipsSpec(pattern="fp_cmp"),
    "c.le.d": MipsSpec(pattern="fp_cmp"),
    "c.un.s": MipsSpec(pattern="fp_cmp"),
    "c.un.d": MipsSpec(pattern="fp_cmp"),
    "c.olt.s": MipsSpec(pattern="fp_cmp"),
    "c.olt.d": MipsSpec(pattern="fp_cmp"),
    "c.ole.s": MipsSpec(pattern="fp_cmp"),
    "c.ole.d": MipsSpec(pattern="fp_cmp"),
    "c.ult.s": MipsSpec(pattern="fp_cmp"),
    "c.ult.d": MipsSpec(pattern="fp_cmp"),
    "c.ule.s": MipsSpec(pattern="fp_cmp"),
    "c.ule.d": MipsSpec(pattern="fp_cmp"),
    # Unconditional branches & jumps (with delay slot)
    "b": MipsSpec(pattern="branch_0reg", kind=InstructionKind.JUMP, has_delay_slot=True),
    "bal": MipsSpec(
        pattern="branch_0reg",
        kind=InstructionKind.CALL,
        implicit_writes=("ra",),
        has_delay_slot=True,
    ),
    "j": MipsSpec(pattern="jump_abs", kind=InstructionKind.JUMP, has_delay_slot=True),
    "jal": MipsSpec(
        pattern="jump_abs",
        kind=InstructionKind.CALL,
        implicit_writes=("ra",),
        has_delay_slot=True,
    ),
    "jalx": MipsSpec(
        pattern="jump_abs",
        kind=InstructionKind.CALL,
        implicit_writes=("ra",),
        has_delay_slot=True,
    ),
    "jr": MipsSpec(pattern="jr", kind=InstructionKind.INDIRECT_JUMP, has_delay_slot=True),
    "jalr": MipsSpec(pattern="jalr", kind=InstructionKind.INDIRECT_CALL, has_delay_slot=True),
    # Conditional branches (with delay slot)
    "beq": MipsSpec(pattern="branch_2reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bne": MipsSpec(pattern="branch_2reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "beql": MipsSpec(pattern="branch_2reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bnel": MipsSpec(pattern="branch_2reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "beqz": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bnez": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bgez": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bgtz": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "blez": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bltz": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bgezl": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bgtzl": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "blezl": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bltzl": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bgezal": MipsSpec(
        pattern="branch_1reg",
        kind=InstructionKind.COND_BRANCH,
        implicit_writes=("ra",),
        has_delay_slot=True,
    ),
    "bltzal": MipsSpec(
        pattern="branch_1reg",
        kind=InstructionKind.COND_BRANCH,
        implicit_writes=("ra",),
        has_delay_slot=True,
    ),
    "bc1f": MipsSpec(pattern="branch_fcc", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bc1t": MipsSpec(pattern="branch_fcc", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bc1fl": MipsSpec(pattern="branch_fcc", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    "bc1tl": MipsSpec(pattern="branch_fcc", kind=InstructionKind.COND_BRANCH, has_delay_slot=True),
    # MIPS R6 compact branches (no delay slot)
    "bc": MipsSpec(pattern="branch_0reg", kind=InstructionKind.JUMP, has_delay_slot=False),
    "balc": MipsSpec(
        pattern="branch_0reg",
        kind=InstructionKind.CALL,
        implicit_writes=("ra",),
        has_delay_slot=False,
    ),
    "beqzc": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=False),
    "bnezc": MipsSpec(pattern="branch_1reg", kind=InstructionKind.COND_BRANCH, has_delay_slot=False),
    "jic": MipsSpec(pattern="jr", kind=InstructionKind.INDIRECT_JUMP, has_delay_slot=False),
    "jialc": MipsSpec(
        pattern="jalr",
        kind=InstructionKind.INDIRECT_CALL,
        implicit_writes=("ra",),
        has_delay_slot=False,
    ),
    # Traps
    "teq": MipsSpec(pattern="trap_reg", kind=InstructionKind.TRAP),
    "tne": MipsSpec(pattern="trap_reg", kind=InstructionKind.TRAP),
    "tge": MipsSpec(pattern="trap_reg", kind=InstructionKind.TRAP),
    "tgeu": MipsSpec(pattern="trap_reg", kind=InstructionKind.TRAP),
    "tlt": MipsSpec(pattern="trap_reg", kind=InstructionKind.TRAP),
    "tltu": MipsSpec(pattern="trap_reg", kind=InstructionKind.TRAP),
    "teqi": MipsSpec(pattern="trap_imm", kind=InstructionKind.TRAP),
    "tnei": MipsSpec(pattern="trap_imm", kind=InstructionKind.TRAP),
    "tgei": MipsSpec(pattern="trap_imm", kind=InstructionKind.TRAP),
    "tlti": MipsSpec(pattern="trap_imm", kind=InstructionKind.TRAP),
    "break": MipsSpec(pattern="opt_imm", kind=InstructionKind.TRAP),
    "sdbbp": MipsSpec(pattern="opt_imm", kind=InstructionKind.TRAP),
    # System / misc
    "syscall": MipsSpec(pattern="opt_imm"),
    "sync": MipsSpec(pattern="opt_imm"),
    "nop": MipsSpec(pattern="none"),
    "ehb": MipsSpec(pattern="none"),
    "pause": MipsSpec(pattern="none"),
}

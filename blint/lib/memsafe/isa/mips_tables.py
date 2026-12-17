"""Register and instruction semantics tables for MIPS32 and MIPS64."""

from __future__ import annotations

from dataclasses import dataclass, replace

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
    if family.startswith("fcc") or family == "fcsr":
        return RegisterUse(name=f"${family}", family=family, width=0, implicit=True)
    return RegisterUse(name=family, family=family, width=reg_width, implicit=True)


def lookup_mips_structured_register(
    asm_name: str, reg_width: int = 64, *, implicit: bool = False, llvm_name: str = ""
) -> RegisterUse | None:
    """Map a register of nyxstone's structured result to the operand model.

    ``asm_name`` is the register spelling the instruction printer uses
    (``$sp``, ``$a0``, ``$f0``, ``$fcc0``). The fork's ``HI0`` and ``LO0``
    are the model's ``hi`` and ``lo``. The whole accumulator ``$ac0``..``$ac3``
    that ``mfhi`` and ``mflo`` read is outside the model, which takes
    the half from the semantics table; the builder drops it.

    ``llvm_name`` is the fork's register name. It separates registers that
    print alike: FCR31 (the FP control register, ``$fcsr`` on the model)
    prints as ``$31`` like the return address, and the hardware register
    ``HWR29`` of ``rdhwr`` prints as ``$29`` like ``$gp``.
    """
    name = (asm_name or "").strip().lower()
    if not name:
        return None
    if llvm_name == "FCR31":
        return RegisterUse(name="$fcsr", family="fcsr", width=0, implicit=implicit)
    if llvm_name in ("HI0", "LO0"):
        # The two halves of the accumulator the multiply, divide and
        # multiply-accumulate forms use.
        family = llvm_name[:2].lower()
        return RegisterUse(name=family, family=family, width=reg_width, implicit=implicit)
    if llvm_name.startswith("HWR") and llvm_name[3:].isnumeric():
        family = f"hwr{llvm_name[3:]}"
        return RegisterUse(name=family, family=family, width=reg_width, implicit=implicit)
    if name.startswith("$ac") or llvm_name.startswith("COP"):
        # The accumulators and the coprocessor 2 registers (COP2N prints as
        # $N, like the general-purpose register N) are outside the model.
        return None
    reg = lookup_mips_register(name, reg_width)
    if reg is None:
        return None
    return RegisterUse(name=reg.name, family=reg.family, width=reg.width, implicit=implicit)


@dataclass(frozen=True)
class MipsSpec:
    """Semantics entry for a single MIPS mnemonic.

    ``partial`` is ``"left"`` for ``lwl``/``ldl``/``swl``/``sdl`` and
    ``"right"`` for ``lwr``/``ldr``/``swr``/``sdr``; the parser turns it into
    ``MemoryAccess.partial_word`` for the target's byte order. ``signed``
    marks loads that sign-extend when narrower than the register.
    ``conditional`` marks traps and calls that may fall through.
    """

    pattern: str
    kind: InstructionKind = InstructionKind.OTHER
    mem_width: int | None = None
    implicit_reads: tuple[str, ...] = ()
    implicit_writes: tuple[str, ...] = ()
    has_delay_slot: bool = False
    # Branch-likely: the delay slot executes only when the branch is taken.
    annuls_delay_slot: bool = False
    partial: str | None = None
    signed: bool = False
    conditional: bool = False


def _load(width: int, signed: bool = False) -> MipsSpec:
    return MipsSpec(pattern="load", mem_width=width, signed=signed)


def _load_partial(width: int, side: str) -> MipsSpec:
    return MipsSpec(pattern="load_partial", mem_width=width, partial=side)


def _store(width: int, partial: str | None = None) -> MipsSpec:
    return MipsSpec(pattern="store", mem_width=width, partial=partial)


def _store_cond(width: int) -> MipsSpec:
    return MipsSpec(pattern="store_cond", mem_width=width)


def _cond_branch(pattern: str, *, delay_slot: bool = True) -> MipsSpec:
    return MipsSpec(pattern=pattern, kind=InstructionKind.COND_BRANCH, has_delay_slot=delay_slot)


def _cond_call(pattern: str) -> MipsSpec:
    return MipsSpec(
        pattern=pattern,
        kind=InstructionKind.CALL,
        implicit_writes=("ra",),
        has_delay_slot=True,
        conditional=True,
    )


def _cond_trap(pattern: str) -> MipsSpec:
    return MipsSpec(pattern=pattern, kind=InstructionKind.TRAP, conditional=True)


# Register traps whose condition holds when both operands are the same
# register: ``teq $zero, $zero`` is how gcc and LLVM spell an
# unconditional trap (``__builtin_trap``).
_REFLEXIVE_TRAPS = frozenset({"teq", "tge", "tgeu"})


def trap_always_taken(mnemonic: str, operand_families: list[str]) -> bool:
    """True for a register trap that compares a register with itself and always traps."""
    return (
        mnemonic in _REFLEXIVE_TRAPS
        and len(operand_families) == 2
        and operand_families[0] == operand_families[1]
    )


_HILO = ("hi", "lo")
# The FP control register (FCR31, the FCSR): arithmetic that rounds reads its
# rounding mode and exception enables.
_FCSR = ("fcsr",)


MIPS_SPECS: dict[str, MipsSpec] = {
    # Loads. lb/lh sign-extend into the register, and on MIPS64 so do lw and
    # ll; the parser drops the flag where the load fills the register.
    "lb": _load(1, signed=True),
    "lbu": _load(1),
    "lh": _load(2, signed=True),
    "lhu": _load(2),
    "lw": _load(4, signed=True),
    "lwu": _load(4),
    "ll": _load(4, signed=True),
    "lwl": _load_partial(4, "left"),
    "lwr": _load_partial(4, "right"),
    "lwc1": _load(4),
    "lwxc1": _load(4),
    "ld": _load(8),
    "lld": _load(8),
    "ldl": _load_partial(8, "left"),
    "ldr": _load_partial(8, "right"),
    "ldc1": _load(8),
    "ldxc1": _load(8),
    # Stores
    "sb": _store(1),
    "sh": _store(2),
    "sw": _store(4),
    "swl": _store(4, "left"),
    "swr": _store(4, "right"),
    "swc1": _store(4),
    "swxc1": _store(4),
    "sd": _store(8),
    "sdl": _store(8, "left"),
    "sdr": _store(8, "right"),
    "sdc1": _store(8),
    "sdxc1": _store(8),
    "sc": _store_cond(4),
    "scd": _store_cond(8),
    # Prefetch hint: pref hint, disp(base)
    "pref": MipsSpec(pattern="pref"),
    # Arithmetic & logical (3-register)
    "add": MipsSpec(pattern="dst_src_src"),
    "addu": MipsSpec(pattern="dst_src_src"),
    "dadd": MipsSpec(pattern="dst_src_src"),
    "daddu": MipsSpec(pattern="dst_src_src"),
    # The MIPS64 unsigned byte add, in the Octeon builds of the corpus.
    "baddu": MipsSpec(pattern="dst_src_src"),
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
    "mul": MipsSpec(pattern="dst_src_src", implicit_writes=_HILO),
    # Conditional moves: the destination keeps its value when the condition
    # fails, so it is read as well as written.
    "movn": MipsSpec(pattern="cmov"),
    "movz": MipsSpec(pattern="cmov"),
    "movf": MipsSpec(pattern="cmov"),
    "movt": MipsSpec(pattern="cmov"),
    **{
        f"{op}.{fmt}": MipsSpec(pattern="cmov")
        for op in ("movn", "movz", "movf", "movt")
        for fmt in ("s", "d")
    },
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
    # The +32 forms record the encoded 5-bit shift field (``dsll32 $4, $5, 3``
    # shifts by 35 and records 3), the same encoded-field rule as every other
    # immediate.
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
    # lui's immediate is stored as the value written to rt (see the parser).
    "lui": MipsSpec(pattern="lui"),
    "li": MipsSpec(pattern="dst_imm"),
    # Read a hardware register (rdhwr $3, $29 reads the TLS pointer).
    "rdhwr": MipsSpec(pattern="rdhwr"),
    # Multiply / divide & HI/LO transfers
    "mult": MipsSpec(pattern="src_src", implicit_writes=_HILO),
    "multu": MipsSpec(pattern="src_src", implicit_writes=_HILO),
    "dmult": MipsSpec(pattern="src_src", implicit_writes=_HILO),
    "dmultu": MipsSpec(pattern="src_src", implicit_writes=_HILO),
    "madd": MipsSpec(pattern="src_src", implicit_reads=_HILO, implicit_writes=_HILO),
    "maddu": MipsSpec(pattern="src_src", implicit_reads=_HILO, implicit_writes=_HILO),
    "msub": MipsSpec(pattern="src_src", implicit_reads=_HILO, implicit_writes=_HILO),
    "msubu": MipsSpec(pattern="src_src", implicit_reads=_HILO, implicit_writes=_HILO),
    "div": MipsSpec(pattern="div_op", implicit_writes=_HILO),
    "divu": MipsSpec(pattern="div_op", implicit_writes=_HILO),
    "ddiv": MipsSpec(pattern="div_op", implicit_writes=_HILO),
    "ddivu": MipsSpec(pattern="div_op", implicit_writes=_HILO),
    "mfhi": MipsSpec(pattern="dst", implicit_reads=("hi",)),
    "mflo": MipsSpec(pattern="dst", implicit_reads=("lo",)),
    "mthi": MipsSpec(pattern="src", implicit_writes=("hi",)),
    "mtlo": MipsSpec(pattern="src", implicit_writes=("lo",)),
    # Coprocessor 1 (FP) transfers & arithmetic
    "mfc1": MipsSpec(pattern="dst_src"),
    "dmfc1": MipsSpec(pattern="dst_src"),
    "mfhc1": MipsSpec(pattern="dst_src"),
    "mtc1": MipsSpec(pattern="mtc"),
    # Coprocessor 2 transfers. The Octeon COP2 crypto units are addressed by
    # a selector immediate, not by a register, so the printed second operand
    # is a number; dmtc2 moves the general register into the unit, dmfc2
    # reads it back.
    "dmtc2": MipsSpec(pattern="mtc2_imm"),
    "mtc2": MipsSpec(pattern="mtc2_imm"),
    "dmfc2": MipsSpec(pattern="mfc2_imm"),
    "mfc2": MipsSpec(pattern="mfc2_imm"),
    "dmtc1": MipsSpec(pattern="mtc"),
    "mthc1": MipsSpec(pattern="mtc"),
    "mov.s": MipsSpec(pattern="dst_src"),
    "mov.d": MipsSpec(pattern="dst_src"),
    "abs.s": MipsSpec(pattern="dst_src"),
    "abs.d": MipsSpec(pattern="dst_src"),
    "neg.s": MipsSpec(pattern="dst_src"),
    "neg.d": MipsSpec(pattern="dst_src"),
    "sqrt.s": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "sqrt.d": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.d.s": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.s.d": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.s.w": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.d.w": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.w.s": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.w.d": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.l.s": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.l.d": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.s.l": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "cvt.d.l": MipsSpec(pattern="dst_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "trunc.w.s": MipsSpec(pattern="dst_src", implicit_writes=_FCSR),
    "trunc.w.d": MipsSpec(pattern="dst_src", implicit_writes=_FCSR),
    "trunc.l.s": MipsSpec(pattern="dst_src", implicit_writes=_FCSR),
    "trunc.l.d": MipsSpec(pattern="dst_src", implicit_writes=_FCSR),
    "add.s": MipsSpec(pattern="dst_src_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "add.d": MipsSpec(pattern="dst_src_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "sub.s": MipsSpec(pattern="dst_src_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "sub.d": MipsSpec(pattern="dst_src_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "mul.s": MipsSpec(pattern="dst_src_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "mul.d": MipsSpec(pattern="dst_src_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "div.s": MipsSpec(pattern="dst_src_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    "div.d": MipsSpec(pattern="dst_src_src", implicit_reads=_FCSR, implicit_writes=_FCSR),
    **{
        f"{op}.{fmt}": MipsSpec(pattern="dst_3src", implicit_reads=_FCSR, implicit_writes=_FCSR)
        for op in ("madd", "msub", "nmadd", "nmsub")
        for fmt in ("s", "d")
    },
    # FP comparisons
    **{
        f"c.{cond}.{fmt}": MipsSpec(pattern="fp_cmp", implicit_writes=_FCSR)
        for cond in (
            "f",
            "un",
            "eq",
            "ueq",
            "olt",
            "ult",
            "ole",
            "ule",
            "sf",
            "ngle",
            "seq",
            "ngl",
            "lt",
            "nge",
            "le",
            "ngt",
        )
        for fmt in ("s", "d")
    },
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
    "jr.hb": MipsSpec(pattern="jr", kind=InstructionKind.INDIRECT_JUMP, has_delay_slot=True),
    "jalr": MipsSpec(pattern="jalr", kind=InstructionKind.INDIRECT_CALL, has_delay_slot=True),
    "jalr.hb": MipsSpec(pattern="jalr", kind=InstructionKind.INDIRECT_CALL, has_delay_slot=True),
    # Conditional branches (with delay slot). The branch-likely forms (``l``
    # suffix) annul the delay slot when the branch is not taken.
    "beq": _cond_branch("branch_2reg"),
    "bne": _cond_branch("branch_2reg"),
    "beql": _cond_branch("branch_2reg"),
    "bnel": _cond_branch("branch_2reg"),
    "beqz": _cond_branch("branch_1reg"),
    "bnez": _cond_branch("branch_1reg"),
    "beqzl": _cond_branch("branch_1reg"),
    "bnezl": _cond_branch("branch_1reg"),
    "bgez": _cond_branch("branch_1reg"),
    "bgtz": _cond_branch("branch_1reg"),
    "blez": _cond_branch("branch_1reg"),
    "bltz": _cond_branch("branch_1reg"),
    "bgezl": _cond_branch("branch_1reg"),
    "bgtzl": _cond_branch("branch_1reg"),
    "blezl": _cond_branch("branch_1reg"),
    "bltzl": _cond_branch("branch_1reg"),
    # Conditional calls: ra is written whether or not the branch is taken.
    "bgezal": _cond_call("branch_1reg"),
    "bltzal": _cond_call("branch_1reg"),
    "bgezall": _cond_call("branch_1reg"),
    "bltzall": _cond_call("branch_1reg"),
    "bc1f": _cond_branch("branch_fcc"),
    "bc1t": _cond_branch("branch_fcc"),
    "bc1fl": _cond_branch("branch_fcc"),
    "bc1tl": _cond_branch("branch_fcc"),
    # MIPS R6 compact branches (no delay slot)
    "bc": MipsSpec(pattern="branch_0reg", kind=InstructionKind.JUMP, has_delay_slot=False),
    "balc": MipsSpec(
        pattern="branch_0reg",
        kind=InstructionKind.CALL,
        implicit_writes=("ra",),
        has_delay_slot=False,
    ),
    "beqzc": _cond_branch("branch_1reg", delay_slot=False),
    "bnezc": _cond_branch("branch_1reg", delay_slot=False),
    "jic": MipsSpec(pattern="jr", kind=InstructionKind.INDIRECT_JUMP, has_delay_slot=False),
    "jialc": MipsSpec(
        pattern="jalr",
        kind=InstructionKind.INDIRECT_CALL,
        implicit_writes=("ra",),
        has_delay_slot=False,
    ),
    # Conditional traps
    "teq": _cond_trap("trap_reg"),
    "tne": _cond_trap("trap_reg"),
    "tge": _cond_trap("trap_reg"),
    "tgeu": _cond_trap("trap_reg"),
    "tlt": _cond_trap("trap_reg"),
    "tltu": _cond_trap("trap_reg"),
    "teqi": _cond_trap("trap_imm"),
    "tnei": _cond_trap("trap_imm"),
    "tgei": _cond_trap("trap_imm"),
    "tgeiu": _cond_trap("trap_imm"),
    "tlti": _cond_trap("trap_imm"),
    "tltiu": _cond_trap("trap_imm"),
    # Unconditional traps
    "break": MipsSpec(pattern="opt_imm", kind=InstructionKind.TRAP),
    "sdbbp": MipsSpec(pattern="opt_imm", kind=InstructionKind.TRAP),
    # System / misc
    "syscall": MipsSpec(pattern="opt_imm"),
    "sync": MipsSpec(pattern="opt_imm"),
    "nop": MipsSpec(pattern="none"),
    "ssnop": MipsSpec(pattern="none"),
    "ehb": MipsSpec(pattern="none"),
    "pause": MipsSpec(pattern="none"),
}

# The branch-likely forms annul their delay slot when the branch is not
# taken: the slot instruction runs on the taken path only.
_BRANCH_LIKELY = (
    "beql", "bnel", "beqzl", "bnezl", "bgezl", "bgtzl", "blezl", "bltzl",
    "bgezall", "bltzall", "bc1fl", "bc1tl",
)
for _name in _BRANCH_LIKELY:
    MIPS_SPECS[_name] = replace(MIPS_SPECS[_name], annuls_delay_slot=True)

"""Register and instruction semantics tables for PowerPC 64 LE (ppc64le)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, replace

from blint.lib.memsafe.isa.model import InstructionKind, RegisterUse


def make_ppc64_gpr(token: str) -> RegisterUse | None:
    """Resolve a PPC64 GPR token (``0``..``31`` or ``r0``..``r31``)."""
    s = (token or "").strip().lower()
    if not s:
        return None
    if s.startswith("r") and s[1:].isdigit():
        num = int(s[1:])
    elif s.isdigit():
        num = int(s)
    else:
        return None
    if 0 <= num <= 31:
        name = f"r{num}"
        return RegisterUse(name=name, family=name, width=64)
    return None


def make_ppc64_fpr(token: str) -> RegisterUse | None:
    """Resolve a PPC64 FPR token (``0``..``31`` or ``f0``..``f31`` -> ``vs0``..``vs31``)."""
    s = (token or "").strip().lower()
    if not s:
        return None
    if s.startswith("f") and s[1:].isdigit():
        num = int(s[1:])
    elif s.isdigit():
        num = int(s)
    else:
        return None
    if 0 <= num <= 31:
        return RegisterUse(name=f"f{num}", family=f"vs{num}", width=64)
    return None


def make_ppc64_vr(token: str) -> RegisterUse | None:
    """Resolve an Altivec VR token (``0``..``31`` or ``v0``..``v31``) to ``vs32``..``vs63``."""
    s = (token or "").strip().lower()
    if not s:
        return None
    if s.startswith("v") and s[1:].isdigit():
        num = int(s[1:])
    elif s.isdigit():
        num = int(s)
    else:
        return None
    if 0 <= num <= 31:
        return RegisterUse(name=f"v{num}", family=f"vs{32 + num}", width=128)
    return None


def make_ppc64_vsr(token: str) -> RegisterUse | None:
    """Resolve a PPC64 VSX VSR token (``0``..``63`` or ``vs0``..``vs63``)."""
    s = (token or "").strip().lower()
    if not s:
        return None
    if s.startswith("vs") and s[2:].isdigit():
        num = int(s[2:])
    elif s.isdigit():
        num = int(s)
    else:
        return None
    if 0 <= num <= 63:
        name = f"vs{num}"
        return RegisterUse(name=name, family=name, width=128)
    return None


def make_ppc64_cr_field(token: str) -> RegisterUse | None:
    """Resolve a PPC64 CR field token (``0``..``7`` or ``cr0``..``cr7`` -> family ``cr``)."""
    s = (token or "").strip().lower()
    if not s:
        return None
    if s.startswith("cr") and s[2:].isdigit():
        num = int(s[2:])
    elif s.isdigit():
        num = int(s)
    else:
        return None
    if 0 <= num <= 7:
        return RegisterUse(name=f"cr{num}", family="cr", width=0)
    return None


def make_ppc64_cr_bit(token: str) -> RegisterUse | None:
    """Resolve a PPC64 CR bit index (``0``..``31`` -> ``cr{bit // 4}``, family ``cr``)."""
    s = (token or "").strip().lower()
    if not s:
        return None
    if s.isdigit():
        num = int(s)
        if 0 <= num <= 31:
            return RegisterUse(name=f"cr{num // 4}", family="cr", width=0)
    return make_ppc64_cr_field(s)


# The CR field an instruction writes without naming it: CR0 for the fixed-point
# record forms and the store-conditional forms, CR1 for the floating-point record
# forms, CR6 for the vector compare record forms (Power ISA 3.0B, 1.3.2 and 4.3.1).
_IMPLICIT_CR_FIELDS = frozenset({"cr0", "cr1", "cr6"})
RECORD_CR_FIELD_BY_CLASS: dict[str, str] = {"gpr": "cr0", "fpr": "cr1", "vr": "cr6", "vsr": "cr6"}


def make_implicit_ppc64_reg(family: str) -> RegisterUse:
    """Construct an implicit ``RegisterUse`` for PPC64 special registers."""
    if family == "cr":
        return RegisterUse(name="cr", family="cr", width=0, implicit=True)
    if family in _IMPLICIT_CR_FIELDS:
        return RegisterUse(name=family, family="cr", width=0, implicit=True)
    return RegisterUse(name=family, family=family, width=64, implicit=True)


_CR_BIT_NAME = re.compile(r"^CR([0-7])(LT|GT|EQ|UN)$")
_CR_BIT_OFFSET = {"LT": 0, "GT": 1, "EQ": 2, "UN": 3}


def ppc64_cr_bit_index(llvm_name: str) -> int | None:
    """The CR bit number (0-31) an LLVM CR bit register names (``CR3EQ`` is 14)."""
    match = _CR_BIT_NAME.match((llvm_name or "").strip().upper())
    if match is None:
        return None
    return int(match.group(1)) * 4 + _CR_BIT_OFFSET[match.group(2)]


def ppc64_ocr_mask(llvm_name: str) -> int | None:
    """The one-hot FXM mask of ``mfocrf``/``mtocrf`` for the CR field ``CRn`` it names."""
    match = re.match(r"^CR([0-7])$", (llvm_name or "").strip().upper())
    return None if match is None else 0x80 >> int(match.group(1))


# LLVM register spellings the PPC64 operand model does not carry: the
# rounding-mode pseudo register that the branch instructions read, the
# vector-status and save registers, and the timebase.
_PPC64_UNMODELLED_LLVM_REGS: frozenset[str] = frozenset(
    {"**rounding mode**", "vscr", "vrsave", "tb"}
)


def lookup_ppc64_structured_register(
    asm_name: str, *, llvm_name: str = "", implicit: bool = False
) -> RegisterUse | None:
    """Map a register of nyxstone's structured result to the operand model.

    ``asm_name`` is the register spelling the instruction printer uses
    (``r3``, ``f0``, ``vs4``, ``lr``, ``ctr``, ``xer``, ``cr0``) and
    ``llvm_name`` the name in LLVM's register table, which differs on the
    CR bits of the conditional branches: the printer prints the bit index
    (``2``), while the table names the CR field condition (``CR0EQ``).
    Returns None for registers the model does not carry (see
    ``_PPC64_UNMODELLED_LLVM_REGS``); the structured builder drops those.
    """
    name = (asm_name or "").strip().lower()
    table_name = (llvm_name or "").strip()
    if not name:
        return None
    if name in _PPC64_UNMODELLED_LLVM_REGS:
        return None
    if name == "cr":
        return RegisterUse(name="cr", family="cr", width=0, implicit=implicit)
    if name in ("lr", "ctr", "xer", "srr0", "srr1"):
        return RegisterUse(name=name, family=name, width=64, implicit=implicit)
    upper = table_name.upper()
    if upper.startswith("CR") and len(upper) > 2 and upper[2].isdigit():
        # A CR field or a CR bit: LLVM names both after their field
        # (``CR0EQ``, the bit the printer prints as ``2``, sits in CR0),
        # and the model records the field either way.
        field = make_ppc64_cr_field(str(int(upper[2])))
        if field is not None:
            return RegisterUse(name=field.name, family=field.family, width=0, implicit=implicit)
    if upper.startswith("VSR") and upper[3:].isdigit():
        # The VSX registers print under their Altivec aliases (``vs33``
        # prints as ``v1``), so the spelling comes from LLVM's table name.
        reg = make_ppc64_vsr(upper.lower())
        if reg is not None:
            return RegisterUse(
                name=reg.name, family=reg.family, width=reg.width, implicit=implicit
            )
    if name.startswith("vsp") and name[3:].isdigit():
        # The MMA pair operands (``xxaes128encp``, ``xxgfmul128gcm``) print
        # the base VSR of the even-odd pair they name (``vsp4`` is VSRs 4
        # and 5, the pair LLVM's table calls ``VSRp2``); the model records
        # that base register.
        reg = make_ppc64_vsr(name[3:])
        if reg is not None:
            return RegisterUse(
                name=reg.name, family=reg.family, width=reg.width, implicit=implicit
            )
    for make in (make_ppc64_gpr, make_ppc64_fpr, make_ppc64_vr, make_ppc64_vsr):
        reg = make(name)
        if reg is not None:
            return RegisterUse(
                name=reg.name, family=reg.family, width=reg.width, implicit=implicit
            )
    field = make_ppc64_cr_field(name)
    if field is not None:
        return RegisterUse(name=field.name, family=field.family, width=0, implicit=implicit)
    return None


@dataclass(frozen=True)
class Ppc64Spec:
    """Semantics entry for a single PPC64LE mnemonic."""

    pattern: str
    kind: InstructionKind = InstructionKind.OTHER
    mem_width: int | None = None
    reg_class: str = "gpr"
    update: bool = False
    implicit_reads: tuple[str, ...] = ()
    implicit_writes: tuple[str, ...] = ()
    # Loads that sign-extend into the 64-bit register (lha, lwa, ...).
    signed: bool = False
    # Fixed conditional flag for the spellings whose condition is in the
    # mnemonic (beqlr, bdnzlr, tweq, ...). Forms that carry BO or TO as an
    # operand work it out from the operand instead.
    conditional: bool = False
    # An absolute branch (``ba``, ``bla``, ``bta``): the printed operand is
    # the target address, not an offset from the instruction.
    absolute: bool = False
    # ``memory_incomplete`` marks ``darn``: LLVM gives the field naming the
    # random-number source a memory operand shape the fork cannot
    # decompose, and the model records no byte access for an instruction
    # that only writes its target register (Power ISA 3.0B, darn). The
    # structured builder takes the flag and fills from the operands
    # instead of refusing, the way the s390x CPACF forms do.
    memory_incomplete: bool = False


def _ld(
    width: int, reg_class: str = "gpr", update: bool = False, signed: bool = False
) -> Ppc64Spec:
    return Ppc64Spec(
        pattern="load_disp", mem_width=width, reg_class=reg_class, update=update, signed=signed
    )


def _ldx(
    width: int, reg_class: str = "gpr", update: bool = False, signed: bool = False
) -> Ppc64Spec:
    return Ppc64Spec(
        pattern="load_idx", mem_width=width, reg_class=reg_class, update=update, signed=signed
    )


def _st(width: int, reg_class: str = "gpr", update: bool = False) -> Ppc64Spec:
    return Ppc64Spec(pattern="store_disp", mem_width=width, reg_class=reg_class, update=update)


def _stx(
    width: int,
    reg_class: str = "gpr",
    update: bool = False,
    implicit_writes: tuple[str, ...] = (),
) -> Ppc64Spec:
    return Ppc64Spec(
        pattern="store_idx",
        mem_width=width,
        reg_class=reg_class,
        update=update,
        implicit_writes=implicit_writes,
    )


# Condition spellings of the extended branch and trap mnemonics.
_BRANCH_CONDITIONS = ("lt", "le", "eq", "ge", "gt", "nl", "ne", "ng", "so", "ns", "un", "nu")
_TRAP_CONDITIONS = (
    "lt",
    "le",
    "eq",
    "ge",
    "gt",
    "nl",
    "ne",
    "ng",
    "llt",
    "lle",
    "lge",
    "lgt",
    "lnl",
    "lng",
)


def _cond_register_branches() -> dict[str, Ppc64Spec]:
    """``beqlr``, ``bnectr``, ``bgtlrl``, ``beqctrl``... with an optional CR field."""
    specs: dict[str, Ppc64Spec] = {}
    for cond in _BRANCH_CONDITIONS:
        specs[f"b{cond}lr"] = Ppc64Spec(
            pattern="opt_cr",
            kind=InstructionKind.RETURN,
            implicit_reads=("lr", "cr0"),
            conditional=True,
        )
        specs[f"b{cond}lrl"] = Ppc64Spec(
            pattern="opt_cr",
            kind=InstructionKind.INDIRECT_CALL,
            implicit_reads=("lr", "cr0"),
            implicit_writes=("lr",),
            conditional=True,
        )
        specs[f"b{cond}ctr"] = Ppc64Spec(
            pattern="opt_cr",
            kind=InstructionKind.INDIRECT_JUMP,
            implicit_reads=("ctr", "cr0"),
            conditional=True,
        )
        specs[f"b{cond}ctrl"] = Ppc64Spec(
            pattern="opt_cr",
            kind=InstructionKind.INDIRECT_CALL,
            implicit_reads=("ctr", "cr0"),
            implicit_writes=("lr",),
            conditional=True,
        )
    return specs


def _trap_aliases() -> dict[str, Ppc64Spec]:
    """``tweq``, ``tdlgt``, ``twnei``, ``tdui``...; the ``u`` forms trap always."""
    specs: dict[str, Ppc64Spec] = {}
    for width in ("w", "d"):
        for cond in (*_TRAP_CONDITIONS, "u"):
            conditional = cond != "u"
            specs[f"t{width}{cond}"] = Ppc64Spec(
                pattern="trap_alias_reg", kind=InstructionKind.TRAP, conditional=conditional
            )
            specs[f"t{width}{cond}i"] = Ppc64Spec(
                pattern="trap_alias_imm", kind=InstructionKind.TRAP, conditional=conditional
            )
    return specs


# VSX register-only operations (xt, xb) and (xt, xa, xb).
_VSX_UNARY = (
    "xscvdpspn",
    "xscvspdpn",
    "xscvdpsp",
    "xscvspdp",
    "xscvsxddp",
    "xscvsxdsp",
    "xscvuxddp",
    "xscvuxdsp",
    "xscvdpsxws",
    "xscvdpsxds",
    "xscvdpuxws",
    "xscvdpuxds",
    "xsnegdp",
    "xsnabsdp",
    "xsrsp",
    "xssqrtdp",
    "xssqrtsp",
    "xsrdpi",
    "xsrdpic",
    "xsrdpim",
    "xsrdpip",
    "xsrdpiz",
    "xvcvsxwdp",
    "xvcvuxwdp",
    "xvcvsxddp",
    "xvcvuxddp",
    "xvcvdpsxws",
    "xvcvdpsxds",
    "xvcvdpuxws",
    "xvcvdpuxds",
    "xvcvdpsp",
    "xvcvspdp",
    "xvnegdp",
    "xvabsdp",
    "xvsqrtdp",
    "xxbrd",
    "xxbrw",
    "xxbrh",
    "xxbrq",
)
_VSX_BINARY = (
    "xsadddp",
    "xssubdp",
    "xsmuldp",
    "xsaddsp",
    "xssubsp",
    "xsmulsp",
    "xsdivsp",
    "xsmaxdp",
    "xsmindp",
    "xsmaxcdp",
    "xsmincdp",
    "xscpsgndp",
    "xscmpeqdp",
    "xscmpgtdp",
    "xscmpgedp",
    "xvadddp",
    "xvsubdp",
    "xvmuldp",
    "xvdivdp",
    "xvaddsp",
    "xvsubsp",
    "xvmulsp",
    "xvdivsp",
    "xvmaxdp",
    "xvmindp",
    "xvcpsgndp",
    "xvcmpeqdp",
    "xvcmpgtdp",
    "xvcmpgedp",
    "xxmrghd",
    "xxmrgld",
    "xxmrghw",
    "xxlandc",
    "xxlnor",
    "xxlorc",
    "xxleqv",
    "xxlnand",
)


PPC64_SPECS: dict[str, Ppc64Spec] = {
    # Displacement loads
    "lbz": _ld(1),
    "lbzu": _ld(1, update=True),
    "lhz": _ld(2),
    "lhzu": _ld(2, update=True),
    "lha": _ld(2, signed=True),
    "lhau": _ld(2, update=True, signed=True),
    "lwz": _ld(4),
    "lwzu": _ld(4, update=True),
    "lwa": _ld(4, signed=True),
    "ld": _ld(8),
    "ldu": _ld(8, update=True),
    "lfs": _ld(4, reg_class="fpr"),
    "lfsu": _ld(4, reg_class="fpr", update=True),
    "lfd": _ld(8, reg_class="fpr"),
    "lfdu": _ld(8, reg_class="fpr", update=True),
    # Indexed loads
    "lbzx": _ldx(1),
    "lbzux": _ldx(1, update=True),
    "lhzx": _ldx(2),
    "lhzux": _ldx(2, update=True),
    "lhax": _ldx(2, signed=True),
    "lhaux": _ldx(2, update=True, signed=True),
    "lwzx": _ldx(4),
    "lwzux": _ldx(4, update=True),
    "lwax": _ldx(4, signed=True),
    "lwaux": _ldx(4, update=True, signed=True),
    "lhbrx": _ldx(2),
    "lwbrx": _ldx(4),
    "ldbrx": _ldx(8),
    "lbarx": _ldx(1),
    "lharx": _ldx(2),
    "lwarx": _ldx(4),
    "ldx": _ldx(8),
    "ldux": _ldx(8, update=True),
    "ldarx": _ldx(8),
    "lfsx": _ldx(4, reg_class="fpr"),
    "lfdx": _ldx(8, reg_class="fpr"),
    "lfsux": _ldx(4, reg_class="fpr", update=True),
    "lfdux": _ldx(8, reg_class="fpr", update=True),
    "lfiwax": _ldx(4, reg_class="fpr", signed=True),
    "lfiwzx": _ldx(4, reg_class="fpr"),
    "lxsdx": _ldx(8, reg_class="vsr"),
    "lxsiwzx": _ldx(4, reg_class="vsr"),
    "lxsiwax": _ldx(4, reg_class="vsr", signed=True),
    "lxsspx": _ldx(4, reg_class="vsr"),
    "lxvd2x": _ldx(16, reg_class="vsr"),
    "lxvw4x": _ldx(16, reg_class="vsr"),
    "lxvx": _ldx(16, reg_class="vsr"),
    "lxvdsx": _ldx(8, reg_class="vsr"),
    "lvx": _ldx(16, reg_class="vr"),
    "lvebx": _ldx(1, reg_class="vr"),
    "lvehx": _ldx(2, reg_class="vr"),
    "lvewx": _ldx(4, reg_class="vr"),
    # Power ISA 3.0 DQ-form and DS-form VSX loads. lxsd/lxssp name a VR
    # (VSR 32-63) as their target.
    "lxv": _ld(16, reg_class="vsr"),
    "lxsd": _ld(8, reg_class="vr"),
    "lxssp": _ld(4, reg_class="vr"),
    # Load/store multiple word: rt..r31 from or to consecutive words.
    "lmw": Ppc64Spec(pattern="lmw", mem_width=4),
    "stmw": Ppc64Spec(pattern="stmw", mem_width=4),
    # Displacement stores
    "stb": _st(1),
    "stbu": _st(1, update=True),
    "sth": _st(2),
    "sthu": _st(2, update=True),
    "stw": _st(4),
    "stwu": _st(4, update=True),
    "std": _st(8),
    "stdu": _st(8, update=True),
    "stfs": _st(4, reg_class="fpr"),
    "stfsu": _st(4, reg_class="fpr", update=True),
    "stfd": _st(8, reg_class="fpr"),
    "stfdu": _st(8, reg_class="fpr", update=True),
    # Indexed stores
    "stbx": _stx(1),
    "stbux": _stx(1, update=True),
    "sthx": _stx(2),
    "sthux": _stx(2, update=True),
    "sthbrx": _stx(2),
    "stwbrx": _stx(4),
    "stdbrx": _stx(8),
    "stbcx.": _stx(1, implicit_writes=("cr0",)),
    "sthcx.": _stx(2, implicit_writes=("cr0",)),
    "stwx": _stx(4),
    "stwux": _stx(4, update=True),
    "stwcx.": _stx(4, implicit_writes=("cr0",)),
    "stdx": _stx(8),
    "stdux": _stx(8, update=True),
    "stdcx.": _stx(8, implicit_writes=("cr0",)),
    "stfsx": _stx(4, reg_class="fpr"),
    "stfdx": _stx(8, reg_class="fpr"),
    "stfsux": _stx(4, reg_class="fpr", update=True),
    "stfdux": _stx(8, reg_class="fpr", update=True),
    "stfiwx": _stx(4, reg_class="fpr"),
    "stxsdx": _stx(8, reg_class="vsr"),
    "stxsiwx": _stx(4, reg_class="vsr"),
    "stxsspx": _stx(4, reg_class="vsr"),
    "stxvd2x": _stx(16, reg_class="vsr"),
    "stxvw4x": _stx(16, reg_class="vsr"),
    "stxvx": _stx(16, reg_class="vsr"),
    "stvx": _stx(16, reg_class="vr"),
    "stvebx": _stx(1, reg_class="vr"),
    "stvehx": _stx(2, reg_class="vr"),
    "stvewx": _stx(4, reg_class="vr"),
    "stxv": _st(16, reg_class="vsr"),
    "stxsd": _st(8, reg_class="vr"),
    "stxssp": _st(4, reg_class="vr"),
    # Branches, jumps, calls, returns
    "b": Ppc64Spec(pattern="branch_target", kind=InstructionKind.JUMP),
    "bl": Ppc64Spec(
        pattern="branch_target",
        kind=InstructionKind.CALL,
        implicit_writes=("lr",),
    ),
    # bcl BO, BI, target: a call unless it is ``bcl 20, 31, .+4``, the
    # get-PC idiom, which only loads the next address into lr.
    "bcl": Ppc64Spec(
        pattern="bcl",
        kind=InstructionKind.CALL,
        implicit_writes=("lr",),
    ),
    "btl": Ppc64Spec(
        pattern="branch_bi_target",
        kind=InstructionKind.CALL,
        implicit_writes=("lr",),
        conditional=True,
    ),
    "bfl": Ppc64Spec(
        pattern="branch_bi_target",
        kind=InstructionKind.CALL,
        implicit_writes=("lr",),
        conditional=True,
    ),
    "bc": Ppc64Spec(
        pattern="branch_bo_bi_target",
        kind=InstructionKind.COND_BRANCH,
    ),
    "bt": Ppc64Spec(
        pattern="branch_bi_target",
        kind=InstructionKind.COND_BRANCH,
    ),
    "bf": Ppc64Spec(
        pattern="branch_bi_target",
        kind=InstructionKind.COND_BRANCH,
    ),
    "beq": Ppc64Spec(
        pattern="branch_opt_cr_target",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("cr0",),
    ),
    "bne": Ppc64Spec(
        pattern="branch_opt_cr_target",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("cr0",),
    ),
    "blt": Ppc64Spec(
        pattern="branch_opt_cr_target",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("cr0",),
    ),
    "bgt": Ppc64Spec(
        pattern="branch_opt_cr_target",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("cr0",),
    ),
    "ble": Ppc64Spec(
        pattern="branch_opt_cr_target",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("cr0",),
    ),
    "bge": Ppc64Spec(
        pattern="branch_opt_cr_target",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("cr0",),
    ),
    "bdnz": Ppc64Spec(
        pattern="branch_target",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("ctr",),
        implicit_writes=("ctr",),
    ),
    "bdz": Ppc64Spec(
        pattern="branch_target",
        kind=InstructionKind.COND_BRANCH,
        implicit_reads=("ctr",),
        implicit_writes=("ctr",),
    ),
    "blr": Ppc64Spec(
        pattern="none",
        kind=InstructionKind.RETURN,
        implicit_reads=("lr",),
    ),
    "blrl": Ppc64Spec(
        pattern="none",
        kind=InstructionKind.INDIRECT_CALL,
        implicit_reads=("lr",),
        implicit_writes=("lr",),
    ),
    # bclr/bcctr/bclrl/bcctrl BO, BI[, BH]: conditional unless BO says
    # "branch always"; LLVM prints beqlr as ``bclr 12, 2``.
    "bclr": Ppc64Spec(
        pattern="bc_reg",
        kind=InstructionKind.RETURN,
        implicit_reads=("lr",),
    ),
    "bclrl": Ppc64Spec(
        pattern="bc_reg",
        kind=InstructionKind.INDIRECT_CALL,
        implicit_reads=("lr",),
        implicit_writes=("lr",),
    ),
    "bcctr": Ppc64Spec(
        pattern="bc_reg",
        kind=InstructionKind.INDIRECT_JUMP,
        implicit_reads=("ctr",),
    ),
    "bcctrl": Ppc64Spec(
        pattern="bc_reg",
        kind=InstructionKind.INDIRECT_CALL,
        implicit_reads=("ctr",),
        implicit_writes=("lr",),
    ),
    "bdnzlr": Ppc64Spec(
        pattern="none",
        kind=InstructionKind.RETURN,
        implicit_reads=("lr", "ctr"),
        implicit_writes=("ctr",),
        conditional=True,
    ),
    "bdzlr": Ppc64Spec(
        pattern="none",
        kind=InstructionKind.RETURN,
        implicit_reads=("lr", "ctr"),
        implicit_writes=("ctr",),
        conditional=True,
    ),
    "bctr": Ppc64Spec(
        pattern="none",
        kind=InstructionKind.INDIRECT_JUMP,
        implicit_reads=("ctr",),
    ),
    "bctrl": Ppc64Spec(
        pattern="none",
        kind=InstructionKind.INDIRECT_CALL,
        implicit_reads=("ctr",),
        implicit_writes=("lr",),
    ),
    **_cond_register_branches(),
    # Traps: tw/td TO, ra, rb and twi/tdi TO, ra, si trap when the comparison
    # selected by TO holds; TO = 31 traps always.
    "trap": Ppc64Spec(pattern="none", kind=InstructionKind.TRAP),
    "tw": Ppc64Spec(pattern="trap_reg", kind=InstructionKind.TRAP),
    "td": Ppc64Spec(pattern="trap_reg", kind=InstructionKind.TRAP),
    "twi": Ppc64Spec(pattern="trap_imm", kind=InstructionKind.TRAP),
    "tdi": Ppc64Spec(pattern="trap_imm", kind=InstructionKind.TRAP),
    **_trap_aliases(),
    # Special register moves
    "mflr": Ppc64Spec(pattern="dst", implicit_reads=("lr",)),
    "mtlr": Ppc64Spec(pattern="src", implicit_writes=("lr",)),
    "mfctr": Ppc64Spec(pattern="dst", implicit_reads=("ctr",)),
    "mtctr": Ppc64Spec(pattern="src", implicit_writes=("ctr",)),
    "mfxer": Ppc64Spec(pattern="dst", implicit_reads=("xer",)),
    "mtxer": Ppc64Spec(pattern="src", implicit_writes=("xer",)),
    "mfcr": Ppc64Spec(pattern="dst", implicit_reads=("cr",)),
    "mtcr": Ppc64Spec(pattern="src", implicit_writes=("cr",)),
    "mfocrf": Ppc64Spec(pattern="dst_imm"),
    "mtocrf": Ppc64Spec(pattern="imm_src"),
    "mfspr": Ppc64Spec(pattern="dst_imm"),
    "mtspr": Ppc64Spec(pattern="imm_src"),
    "mcrf": Ppc64Spec(pattern="cr_2field"),
    # CR logical operations
    "crset": Ppc64Spec(pattern="cr_1bit"),
    "crclr": Ppc64Spec(pattern="cr_1bit"),
    "crmove": Ppc64Spec(pattern="cr_2bit"),
    "crnot": Ppc64Spec(pattern="cr_2bit"),
    "crand": Ppc64Spec(pattern="cr_3bit"),
    "crandc": Ppc64Spec(pattern="cr_3bit"),
    "creqv": Ppc64Spec(pattern="cr_3bit"),
    "crnand": Ppc64Spec(pattern="cr_3bit"),
    "crnor": Ppc64Spec(pattern="cr_3bit"),
    "cror": Ppc64Spec(pattern="cr_3bit"),
    "crorc": Ppc64Spec(pattern="cr_3bit"),
    "crxor": Ppc64Spec(pattern="cr_3bit"),
    # Comparisons
    "cmpd": Ppc64Spec(pattern="cmp_reg"),
    "cmpld": Ppc64Spec(pattern="cmp_reg"),
    "cmpw": Ppc64Spec(pattern="cmp_reg"),
    "cmplw": Ppc64Spec(pattern="cmp_reg"),
    "cmpdi": Ppc64Spec(pattern="cmp_imm"),
    "cmpldi": Ppc64Spec(pattern="cmp_imm"),
    "cmpwi": Ppc64Spec(pattern="cmp_imm"),
    "cmplwi": Ppc64Spec(pattern="cmp_imm"),
    "fcmpu": Ppc64Spec(pattern="cmp_reg", reg_class="fpr"),
    "xscmpudp": Ppc64Spec(pattern="cmp_reg", reg_class="vsr"),
    # GPR 2-operand (dst, imm)
    "li": Ppc64Spec(pattern="dst_imm"),
    # lis rt, si / addis rt, ra, si add si << 16; the immediate holds that
    # shifted value.
    "lis": Ppc64Spec(pattern="lis"),
    # GPR 2-operand (dst, src)
    "mr": Ppc64Spec(pattern="dst_src"),
    "neg": Ppc64Spec(pattern="dst_src"),
    "not": Ppc64Spec(pattern="dst_src"),
    "extsb": Ppc64Spec(pattern="dst_src"),
    "extsh": Ppc64Spec(pattern="dst_src"),
    "extsw": Ppc64Spec(pattern="dst_src"),
    "cntlzw": Ppc64Spec(pattern="dst_src"),
    "cntlzd": Ppc64Spec(pattern="dst_src"),
    "popcntw": Ppc64Spec(pattern="dst_src"),
    "popcntd": Ppc64Spec(pattern="dst_src"),
    "addze": Ppc64Spec(pattern="dst_src", implicit_reads=("xer",), implicit_writes=("xer",)),
    "addme": Ppc64Spec(pattern="dst_src", implicit_reads=("xer",), implicit_writes=("xer",)),
    "subfze": Ppc64Spec(pattern="dst_src", implicit_reads=("xer",), implicit_writes=("xer",)),
    "subfme": Ppc64Spec(pattern="dst_src", implicit_reads=("xer",), implicit_writes=("xer",)),
    # GPR 3-operand (dst, src1, src2)
    "add": Ppc64Spec(pattern="dst_src_src"),
    "addc": Ppc64Spec(pattern="dst_src_src", implicit_writes=("xer",)),
    "adde": Ppc64Spec(pattern="dst_src_src", implicit_reads=("xer",), implicit_writes=("xer",)),
    "sub": Ppc64Spec(pattern="dst_src_src"),
    "subf": Ppc64Spec(pattern="dst_src_src"),
    "subc": Ppc64Spec(pattern="dst_src_src", implicit_writes=("xer",)),
    "subfc": Ppc64Spec(pattern="dst_src_src", implicit_writes=("xer",)),
    "subfe": Ppc64Spec(pattern="dst_src_src", implicit_reads=("xer",), implicit_writes=("xer",)),
    "mulld": Ppc64Spec(pattern="dst_src_src"),
    "mullw": Ppc64Spec(pattern="dst_src_src"),
    "mulhd": Ppc64Spec(pattern="dst_src_src"),
    "mulhdu": Ppc64Spec(pattern="dst_src_src"),
    "mulhw": Ppc64Spec(pattern="dst_src_src"),
    "mulhwu": Ppc64Spec(pattern="dst_src_src"),
    "divd": Ppc64Spec(pattern="dst_src_src"),
    "divdu": Ppc64Spec(pattern="dst_src_src"),
    "divw": Ppc64Spec(pattern="dst_src_src"),
    "divwu": Ppc64Spec(pattern="dst_src_src"),
    "and": Ppc64Spec(pattern="dst_src_src"),
    "andc": Ppc64Spec(pattern="dst_src_src"),
    "or": Ppc64Spec(pattern="dst_src_src"),
    "orc": Ppc64Spec(pattern="dst_src_src"),
    "xor": Ppc64Spec(pattern="dst_src_src"),
    "nand": Ppc64Spec(pattern="dst_src_src"),
    "nor": Ppc64Spec(pattern="dst_src_src"),
    "eqv": Ppc64Spec(pattern="dst_src_src"),
    "sld": Ppc64Spec(pattern="dst_src_src"),
    "srd": Ppc64Spec(pattern="dst_src_src"),
    "srad": Ppc64Spec(pattern="dst_src_src", implicit_writes=("xer",)),
    "slw": Ppc64Spec(pattern="dst_src_src"),
    "srw": Ppc64Spec(pattern="dst_src_src"),
    "sraw": Ppc64Spec(pattern="dst_src_src", implicit_writes=("xer",)),
    "rotld": Ppc64Spec(pattern="dst_src_src"),
    "rotlw": Ppc64Spec(pattern="dst_src_src"),
    "cmpb": Ppc64Spec(pattern="dst_src_src"),
    # Integer select
    # isel rt, ra, rb, bc: rt = CR[bc] ? (ra|0) : rb. RA = 0 selects the
    # constant 0, not r0. iselgt/iseleq/isellt test the bits of cr0.
    "iselgt": Ppc64Spec(pattern="isel_alias"),
    "iseleq": Ppc64Spec(pattern="isel_alias"),
    "isellt": Ppc64Spec(pattern="isel_alias"),
    "isel": Ppc64Spec(pattern="isel"),
    # GPR 3-operand (dst, src, imm)
    "addi": Ppc64Spec(pattern="dst_src_imm"),
    "addis": Ppc64Spec(pattern="addis"),
    "addic": Ppc64Spec(pattern="dst_src_imm", implicit_writes=("xer",)),
    "subfic": Ppc64Spec(pattern="dst_src_imm", implicit_writes=("xer",)),
    "mulli": Ppc64Spec(pattern="dst_src_imm"),
    "andi.": Ppc64Spec(pattern="dst_src_imm", implicit_writes=("cr0",)),
    "andis.": Ppc64Spec(pattern="dst_src_imm", implicit_writes=("cr0",)),
    "ori": Ppc64Spec(pattern="dst_src_imm"),
    "oris": Ppc64Spec(pattern="dst_src_imm"),
    "xori": Ppc64Spec(pattern="dst_src_imm"),
    "xoris": Ppc64Spec(pattern="dst_src_imm"),
    "sldi": Ppc64Spec(pattern="dst_src_imm"),
    "srdi": Ppc64Spec(pattern="dst_src_imm"),
    "sradi": Ppc64Spec(pattern="dst_src_imm", implicit_writes=("xer",)),
    "slwi": Ppc64Spec(pattern="dst_src_imm"),
    "srwi": Ppc64Spec(pattern="dst_src_imm"),
    "srawi": Ppc64Spec(pattern="dst_src_imm", implicit_writes=("xer",)),
    "clrldi": Ppc64Spec(pattern="dst_src_imm"),
    "clrlwi": Ppc64Spec(pattern="dst_src_imm"),
    "rotldi": Ppc64Spec(pattern="dst_src_imm"),
    "rotlwi": Ppc64Spec(pattern="dst_src_imm"),
    # Rotate & mask
    "rldicl": Ppc64Spec(pattern="dst_src_2imm"),
    "rldicr": Ppc64Spec(pattern="dst_src_2imm"),
    "rldic": Ppc64Spec(pattern="dst_src_2imm"),
    "rldimi": Ppc64Spec(pattern="dst_rw_src_2imm"),
    "rlwinm": Ppc64Spec(pattern="dst_src_3imm"),
    "rlwimi": Ppc64Spec(pattern="dst_rw_src_3imm"),
    # FPR / VSX / GPR transfers
    "mffprd": Ppc64Spec(pattern="gpr_from_fpr"),
    "mffprwz": Ppc64Spec(pattern="gpr_from_fpr"),
    "mfvsrwz": Ppc64Spec(pattern="gpr_from_vsr"),
    "mfvsrd": Ppc64Spec(pattern="gpr_from_vsr"),
    "mfvsrld": Ppc64Spec(pattern="gpr_from_vsr"),
    "mtvsrwz": Ppc64Spec(pattern="vsr_from_gpr"),
    "mtvsrwa": Ppc64Spec(pattern="vsr_from_gpr"),
    "mtfprd": Ppc64Spec(pattern="fpr_from_gpr"),
    "mtfprwz": Ppc64Spec(pattern="fpr_from_gpr"),
    "mtfprwa": Ppc64Spec(pattern="fpr_from_gpr"),
    "mtvsrd": Ppc64Spec(pattern="vsr_from_gpr"),
    # FPR arithmetic
    "fmr": Ppc64Spec(pattern="dst_src", reg_class="fpr"),
    "fcfids": Ppc64Spec(pattern="dst_src", reg_class="fpr"),
    "fdiv": Ppc64Spec(pattern="dst_src_src", reg_class="fpr"),
    "fcpsgn": Ppc64Spec(pattern="dst_src_src", reg_class="fpr"),
    # VSX instructions
    "xxswapd": Ppc64Spec(pattern="dst_src", reg_class="vsr"),
    "xscvsxdsp": Ppc64Spec(pattern="dst_src", reg_class="vsr"),
    "xscvspdpn": Ppc64Spec(pattern="dst_src", reg_class="vsr"),
    "xsabsdp": Ppc64Spec(pattern="dst_src", reg_class="vsr"),
    **{name: Ppc64Spec(pattern="dst_src", reg_class="vsr") for name in _VSX_UNARY},
    **{name: Ppc64Spec(pattern="dst_src_src", reg_class="vsr") for name in _VSX_BINARY},
    "xxspltd": Ppc64Spec(pattern="dst_src_imm", reg_class="vsr"),
    "xxland": Ppc64Spec(pattern="dst_src_src", reg_class="vsr"),
    "xxlxor": Ppc64Spec(pattern="dst_src_src", reg_class="vsr"),
    "xxlor": Ppc64Spec(pattern="dst_src_src", reg_class="vsr"),
    "xxmrglw": Ppc64Spec(pattern="dst_src_src", reg_class="vsr"),
    "xsdivdp": Ppc64Spec(pattern="dst_src_src", reg_class="vsr"),
    "xxspltw": Ppc64Spec(pattern="dst_src_imm", reg_class="vsr"),
    "xxsel": Ppc64Spec(pattern="dst_3src", reg_class="vsr"),
    "xxsldwi": Ppc64Spec(pattern="dst_2src_imm", reg_class="vsr"),
    "xxpermdi": Ppc64Spec(pattern="dst_2src_imm", reg_class="vsr"),
    # The Power ISA 3.1 VSX cryptography forms. xxeval evaluates the
    # immediate's function over three registers; the other two run AES and
    # the GHASH field multiplication over the even-odd VSR pairs, whose
    # operands print their base VSRs. The encoded function field of the
    # two XXS forms prints nowhere while the fork carries it as a 0
    # immediate, which HIDDEN_RAW_FIELDS supplies to the text parser.
    "xxeval": Ppc64Spec(pattern="dst_3src_imm", reg_class="vsr"),
    "xxaes128encp": Ppc64Spec(pattern="dst_src_src", reg_class="vsr"),
    "xxgfmul128gcm": Ppc64Spec(pattern="dst_src_src", reg_class="vsr"),
    # Altivec / VMX instructions
    "vmr": Ppc64Spec(pattern="dst_src", reg_class="vr"),
    **{
        f"vupk{half}s{size}": Ppc64Spec(pattern="dst_src", reg_class="vr")
        for half in ("h", "l")
        for size in ("b", "h", "w")
    },
    "vspltisb": Ppc64Spec(pattern="dst_imm", reg_class="vr"),
    "vspltisw": Ppc64Spec(pattern="dst_imm", reg_class="vr"),
    "vspltb": Ppc64Spec(pattern="dst_src_imm", reg_class="vr"),
    "vspltw": Ppc64Spec(pattern="dst_src_imm", reg_class="vr"),
    "vaddubm": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vadduwm": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vcmpgtub": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vcmpgtuw": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vcmpgtsb": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vsld": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vslb": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vslw": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vmrghb": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vperm": Ppc64Spec(pattern="dst_3src", reg_class="vr"),
    # Power ISA cryptography instructions. The AES cipher and S-box forms
    # (the AES category), the SHA-2 message schedule forms, the polynomial
    # multiplies and vpermxor read their source vectors and write the
    # result into the first register; the vshasigma forms carry the
    # message/round flag and the shift as two immediates. darn delivers a
    # random number into a general register and reads nothing, and is not
    # a branch; its memory_incomplete flag is described at the dataclass.
    "vcipher": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vcipherlast": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vncipher": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vncipherlast": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vsbox": Ppc64Spec(pattern="dst_src", reg_class="vr"),
    "vshasigmaw": Ppc64Spec(pattern="dst_src_2imm", reg_class="vr"),
    "vshasigmad": Ppc64Spec(pattern="dst_src_2imm", reg_class="vr"),
    "vpmsumb": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vpmsumh": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vpmsumw": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vpmsumd": Ppc64Spec(pattern="dst_src_src", reg_class="vr"),
    "vpermxor": Ppc64Spec(pattern="dst_3src", reg_class="vr"),
    "darn": Ppc64Spec(pattern="dst_imm", memory_incomplete=True),
    # Barriers & NOP
    "nop": Ppc64Spec(pattern="none"),
    "sync": Ppc64Spec(pattern="none"),
    "lwsync": Ppc64Spec(pattern="none"),
    "isync": Ppc64Spec(pattern="none"),
    "eieio": Ppc64Spec(pattern="none"),
}


_ABSOLUTE_BRANCH_PATTERNS = frozenset(
    {"branch_target", "branch_bi_target", "branch_bo_bi_target", "bcl", "branch_opt_cr_target"}
)


def lookup_ppc64_spec(mnemonic: str) -> tuple[Ppc64Spec | None, bool]:
    """Look up a mnemonic's spec as ``(spec, record_cr)``.

    Handles the ``+``/``-`` branch hints, the ``.`` record forms, and the
    absolute branch spellings (``ba``, ``bla``, ``bta``), which are the
    relative branch's name with an ``a`` appended.
    """
    spec = PPC64_SPECS.get(mnemonic)
    if spec is not None:
        return spec, False
    if mnemonic.endswith(("+", "-")):
        spec = PPC64_SPECS.get(mnemonic[:-1])
        if spec is not None:
            return spec, False
    if mnemonic.endswith("."):
        spec = PPC64_SPECS.get(mnemonic[:-1])
        if spec is not None:
            return spec, True
    if mnemonic.endswith("a"):
        spec = PPC64_SPECS.get(mnemonic[:-1])
        if spec is not None and spec.pattern in _ABSOLUTE_BRANCH_PATTERNS:
            return replace(spec, absolute=True), False
    return None, False


# The TO field of the trap mnemonics whose condition is in the name
# (Power ISA 3.0B, 3.3.13, extended mnemonics): ``tweq`` is ``tw 4, ra,
# rb``. The fork carries TO as an operand; the text parser derives it
# from the mnemonic.
_TRAP_TO_BY_CONDITION: dict[str, int] = {
    "lt": 16,
    "le": 20,
    "eq": 4,
    "ge": 12,
    "gt": 8,
    "nl": 12,
    "ne": 24,
    "ng": 20,
    "llt": 2,
    "lle": 6,
    "lge": 5,
    "lgt": 1,
    "lnl": 5,
    "lng": 6,
    "u": 31,
}


def ppc64_trap_alias_to(mnemonic: str) -> int | None:
    """The TO field a ``tw<cond>``/``td<cond>`` mnemonic (``i`` suffix: immediate form) encodes."""
    if mnemonic[:2] not in ("tw", "td"):
        return None
    cond = mnemonic[2:]
    if cond in _TRAP_TO_BY_CONDITION:
        return _TRAP_TO_BY_CONDITION[cond]
    if cond.endswith("i") and cond[:-1] in _TRAP_TO_BY_CONDITION:
        return _TRAP_TO_BY_CONDITION[cond[:-1]]
    return None


# The immediates of the rotate and shift mnemonics the printer shows in
# their short spelling, as the fields the underlying rotate instruction
# encodes (the fork carries those fields): ``slwi 3, 4, 5`` is ``rlwinm
# 3, 4, 5, 0, 26``. Each entry maps the printed amount ``n`` to them.
RAW_ROTATE_FIELDS: dict[str, Callable[[int], tuple[int, ...]]] = {
    "sldi": lambda n: (n, 63 - n),
    "srdi": lambda n: (64 - n, n),
    "slwi": lambda n: (n, 0, 31 - n),
    "srwi": lambda n: (32 - n, n, 31),
    "clrldi": lambda n: (0, n),
    "clrlwi": lambda n: (0, n, 31),
    "rotldi": lambda n: (n, 0),
    "rotlwi": lambda n: (n, 0, 31),
    # xxspltd n is xxpermdi with DM = 3n.
    "xxspltd": lambda n: (3 * n,),
}

# The fields of the mnemonics whose short spelling prints none of them
# (``rotld`` is ``rldcl`` with MB = 0, ``xxswapd`` is ``xxpermdi`` with
# DM = 2, ``sync`` is L = 0); the fork carries the fields.
HIDDEN_RAW_FIELDS: dict[str, tuple[int, ...]] = {
    "rotld": (0,),
    "rotlw": (0, 31),
    "xxswapd": (2,),
    "xxmrghd": (0,),
    "xxmrgld": (3,),
    # The fork carries the L field of sync and lwsync, the SPR field of
    # mfxer and mtxer, and the FXM mask of mtcr, none of which print.
    "sync": (0,),
    "lwsync": (1,),
    "mfxer": (1,),
    "mtxer": (1,),
    "mtcr": (255,),
    # The encoded function field of the two XXS cryptography forms prints
    # nowhere and the fork carries it as a 0 immediate operand.
    "xxaes128encp": (0,),
    "xxgfmul128gcm": (0,),
}

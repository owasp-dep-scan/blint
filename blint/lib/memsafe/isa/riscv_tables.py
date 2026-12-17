"""Register, CSR, and instruction semantics tables for RISC-V 64 (RV64GC and extensions)."""

from __future__ import annotations

from dataclasses import dataclass, replace

from blint.lib.memsafe.isa._common import parse_signed_int
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection, RegisterUse


def _build_riscv_registers() -> dict[str, tuple[str, int]]:
    regs: dict[str, tuple[str, int]] = {}
    for idx in range(32):
        regs[f"x{idx}"] = (f"x{idx}", 64)
        regs[f"f{idx}"] = (f"f{idx}", 64)
        # The vector register file the vector crypto extensions use. A
        # register's width follows VLEN, which the binary does not state, so
        # it is recorded as 0 (unknown) rather than guessed.
        regs[f"v{idx}"] = (f"v{idx}", 0)

    int_abi = {
        "zero": "x0",
        "ra": "x1",
        "sp": "x2",
        "gp": "x3",
        "tp": "x4",
        "t0": "x5",
        "t1": "x6",
        "t2": "x7",
        "s0": "x8",
        "fp": "x8",
        "s1": "x9",
        "a0": "x10",
        "a1": "x11",
        "a2": "x12",
        "a3": "x13",
        "a4": "x14",
        "a5": "x15",
        "a6": "x16",
        "a7": "x17",
        "s2": "x18",
        "s3": "x19",
        "s4": "x20",
        "s5": "x21",
        "s6": "x22",
        "s7": "x23",
        "s8": "x24",
        "s9": "x25",
        "s10": "x26",
        "s11": "x27",
        "t3": "x28",
        "t4": "x29",
        "t5": "x30",
        "t6": "x31",
    }
    for name, family in int_abi.items():
        regs[name] = (family, 64)

    fp_abi = {
        "ft0": "f0",
        "ft1": "f1",
        "ft2": "f2",
        "ft3": "f3",
        "ft4": "f4",
        "ft5": "f5",
        "ft6": "f6",
        "ft7": "f7",
        "fs0": "f8",
        "fs1": "f9",
        "fa0": "f10",
        "fa1": "f11",
        "fa2": "f12",
        "fa3": "f13",
        "fa4": "f14",
        "fa5": "f15",
        "fa6": "f16",
        "fa7": "f17",
        "fs2": "f18",
        "fs3": "f19",
        "fs4": "f20",
        "fs5": "f21",
        "fs6": "f22",
        "fs7": "f23",
        "fs8": "f24",
        "fs9": "f25",
        "fs10": "f26",
        "fs11": "f27",
        "ft8": "f28",
        "ft9": "f29",
        "ft10": "f30",
        "ft11": "f31",
    }
    for name, family in fp_abi.items():
        regs[name] = (family, 64)

    return regs


RISCV_REGISTERS: dict[str, tuple[str, int]] = _build_riscv_registers()

# Every CSR name the LLVM printer gives a 12-bit address, with that address.
# LLVM hands the structured result the address, and the model records the
# name the printer uses; an address without a name stays numeric.
RISCV_CSR_ADDRESSES: dict[str, int] = {
    "fflags": 0x001,
    "frm": 0x002,
    "fcsr": 0x003,
    "vstart": 0x008,
    "vxsat": 0x009,
    "vxrm": 0x00A,
    "vcsr": 0x00F,
    "ssp": 0x011,
    "seed": 0x015,
    "jvt": 0x017,
    "sstatus": 0x100,
    "sie": 0x104,
    "stvec": 0x105,
    "scounteren": 0x106,
    "senvcfg": 0x10A,
    "sstateen0": 0x10C,
    "sstateen1": 0x10D,
    "sstateen2": 0x10E,
    "sstateen3": 0x10F,
    "scountinhibit": 0x120,
    "sscratch": 0x140,
    "sepc": 0x141,
    "scause": 0x142,
    "stval": 0x143,
    "sip": 0x144,
    "stimecmp": 0x14D,
    "sctrctl": 0x14E,
    "sctrstatus": 0x14F,
    "siselect": 0x150,
    "sireg": 0x151,
    "sireg2": 0x152,
    "sireg3": 0x153,
    "sireg4": 0x155,
    "sireg5": 0x156,
    "sireg6": 0x157,
    "stopei": 0x15C,
    "sctrdepth": 0x15F,
    "satp": 0x180,
    "srmcfg": 0x181,
    "vsstatus": 0x200,
    "vsie": 0x204,
    "vstvec": 0x205,
    "vsscratch": 0x240,
    "vsepc": 0x241,
    "vscause": 0x242,
    "vstval": 0x243,
    "vsip": 0x244,
    "vstimecmp": 0x24D,
    "vsctrctl": 0x24E,
    "vsiselect": 0x250,
    "vsireg": 0x251,
    "vsireg2": 0x252,
    "vsireg3": 0x253,
    "vsireg4": 0x255,
    "vsireg5": 0x256,
    "vsireg6": 0x257,
    "vstopei": 0x25C,
    "vsatp": 0x280,
    "mstatus": 0x300,
    "misa": 0x301,
    "medeleg": 0x302,
    "mideleg": 0x303,
    "mie": 0x304,
    "mtvec": 0x305,
    "mcounteren": 0x306,
    "mvien": 0x308,
    "mvip": 0x309,
    "menvcfg": 0x30A,
    "mstateen0": 0x30C,
    "mstateen1": 0x30D,
    "mstateen2": 0x30E,
    "mstateen3": 0x30F,
    "mcountinhibit": 0x320,
    "mcyclecfg": 0x321,
    "minstretcfg": 0x322,
    "mhpmevent3": 0x323,
    "mhpmevent4": 0x324,
    "mhpmevent5": 0x325,
    "mhpmevent6": 0x326,
    "mhpmevent7": 0x327,
    "mhpmevent8": 0x328,
    "mhpmevent9": 0x329,
    "mhpmevent10": 0x32A,
    "mhpmevent11": 0x32B,
    "mhpmevent12": 0x32C,
    "mhpmevent13": 0x32D,
    "mhpmevent14": 0x32E,
    "mhpmevent15": 0x32F,
    "mhpmevent16": 0x330,
    "mhpmevent17": 0x331,
    "mhpmevent18": 0x332,
    "mhpmevent19": 0x333,
    "mhpmevent20": 0x334,
    "mhpmevent21": 0x335,
    "mhpmevent22": 0x336,
    "mhpmevent23": 0x337,
    "mhpmevent24": 0x338,
    "mhpmevent25": 0x339,
    "mhpmevent26": 0x33A,
    "mhpmevent27": 0x33B,
    "mhpmevent28": 0x33C,
    "mhpmevent29": 0x33D,
    "mhpmevent30": 0x33E,
    "mhpmevent31": 0x33F,
    "mscratch": 0x340,
    "mepc": 0x341,
    "mcause": 0x342,
    "mtval": 0x343,
    "mip": 0x344,
    "mtinst": 0x34A,
    "mtval2": 0x34B,
    "mctrctl": 0x34E,
    "miselect": 0x350,
    "mireg": 0x351,
    "mireg2": 0x352,
    "mireg3": 0x353,
    "mireg4": 0x355,
    "mireg5": 0x356,
    "mireg6": 0x357,
    "mtopei": 0x35C,
    "pmpcfg0": 0x3A0,
    "pmpcfg2": 0x3A2,
    "pmpcfg4": 0x3A4,
    "pmpcfg6": 0x3A6,
    "pmpcfg8": 0x3A8,
    "pmpcfg10": 0x3AA,
    "pmpcfg12": 0x3AC,
    "pmpcfg14": 0x3AE,
    "pmpaddr0": 0x3B0,
    "pmpaddr1": 0x3B1,
    "pmpaddr2": 0x3B2,
    "pmpaddr3": 0x3B3,
    "pmpaddr4": 0x3B4,
    "pmpaddr5": 0x3B5,
    "pmpaddr6": 0x3B6,
    "pmpaddr7": 0x3B7,
    "pmpaddr8": 0x3B8,
    "pmpaddr9": 0x3B9,
    "pmpaddr10": 0x3BA,
    "pmpaddr11": 0x3BB,
    "pmpaddr12": 0x3BC,
    "pmpaddr13": 0x3BD,
    "pmpaddr14": 0x3BE,
    "pmpaddr15": 0x3BF,
    "pmpaddr16": 0x3C0,
    "pmpaddr17": 0x3C1,
    "pmpaddr18": 0x3C2,
    "pmpaddr19": 0x3C3,
    "pmpaddr20": 0x3C4,
    "pmpaddr21": 0x3C5,
    "pmpaddr22": 0x3C6,
    "pmpaddr23": 0x3C7,
    "pmpaddr24": 0x3C8,
    "pmpaddr25": 0x3C9,
    "pmpaddr26": 0x3CA,
    "pmpaddr27": 0x3CB,
    "pmpaddr28": 0x3CC,
    "pmpaddr29": 0x3CD,
    "pmpaddr30": 0x3CE,
    "pmpaddr31": 0x3CF,
    "pmpaddr32": 0x3D0,
    "pmpaddr33": 0x3D1,
    "pmpaddr34": 0x3D2,
    "pmpaddr35": 0x3D3,
    "pmpaddr36": 0x3D4,
    "pmpaddr37": 0x3D5,
    "pmpaddr38": 0x3D6,
    "pmpaddr39": 0x3D7,
    "pmpaddr40": 0x3D8,
    "pmpaddr41": 0x3D9,
    "pmpaddr42": 0x3DA,
    "pmpaddr43": 0x3DB,
    "pmpaddr44": 0x3DC,
    "pmpaddr45": 0x3DD,
    "pmpaddr46": 0x3DE,
    "pmpaddr47": 0x3DF,
    "pmpaddr48": 0x3E0,
    "pmpaddr49": 0x3E1,
    "pmpaddr50": 0x3E2,
    "pmpaddr51": 0x3E3,
    "pmpaddr52": 0x3E4,
    "pmpaddr53": 0x3E5,
    "pmpaddr54": 0x3E6,
    "pmpaddr55": 0x3E7,
    "pmpaddr56": 0x3E8,
    "pmpaddr57": 0x3E9,
    "pmpaddr58": 0x3EA,
    "pmpaddr59": 0x3EB,
    "pmpaddr60": 0x3EC,
    "pmpaddr61": 0x3ED,
    "pmpaddr62": 0x3EE,
    "pmpaddr63": 0x3EF,
    "scontext": 0x5A8,
    "hstatus": 0x600,
    "hedeleg": 0x602,
    "hideleg": 0x603,
    "hie": 0x604,
    "htimedelta": 0x605,
    "hcounteren": 0x606,
    "hgeie": 0x607,
    "hvien": 0x608,
    "hvictl": 0x609,
    "henvcfg": 0x60A,
    "hstateen0": 0x60C,
    "hstateen1": 0x60D,
    "hstateen2": 0x60E,
    "hstateen3": 0x60F,
    "htval": 0x643,
    "hip": 0x644,
    "hvip": 0x645,
    "hviprio1": 0x646,
    "hviprio2": 0x647,
    "htinst": 0x64A,
    "hgatp": 0x680,
    "hcontext": 0x6A8,
    "mnscratch": 0x740,
    "mnepc": 0x741,
    "mncause": 0x742,
    "mnstatus": 0x744,
    "mseccfg": 0x747,
    "tselect": 0x7A0,
    "tdata1": 0x7A1,
    "tdata2": 0x7A2,
    "tdata3": 0x7A3,
    "tinfo": 0x7A4,
    "tcontrol": 0x7A5,
    "mcontext": 0x7A8,
    "mscontext": 0x7AA,
    "dcsr": 0x7B0,
    "dpc": 0x7B1,
    "dscratch0": 0x7B2,
    "dscratch1": 0x7B3,
    "mcycle": 0xB00,
    "minstret": 0xB02,
    "mhpmcounter3": 0xB03,
    "mhpmcounter4": 0xB04,
    "mhpmcounter5": 0xB05,
    "mhpmcounter6": 0xB06,
    "mhpmcounter7": 0xB07,
    "mhpmcounter8": 0xB08,
    "mhpmcounter9": 0xB09,
    "mhpmcounter10": 0xB0A,
    "mhpmcounter11": 0xB0B,
    "mhpmcounter12": 0xB0C,
    "mhpmcounter13": 0xB0D,
    "mhpmcounter14": 0xB0E,
    "mhpmcounter15": 0xB0F,
    "mhpmcounter16": 0xB10,
    "mhpmcounter17": 0xB11,
    "mhpmcounter18": 0xB12,
    "mhpmcounter19": 0xB13,
    "mhpmcounter20": 0xB14,
    "mhpmcounter21": 0xB15,
    "mhpmcounter22": 0xB16,
    "mhpmcounter23": 0xB17,
    "mhpmcounter24": 0xB18,
    "mhpmcounter25": 0xB19,
    "mhpmcounter26": 0xB1A,
    "mhpmcounter27": 0xB1B,
    "mhpmcounter28": 0xB1C,
    "mhpmcounter29": 0xB1D,
    "mhpmcounter30": 0xB1E,
    "mhpmcounter31": 0xB1F,
    "cycle": 0xC00,
    "time": 0xC01,
    "instret": 0xC02,
    "hpmcounter3": 0xC03,
    "hpmcounter4": 0xC04,
    "hpmcounter5": 0xC05,
    "hpmcounter6": 0xC06,
    "hpmcounter7": 0xC07,
    "hpmcounter8": 0xC08,
    "hpmcounter9": 0xC09,
    "hpmcounter10": 0xC0A,
    "hpmcounter11": 0xC0B,
    "hpmcounter12": 0xC0C,
    "hpmcounter13": 0xC0D,
    "hpmcounter14": 0xC0E,
    "hpmcounter15": 0xC0F,
    "hpmcounter16": 0xC10,
    "hpmcounter17": 0xC11,
    "hpmcounter18": 0xC12,
    "hpmcounter19": 0xC13,
    "hpmcounter20": 0xC14,
    "hpmcounter21": 0xC15,
    "hpmcounter22": 0xC16,
    "hpmcounter23": 0xC17,
    "hpmcounter24": 0xC18,
    "hpmcounter25": 0xC19,
    "hpmcounter26": 0xC1A,
    "hpmcounter27": 0xC1B,
    "hpmcounter28": 0xC1C,
    "hpmcounter29": 0xC1D,
    "hpmcounter30": 0xC1E,
    "hpmcounter31": 0xC1F,
    "vl": 0xC20,
    "vtype": 0xC21,
    "vlenb": 0xC22,
    "scountovf": 0xDA0,
    "stopi": 0xDB0,
    "hgeip": 0xE12,
    "vstopi": 0xEB0,
    "mvendorid": 0xF11,
    "marchid": 0xF12,
    "mimpid": 0xF13,
    "mhartid": 0xF14,
    "mconfigptr": 0xF15,
    "mtopi": 0xFB0,
}

RISCV_CSRS: frozenset[str] = frozenset(RISCV_CSR_ADDRESSES)
_RISCV_CSR_NAMES: dict[int, str] = {addr: name for name, addr in RISCV_CSR_ADDRESSES.items()}

RISCV_ROUNDING_MODES: frozenset[str] = frozenset({"rne", "rtz", "rdn", "rup", "rmm", "dyn"})

# The address space of the 64-bit hart: every computed target wraps here.
XLEN_MASK = (1 << 64) - 1

REG_RA_IMPLICIT = RegisterUse(name="ra", family="x1", width=64, implicit=True)


def make_implicit_riscv_csr(name: str) -> RegisterUse:
    """An implicit ``RegisterUse`` for a CSR named by a pseudoinstruction."""
    return RegisterUse(name=name, family=name, width=0, implicit=True)


def lookup_riscv_register(token: str) -> RegisterUse | None:
    """Resolve a RISC-V integer or floating-point register name to ``RegisterUse``."""
    key = (token or "").strip().lower()
    entry = RISCV_REGISTERS.get(key)
    if entry is None:
        return None
    family, width = entry
    return RegisterUse(name=key, family=family, width=width)


def lookup_riscv_structured_register(
    asm_name: str, *, implicit: bool = False
) -> RegisterUse | None:
    """Map a register of nyxstone's structured result to the operand model.

    ``asm_name`` is the register spelling the instruction printer uses, the
    ABI name (``a0``, ``sp``) or the numeric name (``x10``) depending on the
    form; both spellings resolve through the same table. Returns None for
    spellings outside the table, which the structured builder drops.
    """
    reg = lookup_riscv_register(asm_name)
    if reg is None:
        # The FP control registers the fork lists on FP instructions.
        key = (asm_name or "").strip().lower()
        if key in RISCV_CSRS:
            return RegisterUse(name=key, family=key, width=0, implicit=implicit)
        return None
    return RegisterUse(name=reg.name, family=reg.family, width=reg.width, implicit=implicit)


def lookup_riscv_csr(token: str) -> RegisterUse | None:
    """Resolve a RISC-V CSR name or 12-bit CSR address to ``RegisterUse``."""
    key = (token or "").strip().lower()
    if key in RISCV_CSRS:
        return RegisterUse(name=key, family=key, width=0)
    imm = parse_signed_int(key)
    if imm is not None and 0 <= imm <= 0xFFF:
        name = f"csr_{imm:#x}"
        return RegisterUse(name=name, family=name, width=0)
    return None


def lookup_riscv_csr_address(address: int, *, implicit: bool = False) -> RegisterUse | None:
    """The CSR at a 12-bit address, named as the printer names it.

    An address outside the table is recorded as ``csr_0x<address>``, the
    spelling the text path gives a CSR the printer prints as a number.
    """
    if not 0 <= address <= 0xFFF:
        return None
    name = _RISCV_CSR_NAMES.get(address, f"csr_{address:#x}")
    return RegisterUse(name=name, family=name, width=0, implicit=implicit)


def is_riscv_fence_ordering(token: str) -> bool:
    """Return True if ``token`` is a valid RISC-V fence ordering specifier."""
    key = (token or "").strip().lower()
    if not key:
        return False
    if all(ch in "iorw" for ch in key):
        return True
    imm = parse_signed_int(key)
    return imm is not None and 0 <= imm <= 15


@dataclass(frozen=True)
class RiscvMnemonicSpec:
    """Semantics entry for one RISC-V mnemonic.

    ``signed`` marks loads that sign-extend into the destination. ``csr``
    names the CSR an FP-environment or counter pseudoinstruction reads or
    writes (``frm``, ``fflags``, ``fcsr``, ``time``, ...). ``uses_rounding``
    marks the FP instructions that round with the dynamic mode when no
    static mode is encoded (they read ``frm``), and ``raises_flags`` the ones
    that can set an accrued exception flag (they write ``fflags``).
    """

    handler: str
    mem_width: int | None = None
    mem_direction: MemoryDirection = MemoryDirection.READ
    kind: InstructionKind = InstructionKind.OTHER
    signed: bool = False
    csr: str | None = None
    uses_rounding: bool = False
    raises_flags: bool = False


def _fp_names(*patterns: str) -> frozenset[str]:
    """Expand ``fadd.{}`` style patterns over the single and double formats."""
    return frozenset(p.format(fmt) for p in patterns for fmt in ("s", "d"))


# The FP instructions whose result is rounded, which round with ``frm``
# unless a static mode is encoded: arithmetic, the conversions to and from
# integers (except the exact ``fcvt.d.w`` and ``fcvt.d.wu``), the narrowing
# conversions and the round-to-integral forms.
_FP_ROUNDING = (
    _fp_names("fadd.{}", "fsub.{}", "fmul.{}", "fdiv.{}", "fsqrt.{}")
    | _fp_names("fmadd.{}", "fmsub.{}", "fnmsub.{}", "fnmadd.{}")
    | _fp_names("fcvt.w.{}", "fcvt.wu.{}", "fcvt.l.{}", "fcvt.lu.{}")
    | _fp_names("fround.{}", "froundnx.{}")
    | frozenset(
        {
            "fcvt.s.w",
            "fcvt.s.wu",
            "fcvt.s.l",
            "fcvt.s.lu",
            "fcvt.d.l",
            "fcvt.d.lu",
            "fcvt.s.d",
            "fcvt.h.s",
            "fcvt.h.d",
        }
    )
)

# The FP instructions that can set an accrued exception flag: everything
# that rounds, the comparisons and min/max (invalid on a signalling NaN),
# and the exact widening conversions (invalid on a signalling NaN).
_FP_FLAGS = (
    _FP_ROUNDING
    | _fp_names("fmin.{}", "fmax.{}", "fminm.{}", "fmaxm.{}")
    | _fp_names("feq.{}", "flt.{}", "fle.{}", "fltq.{}", "fleq.{}")
    | frozenset({"fcvt.d.s", "fcvt.s.h", "fcvt.d.h", "fcvtmod.w.d"})
)


def riscv_fp_environment(
    spec: RiscvMnemonicSpec, *, dynamic_rounding: bool
) -> tuple[list[RegisterUse], list[RegisterUse]]:
    """The implicit FP control registers an FP instruction reads and writes.

    ``dynamic_rounding`` says the instruction takes its rounding mode from
    ``frm`` (no static mode is encoded).
    """
    reads = [make_implicit_riscv_csr("frm")] if spec.uses_rounding and dynamic_rounding else []
    writes = [make_implicit_riscv_csr("fflags")] if spec.raises_flags else []
    return reads, writes


# LLVM's RISC-V instruction printer always prints compressed instructions as
# their base equivalents (``c.ldsp a0, 8(sp)`` prints as ``ld a0, 8(sp)``) and
# never prints the assembler-only ``call``/``tail`` macros, so the table holds
# only the spellings nyxstone produces.
def _build_riscv_semantics() -> dict[str, RiscvMnemonicSpec]:
    specs: dict[str, RiscvMnemonicSpec] = {}

    # Control flow.
    specs["ret"] = RiscvMnemonicSpec(handler="ret", kind=InstructionKind.RETURN)
    specs["j"] = RiscvMnemonicSpec(handler="jump", kind=InstructionKind.JUMP)
    specs["jal"] = RiscvMnemonicSpec(handler="jal", kind=InstructionKind.CALL)
    specs["jr"] = RiscvMnemonicSpec(handler="jr", kind=InstructionKind.INDIRECT_JUMP)
    specs["jalr"] = RiscvMnemonicSpec(handler="jalr", kind=InstructionKind.INDIRECT_CALL)

    for name in ("beqz", "bnez", "blez", "bgez", "bltz", "bgtz"):
        specs[name] = RiscvMnemonicSpec(handler="branch2", kind=InstructionKind.COND_BRANCH)
    for name in ("beq", "bne", "blt", "bge", "bltu", "bgeu", "bgt", "ble", "bgtu", "bleu"):
        specs[name] = RiscvMnemonicSpec(handler="branch3", kind=InstructionKind.COND_BRANCH)

    # PC-relative address calculation.
    specs["auipc"] = RiscvMnemonicSpec(handler="auipc")

    # Loads. On RV64 lb/lh/lw (and lr.w) sign-extend into the 64-bit
    # destination; lbu/lhu/lwu zero-extend.
    for name, width, signed in (
        ("lb", 1, True),
        ("lbu", 1, False),
        ("lh", 2, True),
        ("lhu", 2, False),
        ("lw", 4, True),
        ("lwu", 4, False),
        ("ld", 8, False),
        ("flh", 2, False),
        ("flw", 4, False),
        ("fld", 8, False),
        ("lr.w", 4, True),
        ("lr.d", 8, False),
    ):
        specs[name] = RiscvMnemonicSpec(
            handler="load",
            mem_width=width,
            mem_direction=MemoryDirection.READ,
            signed=signed,
        )

    # Stores.
    for name, width in (
        ("sb", 1),
        ("sh", 2),
        ("sw", 4),
        ("sd", 8),
        ("fsh", 2),
        ("fsw", 4),
        ("fsd", 8),
    ):
        specs[name] = RiscvMnemonicSpec(
            handler="store",
            mem_width=width,
            mem_direction=MemoryDirection.WRITE,
        )

    # Atomics (RV64A). .aq/.rl/.aqrl suffixes are stripped in lookup_riscv_spec.
    for op in (
        "amoadd",
        "amoswap",
        "amoand",
        "amoor",
        "amoxor",
        "amomin",
        "amomax",
        "amominu",
        "amomaxu",
    ):
        specs[f"{op}.w"] = RiscvMnemonicSpec(
            handler="amo",
            mem_width=4,
            mem_direction=MemoryDirection.READ_WRITE,
            signed=True,
        )
        specs[f"{op}.d"] = RiscvMnemonicSpec(
            handler="amo",
            mem_width=8,
            mem_direction=MemoryDirection.READ_WRITE,
        )
    specs["sc.w"] = RiscvMnemonicSpec(
        handler="amo",
        mem_width=4,
        mem_direction=MemoryDirection.WRITE,
    )
    specs["sc.d"] = RiscvMnemonicSpec(
        handler="amo",
        mem_width=8,
        mem_direction=MemoryDirection.WRITE,
    )

    # Cache-block operations (Zicbom, Zicboz) and prefetch hints (Zicbop).
    # cbo.zero writes zeros to the whole cache block holding the address; the
    # block size is not known from the instruction, so its width is None.
    # The clean, flush and invalidate forms are Write accesses as well: they
    # move or discard the block's data.
    for name in ("cbo.clean", "cbo.flush", "cbo.inval", "cbo.zero"):
        specs[name] = RiscvMnemonicSpec(
            handler="cbo",
            mem_direction=MemoryDirection.WRITE,
        )
    for name in ("prefetch.r", "prefetch.w", "prefetch.i"):
        specs[name] = RiscvMnemonicSpec(
            handler="cbo",
            mem_direction=MemoryDirection.PREFETCH,
        )

    # Integer ALU (3-operand reg-reg).
    for name in (
        "add",
        "addw",
        "sub",
        "subw",
        "and",
        "or",
        "xor",
        "sll",
        "sllw",
        "srl",
        "srlw",
        "sra",
        "sraw",
        "slt",
        "sltu",
        "mul",
        "mulh",
        "mulhsu",
        "mulhu",
        "mulw",
        "div",
        "divu",
        "divw",
        "divuw",
        "rem",
        "remu",
        "remw",
        "remuw",
        "add.uw",
        "sh1add",
        "sh2add",
        "sh3add",
        "sh1add.uw",
        "sh2add.uw",
        "sh3add.uw",
        "andn",
        "orn",
        "xnor",
        "min",
        "minu",
        "max",
        "maxu",
        "rol",
        "ror",
        "rolw",
        "rorw",
        "clmul",
        "clmulh",
        "clmulr",
        "bclr",
        "bext",
        "binv",
        "bset",
        "czero.eqz",
        "czero.nez",
        # Scalar cryptography: the AES-64 and SHA-512 round and key-schedule
        # forms of Zkne/Zknd, and the vector-crypto three-register forms.
        "aes64es",
        "aes64esm",
        "aes64ds",
        "aes64dsm",
        "aes64ks2",
        "sha512sig0h",
        "sha512sig0l",
        "sha512sig1h",
        "sha512sig1l",
        "sha512sum0r",
        "sha512sum1r",
        "vsha2ms.vv",
        "vsha2ch.vv",
        "vsha2cl.vv",
        "vsm3me.vv",
        "vghsh.vv",
        "vclmul.vv",
        "vclmul.vx",
        "vclmulh.vv",
        "vclmulh.vx",
    ):
        specs[name] = RiscvMnemonicSpec(handler="alu_rrr")

    # Scalar cryptography with a byte-select or round immediate, and the
    # vector forms whose third operand is an immediate (AES key schedules,
    # SM4 rounds, SM3 compression).
    for name in (
        "aes64ks1i",
        "vaeskf1.vi",
        "vaeskf2.vi",
        "vsm4k.vi",
        "vsm3c.vi",
    ):
        specs[name] = RiscvMnemonicSpec(handler="alu_rri")
    # The RV32 byte-sliced forms take two sources and a byte select.
    for name in (
        "aes32esi",
        "aes32esmi",
        "aes32dsi",
        "aes32dsmi",
        "sm4ed",
        "sm4ks",
    ):
        specs[name] = RiscvMnemonicSpec(handler="alu_rrri")

    # Two-operand cryptography: the sigma permutations of Zknh and Zksh, the
    # AES InvMixColumns step, and the vector forms whose operands are the
    # state and the round key.
    for name in (
        "sha256sig0",
        "sha256sig1",
        "sha256sum0",
        "sha256sum1",
        "sha512sig0",
        "sha512sig1",
        "sha512sum0",
        "sha512sum1",
        "sm3p0",
        "sm3p1",
        "aes64im",
        "brev8",
        "vaesef.vv",
        "vaesef.vs",
        "vaesem.vv",
        "vaesem.vs",
        "vaesdf.vv",
        "vaesdf.vs",
        "vaesdm.vv",
        "vaesdm.vs",
        "vaesz.vs",
        "vsm4r.vv",
        "vsm4r.vs",
        "vgmul.vv",
    ):
        specs[name] = RiscvMnemonicSpec(handler="rd_rs")

    # Integer ALU (3-operand reg-imm).
    for name in (
        "addi",
        "addiw",
        "andi",
        "ori",
        "xori",
        "slli",
        "slliw",
        "slli.uw",
        "srli",
        "srliw",
        "srai",
        "sraiw",
        "slti",
        "sltiu",
        "rori",
        "roriw",
        "bclri",
        "bexti",
        "binvi",
        "bseti",
    ):
        specs[name] = RiscvMnemonicSpec(handler="alu_rri")

    # Immediate loads. lui's printed operand is the 20-bit field; the model
    # stores the value written to rd (see the parser).
    specs["li"] = RiscvMnemonicSpec(handler="rd_imm")
    specs["lui"] = RiscvMnemonicSpec(handler="lui")
    # Register move / unary pseudoinstructions.
    for name in (
        "mv",
        "not",
        "neg",
        "negw",
        "sext.w",
        "sext.b",
        "sext.h",
        "zext.b",
        "zext.h",
        "zext.w",
        "seqz",
        "snez",
        "sltz",
        "sgtz",
        "clz",
        "clzw",
        "ctz",
        "ctzw",
        "cpop",
        "cpopw",
        "rev8",
        "orc.b",
        "brev8",
    ):
        specs[name] = RiscvMnemonicSpec(handler="rd_rs")

    # Floating-point unary (2-op, optional rounding mode).
    for name in (
        "fmv.s",
        "fmv.d",
        "fmv.h",
        "fmv.x.w",
        "fmv.w.x",
        "fmv.x.d",
        "fmv.d.x",
        "fmv.x.h",
        "fmv.h.x",
        "fabs.s",
        "fabs.d",
        "fneg.s",
        "fneg.d",
        "fsqrt.s",
        "fsqrt.d",
        "fclass.s",
        "fclass.d",
        "fcvt.w.s",
        "fcvt.wu.s",
        "fcvt.l.s",
        "fcvt.lu.s",
        "fcvt.s.w",
        "fcvt.s.wu",
        "fcvt.s.l",
        "fcvt.s.lu",
        "fcvt.w.d",
        "fcvt.wu.d",
        "fcvt.l.d",
        "fcvt.lu.d",
        "fcvt.d.w",
        "fcvt.d.wu",
        "fcvt.d.l",
        "fcvt.d.lu",
        "fcvt.s.d",
        "fcvt.d.s",
        "fcvt.h.s",
        "fcvt.s.h",
        "fcvt.h.d",
        "fcvt.d.h",
        "fround.s",
        "fround.d",
        "froundnx.s",
        "froundnx.d",
        "fcvtmod.w.d",
    ):
        specs[name] = RiscvMnemonicSpec(handler="fp_unary")

    # Zfa ``fli.*``: loads one of 32 constants, printed as a float or a name
    # such as ``min``, ``inf`` or ``nan``.
    for name in ("fli.h", "fli.s", "fli.d"):
        specs[name] = RiscvMnemonicSpec(handler="fli")

    # Floating-point binary (3-op, optional rounding mode).
    for name in (
        "fadd.s",
        "fadd.d",
        "fsub.s",
        "fsub.d",
        "fmul.s",
        "fmul.d",
        "fdiv.s",
        "fdiv.d",
        "fmin.s",
        "fmin.d",
        "fmax.s",
        "fmax.d",
        "fminm.s",
        "fminm.d",
        "fmaxm.s",
        "fmaxm.d",
        "fsgnj.s",
        "fsgnj.d",
        "fsgnjn.s",
        "fsgnjn.d",
        "fsgnjx.s",
        "fsgnjx.d",
        "feq.s",
        "feq.d",
        "flt.s",
        "flt.d",
        "fle.s",
        "fle.d",
        "fltq.s",
        "fltq.d",
        "fleq.s",
        "fleq.d",
    ):
        specs[name] = RiscvMnemonicSpec(handler="fp_binary")

    # Floating-point fused multiply-add (4-op, optional rounding mode).
    for name in (
        "fmadd.s",
        "fmadd.d",
        "fmsub.s",
        "fmsub.d",
        "fnmsub.s",
        "fnmsub.d",
        "fnmadd.s",
        "fnmadd.d",
    ):
        specs[name] = RiscvMnemonicSpec(handler="fp_ternary")

    # CSR instructions.
    specs["csrr"] = RiscvMnemonicSpec(handler="csrr")
    for name in ("csrw", "csrs", "csrc"):
        specs[name] = RiscvMnemonicSpec(handler="csrw")
    for name in ("csrwi", "csrsi", "csrci"):
        specs[name] = RiscvMnemonicSpec(handler="csrwi")
    for name in ("csrrw", "csrrs", "csrrc"):
        specs[name] = RiscvMnemonicSpec(handler="csrrw")
    for name in ("csrrwi", "csrrsi", "csrrci"):
        specs[name] = RiscvMnemonicSpec(handler="csrrwi")
    # Counter reads (Zicntr) and FP-environment pseudoinstructions, each on
    # one named CSR.
    for name, csr in (
        ("rdcycle", "cycle"),
        ("rdtime", "time"),
        ("rdinstret", "instret"),
        ("frcsr", "fcsr"),
        ("frrm", "frm"),
        ("frflags", "fflags"),
    ):
        specs[name] = RiscvMnemonicSpec(handler="csr_read", csr=csr)
    for name, csr in (("fscsr", "fcsr"), ("fsrm", "frm"), ("fsflags", "fflags")):
        specs[name] = RiscvMnemonicSpec(handler="csr_swap", csr=csr)
    for name, csr in (("fsrmi", "frm"), ("fsflagsi", "fflags")):
        specs[name] = RiscvMnemonicSpec(handler="csr_swap_imm", csr=csr)

    # Fences, hints, system, traps.
    specs["fence"] = RiscvMnemonicSpec(handler="fence")
    specs["fence.i"] = RiscvMnemonicSpec(handler="nop")
    specs["fence.tso"] = RiscvMnemonicSpec(handler="nop")
    specs["nop"] = RiscvMnemonicSpec(handler="nop")
    specs["pause"] = RiscvMnemonicSpec(handler="nop")
    specs["ecall"] = RiscvMnemonicSpec(handler="nop", kind=InstructionKind.OTHER)
    for name in ("ebreak", "unimp"):
        specs[name] = RiscvMnemonicSpec(handler="nop", kind=InstructionKind.TRAP)

    for name, spec in list(specs.items()):
        rounds, flags = name in _FP_ROUNDING, name in _FP_FLAGS
        if rounds or flags:
            specs[name] = replace(spec, uses_rounding=rounds, raises_flags=flags)

    return specs


RISCV_SEMANTICS: dict[str, RiscvMnemonicSpec] = _build_riscv_semantics()

# The vector cryptography forms whose destination group is also a source
# (RISC-V Vector Cryptography specification): the AES and SM4 rounds and
# vaesz take the state in vd, vaeskf2 and vsm3c the previous round key or
# state, vgmul and vghsh the running hash, and the SHA-2 forms the working
# variables or message words. vaeskf1, vsm4k, vsm3me and the carry-less
# multiplies write vd from their sources alone.
RISCV_VECTOR_DEST_READ: frozenset[str] = frozenset(
    {
        "vaesef.vv",
        "vaesef.vs",
        "vaesem.vv",
        "vaesem.vs",
        "vaesdf.vv",
        "vaesdf.vs",
        "vaesdm.vv",
        "vaesdm.vs",
        "vaesz.vs",
        "vaeskf2.vi",
        "vsm4r.vv",
        "vsm4r.vs",
        "vsm3c.vi",
        "vgmul.vv",
        "vghsh.vv",
        "vsha2ms.vv",
        "vsha2ch.vv",
        "vsha2cl.vv",
    }
)

# The vector forms the printer may end with the ``v0.t`` mask operand: the
# Zvbc carry-less multiplies are the only maskable vector crypto forms.
RISCV_VECTOR_MASKABLE: frozenset[str] = frozenset(
    {"vclmul.vv", "vclmul.vx", "vclmulh.vv", "vclmulh.vx"}
)


def lookup_riscv_spec(mnemonic: str) -> RiscvMnemonicSpec | None:
    """Look up a RISC-V mnemonic, stripping optional ``.aq``/``.rl``/``.aqrl`` suffixes."""
    key = (mnemonic or "").strip().lower()
    spec = RISCV_SEMANTICS.get(key)
    if spec is not None:
        return spec
    for suffix in (".aqrl", ".aq", ".rl"):
        if key.endswith(suffix):
            base = key[: -len(suffix)]
            spec = RISCV_SEMANTICS.get(base)
            if spec is not None:
                return spec
    return None

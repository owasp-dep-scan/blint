"""Register, CSR, and instruction semantics tables for RISC-V 64 (RV64GC and extensions)."""

from __future__ import annotations

from dataclasses import dataclass

from blint.lib.memsafe.isa._common import parse_signed_int
from blint.lib.memsafe.isa.model import InstructionKind, MemoryDirection, RegisterUse


def _build_riscv_registers() -> dict[str, tuple[str, int]]:
    regs: dict[str, tuple[str, int]] = {}
    for idx in range(32):
        regs[f"x{idx}"] = (f"x{idx}", 64)
        regs[f"f{idx}"] = (f"f{idx}", 64)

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

RISCV_CSRS: frozenset[str] = frozenset(
    {
        "fflags",
        "frm",
        "fcsr",
        "cycle",
        "time",
        "instret",
        "cycleh",
        "timeh",
        "instreth",
        "vstart",
        "vxsat",
        "vxrm",
        "vcsr",
        "vl",
        "vtype",
        "vlenb",
        "sstatus",
        "sie",
        "stvec",
        "scounteren",
        "sscratch",
        "sepc",
        "scause",
        "stval",
        "sip",
        "satp",
        "mstatus",
        "misa",
        "medeleg",
        "mideleg",
        "mie",
        "mtvec",
        "mcounteren",
        "mscratch",
        "mepc",
        "mcause",
        "mtval",
        "mip",
        "mvendorid",
        "marchid",
        "mimpid",
        "mhartid",
        "seed",
        *(f"hpmcounter{i}" for i in range(3, 32)),
    }
)

RISCV_ROUNDING_MODES: frozenset[str] = frozenset({"rne", "rtz", "rdn", "rup", "rmm", "dyn"})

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
    writes (``frm``, ``fflags``, ``fcsr``, ``time``, ...).
    """

    handler: str
    mem_width: int | None = None
    mem_direction: MemoryDirection = MemoryDirection.READ
    kind: InstructionKind = InstructionKind.OTHER
    signed: bool = False
    csr: str | None = None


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
    for name in ("cbo.clean", "cbo.flush", "cbo.inval"):
        specs[name] = RiscvMnemonicSpec(handler="cbo")
    specs["cbo.zero"] = RiscvMnemonicSpec(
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
    ):
        specs[name] = RiscvMnemonicSpec(handler="alu_rrr")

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

    return specs


RISCV_SEMANTICS: dict[str, RiscvMnemonicSpec] = _build_riscv_semantics()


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

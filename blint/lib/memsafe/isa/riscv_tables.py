"""Register, CSR, and instruction semantics tables for RISC-V 64 (RV64IMAFDC)."""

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
REG_SP_IMPLICIT = RegisterUse(name="sp", family="x2", width=64, implicit=True)
REG_FCSR_IMPLICIT = RegisterUse(name="fcsr", family="fcsr", width=0, implicit=True)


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
    """Semantics entry for one RISC-V mnemonic."""

    handler: str
    mem_width: int | None = None
    mem_direction: MemoryDirection = MemoryDirection.READ
    kind: InstructionKind = InstructionKind.OTHER


def _build_riscv_semantics() -> dict[str, RiscvMnemonicSpec]:
    specs: dict[str, RiscvMnemonicSpec] = {}

    # Control flow.
    specs["ret"] = RiscvMnemonicSpec(handler="ret", kind=InstructionKind.RETURN)
    specs["j"] = RiscvMnemonicSpec(handler="jump", kind=InstructionKind.JUMP)
    specs["c.j"] = RiscvMnemonicSpec(handler="jump", kind=InstructionKind.JUMP)
    specs["jal"] = RiscvMnemonicSpec(handler="jal", kind=InstructionKind.CALL)
    specs["call"] = RiscvMnemonicSpec(handler="call", kind=InstructionKind.CALL)
    specs["tail"] = RiscvMnemonicSpec(handler="jump", kind=InstructionKind.JUMP)
    specs["jr"] = RiscvMnemonicSpec(handler="jr", kind=InstructionKind.INDIRECT_JUMP)
    specs["c.jr"] = RiscvMnemonicSpec(handler="jr", kind=InstructionKind.INDIRECT_JUMP)
    specs["jalr"] = RiscvMnemonicSpec(handler="jalr", kind=InstructionKind.INDIRECT_CALL)
    specs["c.jalr"] = RiscvMnemonicSpec(handler="jalr", kind=InstructionKind.INDIRECT_CALL)

    for name in ("beqz", "bnez", "blez", "bgez", "bltz", "bgtz", "c.beqz", "c.bnez"):
        specs[name] = RiscvMnemonicSpec(handler="branch2", kind=InstructionKind.COND_BRANCH)
    for name in ("beq", "bne", "blt", "bge", "bltu", "bgeu", "bgt", "ble", "bgtu", "bleu"):
        specs[name] = RiscvMnemonicSpec(handler="branch3", kind=InstructionKind.COND_BRANCH)

    # PC-relative address calculation.
    specs["auipc"] = RiscvMnemonicSpec(handler="auipc")

    # Loads.
    for name, width in (
        ("lb", 1),
        ("lbu", 1),
        ("lh", 2),
        ("lhu", 2),
        ("lw", 4),
        ("lwu", 4),
        ("ld", 8),
        ("flw", 4),
        ("fld", 8),
        ("c.lw", 4),
        ("c.ld", 8),
        ("c.fld", 8),
    ):
        specs[name] = RiscvMnemonicSpec(
            handler="load",
            mem_width=width,
            mem_direction=MemoryDirection.READ,
        )
    for name, width in (("c.lwsp", 4), ("c.ldsp", 8), ("c.fldsp", 8)):
        specs[name] = RiscvMnemonicSpec(
            handler="load_sp",
            mem_width=width,
            mem_direction=MemoryDirection.READ,
        )

    # Stores.
    for name, width in (
        ("sb", 1),
        ("sh", 2),
        ("sw", 4),
        ("sd", 8),
        ("fsw", 4),
        ("fsd", 8),
        ("c.sw", 4),
        ("c.sd", 8),
        ("c.fsd", 8),
    ):
        specs[name] = RiscvMnemonicSpec(
            handler="store",
            mem_width=width,
            mem_direction=MemoryDirection.WRITE,
        )
    for name, width in (("c.swsp", 4), ("c.sdsp", 8), ("c.fsdsp", 8)):
        specs[name] = RiscvMnemonicSpec(
            handler="store_sp",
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
        )
        specs[f"{op}.d"] = RiscvMnemonicSpec(
            handler="amo",
            mem_width=8,
            mem_direction=MemoryDirection.READ_WRITE,
        )
    specs["lr.w"] = RiscvMnemonicSpec(
        handler="load",
        mem_width=4,
        mem_direction=MemoryDirection.READ,
    )
    specs["lr.d"] = RiscvMnemonicSpec(
        handler="load",
        mem_width=8,
        mem_direction=MemoryDirection.READ,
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
        "sh1add",
        "sh2add",
        "sh3add",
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

    # Compressed C ALU forms (2-operand in-place or 3-operand).
    for name in ("c.addi", "c.addiw", "c.andi", "c.slli", "c.srli", "c.srai"):
        specs[name] = RiscvMnemonicSpec(handler="c_alu_imm")
    for name in ("c.add", "c.addw", "c.sub", "c.subw", "c.and", "c.or", "c.xor"):
        specs[name] = RiscvMnemonicSpec(handler="c_alu_reg")
    specs["c.addi16sp"] = RiscvMnemonicSpec(handler="c_addi16sp")
    specs["c.addi4spn"] = RiscvMnemonicSpec(handler="c_addi4spn")

    # Immediate load and register move / unary pseudoinstructions.
    for name in ("li", "lui", "c.li", "c.lui"):
        specs[name] = RiscvMnemonicSpec(handler="rd_imm")
    for name in (
        "mv",
        "c.mv",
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
    ):
        specs[name] = RiscvMnemonicSpec(handler="rd_rs")

    # Floating-point unary (2-op, optional rounding mode).
    for name in (
        "fmv.s",
        "fmv.d",
        "fmv.x.w",
        "fmv.w.x",
        "fmv.x.d",
        "fmv.d.x",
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
    ):
        specs[name] = RiscvMnemonicSpec(handler="fp_unary")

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

    # CSR instructions and FP CSR pseudoinstructions.
    specs["csrr"] = RiscvMnemonicSpec(handler="csrr")
    for name in ("csrw", "csrs", "csrc"):
        specs[name] = RiscvMnemonicSpec(handler="csrw")
    for name in ("csrwi", "csrsi", "csrci"):
        specs[name] = RiscvMnemonicSpec(handler="csrwi")
    for name in ("csrrw", "csrrs", "csrrc"):
        specs[name] = RiscvMnemonicSpec(handler="csrrw")
    for name in ("csrrwi", "csrrsi", "csrrci"):
        specs[name] = RiscvMnemonicSpec(handler="csrrwi")
    for name in ("frcsr", "frrm", "frflags"):
        specs[name] = RiscvMnemonicSpec(handler="frcsr")
    for name in ("fscsr", "fsrm", "fsflags"):
        specs[name] = RiscvMnemonicSpec(handler="fscsr")

    # Fences, hints, system, traps.
    specs["fence"] = RiscvMnemonicSpec(handler="fence")
    specs["fence.i"] = RiscvMnemonicSpec(handler="nop")
    specs["fence.tso"] = RiscvMnemonicSpec(handler="nop")
    specs["nop"] = RiscvMnemonicSpec(handler="nop")
    specs["c.nop"] = RiscvMnemonicSpec(handler="nop")
    specs["pause"] = RiscvMnemonicSpec(handler="nop")
    specs["ecall"] = RiscvMnemonicSpec(handler="nop", kind=InstructionKind.OTHER)
    for name in ("ebreak", "c.ebreak", "unimp"):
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

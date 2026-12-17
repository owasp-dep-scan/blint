"""Register, condition-code, and instruction semantics tables for ARM32.

Covers ARM, Thumb, Thumb-2, VFP, and NEON mnemonics emitted by nyxstone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from blint.lib.memsafe.isa.model import InstructionKind, RegisterUse

ARM32_CONDITIONS: frozenset[str] = frozenset(
    {
        "eq",
        "ne",
        "cs",
        "hs",
        "cc",
        "lo",
        "mi",
        "pl",
        "vs",
        "vc",
        "hi",
        "ls",
        "ge",
        "lt",
        "gt",
        "le",
        "al",
    }
)

ARM32_CONDITION_INVERSE: dict[str, str] = {
    "eq": "ne",
    "ne": "eq",
    "cs": "cc",
    "cc": "cs",
    "hs": "lo",
    "lo": "hs",
    "mi": "pl",
    "pl": "mi",
    "vs": "vc",
    "vc": "vs",
    "hi": "ls",
    "ls": "hi",
    "ge": "lt",
    "lt": "ge",
    "gt": "le",
    "le": "gt",
    "al": "al",
}


def invert_arm32_condition(cond: str) -> str:
    """Return the logical inverse of an ARM32 condition code."""
    key = (cond or "").strip().lower()
    if key not in ARM32_CONDITION_INVERSE:
        raise ValueError(f"unknown ARM32 condition code: {cond!r}")
    return ARM32_CONDITION_INVERSE[key]


def _build_arm32_registers() -> dict[str, tuple[str, int]]:
    regs: dict[str, tuple[str, int]] = {}
    for idx in range(13):
        regs[f"r{idx}"] = (f"r{idx}", 32)

    # Standard AAPCS / legacy aliases.
    aliases = {
        "a1": "r0",
        "a2": "r1",
        "a3": "r2",
        "a4": "r3",
        "v1": "r4",
        "v2": "r5",
        "v3": "r6",
        "v4": "r7",
        "v5": "r8",
        "v6": "r9",
        "sb": "r9",
        "v7": "r10",
        "sl": "r10",
        "v8": "r11",
        "fp": "r11",
        "ip": "r12",
        "sp": "sp",
        "r13": "sp",
        "lr": "lr",
        "r14": "lr",
        "pc": "pc",
        "r15": "pc",
    }
    for name, family in aliases.items():
        regs[name] = (family, 32)

    # VFP / NEON register bank with architectural Q/D/S aliasing:
    # s{i} (32b) aliases q{i // 4}, d{i} (64b) aliases q{i // 2}, q{i} (128b) aliases q{i}.
    for idx in range(32):
        regs[f"s{idx}"] = (f"q{idx // 4}", 32)
        regs[f"d{idx}"] = (f"q{idx // 2}", 64)
    for idx in range(16):
        regs[f"q{idx}"] = (f"q{idx}", 128)

    # Status and VFP control registers (width 0 per model contract).
    for name in (
        "flags",
        "apsr",
        "apsr_nzcv",
        "apsr_nzcvq",
        "apsr_g",
        "apsr_nzcvqg",
        "cpsr",
        "cpsr_f",
        "cpsr_c",
        "cpsr_fc",
        "cpsr_fsxc",
    ):
        regs[name] = ("flags", 0)
    # The saved program status register is a different register from the
    # flags the current one holds.
    for name in ("spsr", "spsr_f", "spsr_c", "spsr_fc", "spsr_fsxc"):
        regs[name] = ("spsr", 0)
    for name in ("fpscr", "fpscr_nzcv", "fpsid", "fpexc", "mvfr0", "mvfr1"):
        regs[name] = ("fpscr", 0)

    # Coprocessor identifiers and registers.
    for idx in range(16):
        regs[f"p{idx}"] = (f"p{idx}", 0)
        regs[f"c{idx}"] = (f"c{idx}", 32)
        regs[f"cr{idx}"] = (f"c{idx}", 32)

    return regs


ARM32_REGISTERS: dict[str, tuple[str, int]] = _build_arm32_registers()

# Canonical implicit register uses.
REG_SP_IMPLICIT = RegisterUse(name="sp", family="sp", width=32, implicit=True)
REG_LR_IMPLICIT = RegisterUse(name="lr", family="lr", width=32, implicit=True)
REG_PC_IMPLICIT = RegisterUse(name="pc", family="pc", width=32, implicit=True)
REG_FLAGS_IMPLICIT = RegisterUse(name="flags", family="flags", width=0, implicit=True)
REG_FPSCR_IMPLICIT = RegisterUse(name="fpscr", family="fpscr", width=0, implicit=True)


def lookup_arm32_structured_register(
    asm_name: str, *, implicit: bool = False
) -> RegisterUse | None:
    """Map a register of nyxstone's structured result to the operand model.

    ``asm_name`` is the register spelling the instruction printer uses
    (``r4``, ``lr``, ``sp``, ``d0``, ``s3``, ``cpsr``). Returns None for
    registers outside the register table, which the structured builder
    drops; on ARM32 that is only the VFP system registers the text path
    never names.
    """
    name = (asm_name or "").strip().lower()
    if not name:
        return None
    reg = lookup_arm32_register(name)
    if reg is None:
        return None
    if name == "fpscr_nzcv":
        return RegisterUse(name="fpscr", family="fpscr", width=0, implicit=implicit)
    return RegisterUse(name=reg.name, family=reg.family, width=reg.width, implicit=implicit)


ARM32_SHIFT_OPS: frozenset[str] = frozenset({"lsl", "lsr", "asr", "ror", "rrx"})

ARM32_BARRIER_OPTIONS: frozenset[str] = frozenset(
    {
        "sy",
        "st",
        "ld",
        "ish",
        "ishst",
        "ishld",
        "nsh",
        "nshst",
        "nshld",
        "osh",
        "oshst",
        "oshld",
    }
)

# A program status register with the field mask an ``msr`` prints
# (``cpsr_fxc``, ``spsr_sc``, ``apsr_nzcvq``).
_STATUS_FIELDS_RE = re.compile(r"^(apsr|cpsr|spsr)_(?:[fsxc]{1,4}|(?:nzcvq?g?|g))$")
_LANE_REG_RE = re.compile(r"^([sdq]\d+)\[(\d+)\]$")
_IT_MNEMONIC_RE = re.compile(r"^it[te]{0,3}$")


def lookup_arm32_register(token: str) -> RegisterUse | None:
    """Resolve an ARM32 register name to a ``RegisterUse``."""
    key = (token or "").strip().lower()
    entry = ARM32_REGISTERS.get(key)
    if entry is None:
        match = _STATUS_FIELDS_RE.match(key)
        if match is None:
            return None
        entry = ("spsr" if match.group(1) == "spsr" else "flags", 0)
    family, width = entry
    return RegisterUse(name=key, family=family, width=width)


def parse_arm32_reg_or_lane(token: str) -> tuple[RegisterUse, int | None] | None:
    """Resolve an ARM32 register or NEON lane-indexed register (e.g. ``d0[0]``)."""
    key = (token or "").strip().lower()
    reg = lookup_arm32_register(key)
    if reg is not None:
        return reg, None
    match = _LANE_REG_RE.match(key)
    if not match:
        return None
    base_reg = lookup_arm32_register(match.group(1))
    if base_reg is None:
        return None
    return base_reg, int(match.group(2))


@dataclass(frozen=True)
class Arm32MnemonicSpec:
    """Semantics entry for one canonical ARM32 base mnemonic."""

    handler: str
    allows_s: bool = False
    mem_width: int | None = None
    reads_flags: bool = False
    writes_flags: bool = False
    writeback_mode: str = ""
    kind: InstructionKind = InstructionKind.OTHER
    # The load sign-extends the value it reads into the destination.
    signed: bool = False


def _build_arm32_semantics() -> dict[str, Arm32MnemonicSpec]:
    specs: dict[str, Arm32MnemonicSpec] = {}

    # Control flow.
    specs["b"] = Arm32MnemonicSpec(handler="branch", kind=InstructionKind.JUMP)
    specs["bl"] = Arm32MnemonicSpec(handler="call", kind=InstructionKind.CALL)
    specs["blx"] = Arm32MnemonicSpec(handler="blx", kind=InstructionKind.CALL)
    specs["bx"] = Arm32MnemonicSpec(handler="bx", kind=InstructionKind.INDIRECT_JUMP)
    specs["bxj"] = Arm32MnemonicSpec(handler="bx", kind=InstructionKind.INDIRECT_JUMP)
    specs["cbz"] = Arm32MnemonicSpec(handler="cbz", kind=InstructionKind.COND_BRANCH)
    specs["cbnz"] = Arm32MnemonicSpec(handler="cbz", kind=InstructionKind.COND_BRANCH)
    specs["tbb"] = Arm32MnemonicSpec(handler="tb", mem_width=1, kind=InstructionKind.INDIRECT_JUMP)
    specs["tbh"] = Arm32MnemonicSpec(handler="tb", mem_width=2, kind=InstructionKind.INDIRECT_JUMP)
    specs["it"] = Arm32MnemonicSpec(handler="it", reads_flags=True)

    # Single- and dual-register loads.
    for name, width in (
        ("ldr", 4),
        ("ldrt", 4),
        ("ldrex", 4),
        ("ldrb", 1),
        ("ldrbt", 1),
        ("ldrexb", 1),
        ("ldrh", 2),
        ("ldrht", 2),
        ("ldrexh", 2),
        ("vldr", None),
    ):
        specs[name] = Arm32MnemonicSpec(handler="ldr", mem_width=width)
    for name, width in (("ldrsb", 1), ("ldrsbt", 1), ("ldrsh", 2), ("ldrsht", 2)):
        specs[name] = Arm32MnemonicSpec(handler="ldr", mem_width=width, signed=True)
    for name in ("ldrd", "ldrexd"):
        specs[name] = Arm32MnemonicSpec(handler="ldrd", mem_width=8)

    # Single- and dual-register stores.
    for name, width in (
        ("str", 4),
        ("strt", 4),
        ("strb", 1),
        ("strbt", 1),
        ("strh", 2),
        ("strht", 2),
        ("vstr", None),
    ):
        specs[name] = Arm32MnemonicSpec(handler="str", mem_width=width)
    specs["strd"] = Arm32MnemonicSpec(handler="strd", mem_width=8)
    for name, width in (("strex", 4), ("strexb", 1), ("strexh", 2), ("strexd", 8)):
        specs[name] = Arm32MnemonicSpec(handler="strex", mem_width=width)

    # Stack and block memory transfers.
    specs["push"] = Arm32MnemonicSpec(handler="push")
    specs["pop"] = Arm32MnemonicSpec(handler="pop")
    specs["vpush"] = Arm32MnemonicSpec(handler="vpush")
    specs["vpop"] = Arm32MnemonicSpec(handler="vpop")

    for name, wb_mode in (
        ("ldm", "ia"),
        ("ldmia", "ia"),
        ("ldmfd", "ia"),
        ("ldmib", "ib"),
        ("ldmed", "ib"),
        ("ldmda", "da"),
        ("ldmfa", "da"),
        ("ldmdb", "db"),
        ("ldmea", "db"),
    ):
        specs[name] = Arm32MnemonicSpec(handler="ldm", writeback_mode=wb_mode)
    for name, wb_mode in (
        ("stm", "ia"),
        ("stmia", "ia"),
        ("stmea", "ia"),
        ("stmib", "ib"),
        ("stmfa", "ib"),
        ("stmda", "da"),
        ("stmed", "da"),
        ("stmdb", "db"),
        ("stmfd", "db"),
    ):
        specs[name] = Arm32MnemonicSpec(handler="stm", writeback_mode=wb_mode)

    for name, wb_mode in (("vldm", "ia"), ("vldmia", "ia"), ("vldmdb", "db")):
        specs[name] = Arm32MnemonicSpec(handler="vldm", writeback_mode=wb_mode)
    for name, wb_mode in (("vstm", "ia"), ("vstmia", "ia"), ("vstmdb", "db")):
        specs[name] = Arm32MnemonicSpec(handler="vstm", writeback_mode=wb_mode)

    # NEON element/structure load and store.
    for name in ("vld1", "vld2", "vld3", "vld4"):
        specs[name] = Arm32MnemonicSpec(handler="vld_struct")
    for name in ("vst1", "vst2", "vst3", "vst4"):
        specs[name] = Arm32MnemonicSpec(handler="vst_struct")

    # Coprocessor load/store and data movement.
    for name in ("ldc", "ldcl", "ldc2", "ldc2l"):
        specs[name] = Arm32MnemonicSpec(handler="ldc", mem_width=4)
    for name in ("stc", "stcl", "stc2", "stc2l"):
        specs[name] = Arm32MnemonicSpec(handler="stc", mem_width=4)
    for name in ("mcr", "mcr2", "mcrr", "mcrr2"):
        specs[name] = Arm32MnemonicSpec(handler="mcr")
    for name in ("mrc", "mrc2", "mrrc", "mrrc2"):
        specs[name] = Arm32MnemonicSpec(handler="mrc")
    for name in ("cdp", "cdp2"):
        specs[name] = Arm32MnemonicSpec(handler="cdp")

    # Data processing (flag-settable via optional 's' suffix).
    for name in ("add", "sub", "rsb", "and", "orr", "orn", "eor", "bic"):
        specs[name] = Arm32MnemonicSpec(handler="alu", allows_s=True)
    for name in ("adc", "sbc", "rsc"):
        specs[name] = Arm32MnemonicSpec(handler="alu", allows_s=True, reads_flags=True)
    for name in ("addw", "subw"):
        specs[name] = Arm32MnemonicSpec(handler="alu", allows_s=False)

    # Moves, shifts, bit manipulation.
    for name in ("mov", "mvn"):
        specs[name] = Arm32MnemonicSpec(handler="mov", allows_s=True)
    # ``neg``/``negs`` is the UAL alias of ``rsb rd, rm, #0``.
    specs["neg"] = Arm32MnemonicSpec(handler="unary", allows_s=True)
    specs["movw"] = Arm32MnemonicSpec(handler="mov")
    specs["movt"] = Arm32MnemonicSpec(handler="movt")
    specs["adr"] = Arm32MnemonicSpec(handler="adr")

    for name in ("lsl", "lsr", "asr", "ror"):
        specs[name] = Arm32MnemonicSpec(handler="shift", allows_s=True)
    specs["rrx"] = Arm32MnemonicSpec(handler="rrx", allows_s=True, reads_flags=True)

    for name in (
        "clz",
        "rbit",
        "rev",
        "rev16",
        "revsh",
        "sxtb",
        "sxth",
        "sxtb16",
        "uxtb",
        "uxth",
        "uxtb16",
    ):
        specs[name] = Arm32MnemonicSpec(handler="unary")

    for name in (
        "uxtah",
        "uxtab",
        "uxtab16",
        "sxtah",
        "sxtab",
        "sxtab16",
        "pkhbt",
        "pkhtb",
    ):
        specs[name] = Arm32MnemonicSpec(handler="ternary_alu")
    # The saturating arithmetic sets APSR.Q on saturation. The fork lists
    # the write; the text parser, which has no such list, takes it from here.
    for name in ("qadd", "qsub", "qdadd", "qdsub"):
        specs[name] = Arm32MnemonicSpec(handler="ternary_alu", writes_flags=True)

    # Parallel add and subtract. The plain signed and unsigned forms set the
    # APSR.GE bits; the saturating and halving forms leave them alone.
    for prefix in ("s", "q", "sh", "u", "uq", "uh"):
        for op in ("add16", "asx", "sax", "sub16", "add8", "sub8"):
            specs[f"{prefix}{op}"] = Arm32MnemonicSpec(
                handler="ternary_alu", writes_flags=prefix in ("s", "u")
            )
    # ``sel`` picks bytes by the APSR.GE bits.
    specs["sel"] = Arm32MnemonicSpec(handler="ternary_alu", reads_flags=True)

    specs["ubfx"] = Arm32MnemonicSpec(handler="bfx")
    specs["sbfx"] = Arm32MnemonicSpec(handler="bfx")
    specs["bfi"] = Arm32MnemonicSpec(handler="bfi")
    specs["bfc"] = Arm32MnemonicSpec(handler="bfc")
    for name in ("ssat", "usat", "ssat16", "usat16"):
        specs[name] = Arm32MnemonicSpec(handler="sat", writes_flags=True)

    # Multiply and divide.
    specs["mul"] = Arm32MnemonicSpec(handler="mul", allows_s=True)
    for name in (
        "smmul",
        "smmulr",
        "smulbb",
        "smulbt",
        "smultb",
        "smultt",
        "smulwb",
        "smulwt",
        "sdiv",
        "udiv",
    ):
        specs[name] = Arm32MnemonicSpec(handler="mul")

    specs["mla"] = Arm32MnemonicSpec(handler="mla", allows_s=True)
    for name in ("mls", "smmla", "smmlar", "smmls", "smmlsr"):
        specs[name] = Arm32MnemonicSpec(handler="mla")
    # The accumulating halfword multiplies set APSR.Q when the sum overflows;
    # the fork lists the write, the text parser takes it from here.
    for name in ("smlabb", "smlabt", "smlatb", "smlatt", "smlawb", "smlawt"):
        specs[name] = Arm32MnemonicSpec(handler="mla", writes_flags=True)

    for name in ("umull", "smull"):
        specs[name] = Arm32MnemonicSpec(handler="mull", allows_s=True)
    for name in ("umlal", "smlal"):
        specs[name] = Arm32MnemonicSpec(handler="mlal", allows_s=True)
    for name in ("umaal", "smlalbb", "smlalbt", "smlaltb", "smlaltt"):
        specs[name] = Arm32MnemonicSpec(handler="mlal")

    # Compare / test (write flags implicitly, no GPR destination).
    for name in ("cmp", "cmn", "tst", "teq"):
        specs[name] = Arm32MnemonicSpec(handler="cmp", writes_flags=True)

    # Barriers, system, traps, hints.
    for name in ("nop", "yield", "wfe", "wfi", "sev", "clrex"):
        specs[name] = Arm32MnemonicSpec(handler="nop")
    for name in ("dmb", "dsb", "isb"):
        specs[name] = Arm32MnemonicSpec(handler="barrier")
    specs["svc"] = Arm32MnemonicSpec(handler="svc", kind=InstructionKind.OTHER)
    # LLVM prints the permanently undefined encodings it uses for
    # ``llvm.trap`` (ARM ``0xe7ffdefe``, Thumb ``0xdefe``) as ``trap``.
    for name in ("udf", "bkpt", "trap"):
        specs[name] = Arm32MnemonicSpec(handler="trap", kind=InstructionKind.TRAP)
    specs["mrs"] = Arm32MnemonicSpec(handler="mrs")
    specs["msr"] = Arm32MnemonicSpec(handler="msr")
    for name in ("cpsid", "cpsie"):
        specs[name] = Arm32MnemonicSpec(handler="cps")
    for name in ("pld", "pldw", "pli"):
        specs[name] = Arm32MnemonicSpec(handler="prefetch")

    # VFP and NEON instructions.
    specs["vmrs"] = Arm32MnemonicSpec(handler="vmrs")
    specs["vmsr"] = Arm32MnemonicSpec(handler="vmsr")
    for name in ("vcmp", "vcmpe"):
        specs[name] = Arm32MnemonicSpec(handler="vcmp")
    specs["vmov"] = Arm32MnemonicSpec(handler="vmov")

    for name in (
        "vabs",
        "vneg",
        "vsqrt",
        "vcvt",
        "vcvtr",
        "vcvtb",
        "vcvtt",
        "vcvta",
        "vcvtn",
        "vcvtp",
        "vcvtm",
        "vmvn",
        "vmovl",
        "vmovn",
        "vqmovn",
        "vqmovun",
        "vrev16",
        "vrev32",
        "vrev64",
        "vdup",
        "vcnt",
        "vclz",
        "vcls",
        "vpaddl",
        "vqabs",
        "vqneg",
        "vrintz",
        "vrintr",
        "vrintx",
        "vrinta",
        "vrintn",
        "vrintp",
        "vrintm",
    ):
        specs[name] = Arm32MnemonicSpec(handler="vunary")

    for name in ("vtrn", "vuzp", "vzip", "vswp"):
        specs[name] = Arm32MnemonicSpec(handler="vinplace")

    for name in (
        "vadd",
        "vsub",
        "vmul",
        "vdiv",
        "vand",
        "vorr",
        "veor",
        "vbic",
        "vorn",
        "vmin",
        "vmax",
        "vpadd",
        "vpmin",
        "vpmax",
        "vceq",
        "vcge",
        "vcgt",
        "vcle",
        "vclt",
        "vtst",
        "vshl",
        "vshr",
        "vsra",
        "vrshr",
        "vrsra",
        "vqrshl",
        "vqshl",
        "vqshlu",
        "vshll",
        "vshrn",
        "vrshrn",
        "vqshrn",
        "vqshrun",
        "vqadd",
        "vqsub",
        "vhadd",
        "vhsub",
        "vrhadd",
        "vabd",
        "vaddl",
        "vaddw",
        "vsubl",
        "vsubw",
        "vmull",
        "vpmul",
        "vnmul",
        # The ARMv8 Crypto Extension's AES rounds read and update the state
        # in their first register; the `.8` data-type suffix these print
        # with is stripped by the mnemonic splitter, so the base name is
        # the table key. The two-operand SHA-256 schedule form and SHA-1's
        # schedule update read their destination the same way.
        "aese",
        "aesd",
        "sha1su1",
        "sha256su0",
    ):
        specs[name] = Arm32MnemonicSpec(handler="valu")

    # The three-operand SHA-1 and SHA-256 forms accumulate into their first
    # register. `sha1h` runs the fixed rotate, and aesmc and aesimc the
    # (inverse) MixColumns step, on the second register alone and write
    # only their destination (Arm ARM, AESMC: Q[d] = AESMixColumns(Q[m])).
    for name in ("sha1c", "sha1p", "sha1m", "sha1su0", "sha256h", "sha256h2", "sha256su1"):
        specs[name] = Arm32MnemonicSpec(handler="vaccum")
    for name in ("sha1h", "aesmc", "aesimc"):
        specs[name] = Arm32MnemonicSpec(handler="vunary")

    for name in (
        "vmla",
        "vmls",
        "vnmla",
        "vnmls",
        "vfma",
        "vfms",
        "vfnma",
        "vfnms",
        "vbif",
        "vbit",
        "vbsl",
        "vaba",
        "vabal",
        "vmlal",
        "vmlsl",
        "vsli",
        "vsri",
        "vpadal",
    ):
        specs[name] = Arm32MnemonicSpec(handler="vaccum")

    specs["vext"] = Arm32MnemonicSpec(handler="vext")
    for name in ("vtbl", "vtbx"):
        specs[name] = Arm32MnemonicSpec(handler="vtbl")

    return specs


ARM32_SEMANTICS: dict[str, Arm32MnemonicSpec] = _build_arm32_semantics()


def split_arm32_mnemonic(
    raw_mnemonic: str,
) -> tuple[str, bool, str | None, str | None, str | None] | None:
    """Split an ARM32 UAL mnemonic into ``(base, sets_flags, cond, dtype, it_mask)``.

    Strips trailing ``.w``/``.n`` width qualifiers and preserves VFP/NEON type
    suffixes (such as ``.f32.s32``) before matching base mnemonics, optional
    flag-setting ``s`` suffixes, and optional 2-character condition codes.
    """
    mnem = (raw_mnemonic or "").strip().lower()
    if not mnem:
        return None

    # Thumb IT-block instruction (it, itt, ite, ..., itttt).
    if _IT_MNEMONIC_RE.match(mnem):
        return "it", False, None, None, mnem[1:]

    # Strip Thumb-2 width qualifier (.w or .n).
    if mnem.endswith((".w", ".n")):
        mnem = mnem[:-2]

    # Split VFP/NEON data-type suffix (e.g. vcvtne.f32.s32 -> vcvtne, .f32.s32).
    dtype: str | None = None
    dot_idx = mnem.find(".")
    if dot_idx != -1:
        dtype = mnem[dot_idx:]
        stem = mnem[:dot_idx]
    else:
        stem = mnem

    if not stem:
        return None

    # 1. Exact base mnemonic match.
    if stem in ARM32_SEMANTICS:
        return stem, False, None, dtype, None

    # 2. Unconditional flag-setting form (<base>s).
    if stem.endswith("s"):
        cand = stem[:-1]
        spec = ARM32_SEMANTICS.get(cand)
        if spec is not None and spec.allows_s:
            return cand, True, None, dtype, None

    # 3. Conditional non-flag-setting form (<base><cc>).
    if len(stem) > 2 and stem[-2:] in ARM32_CONDITIONS:
        cond = stem[-2:]
        cand = stem[:-2]
        if cand in ARM32_SEMANTICS:
            return cand, False, (None if cond == "al" else cond), dtype, None

    # 4. UAL conditional flag-setting form (<base>s<cc>).
    if len(stem) > 3 and stem[-2:] in ARM32_CONDITIONS and stem[-3] == "s":
        cond = stem[-2:]
        cand = stem[:-3]
        spec = ARM32_SEMANTICS.get(cand)
        if spec is not None and spec.allows_s:
            return cand, True, (None if cond == "al" else cond), dtype, None

    # 5. Pre-UAL conditional flag-setting form (<base><cc>s).
    if len(stem) > 3 and stem.endswith("s") and stem[-3:-1] in ARM32_CONDITIONS:
        cond = stem[-3:-1]
        cand = stem[:-3]
        spec = ARM32_SEMANTICS.get(cand)
        if spec is not None and spec.allows_s:
            return cand, True, (None if cond == "al" else cond), dtype, None

    return None


UNPREDICTABLE_DETAIL = "the encoding is UNPREDICTABLE"
USER_BANK_DETAIL = "the user-bank block transfers name registers the model does not carry"

_MULTIPLY_PREFIXES = (
    "mul",
    "mla",
    "mls",
    "umull",
    "umlal",
    "umaal",
    "smul",
    "smla",
    "smlal",
    "smlsl",
    "smmul",
    "smmla",
    "smmls",
    "smuad",
    "smusd",
    "smlsd",
    "usad",
)


_SINGLE_TARGET_TRANSFERS = frozenset(
    {
        "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrt", "ldrbt", "ldrht", "ldrsbt", "ldrsht",
        "str", "strb", "strh", "strt", "strbt", "strht",
    }
)  # fmt: skip
_NEON_STRUCTURE_RE = re.compile(r"^v(ld|st)[1-4]$")


def _explicit(regs) -> list:
    return [r for r in regs if not r.implicit and r.family != "flags"]


def arm32_unpredictable(base: str, memory, regs_read, regs_written, *, thumb: bool) -> bool:
    """Whether the architecture manual calls this encoding UNPREDICTABLE.

    The text parser has no marker from the fork, so it applies the manual's
    own decode rules: a base register of the pc with writeback, for the
    block transfers and the NEON structure transfers; the pc as the offset
    register; the pc as the target of ``ldrd`` or a load-exclusive; the pc as
    the operand of ``blx``; a multiply that writes the pc; a store-exclusive
    whose status register is also a source; a single-register transfer (or
    ``ldrd``) with writeback whose data register is its base register, or an
    ``ldrd`` whose two targets are one register; a store-exclusive based on
    pc; and a Thumb ``ldm`` or ``pop`` that lists both lr and pc.
    """
    written = _explicit(regs_written)
    written_families = {r.family for r in written}
    read_families = {r.family for r in _explicit(regs_read)}
    writes_pc = "pc" in written_families
    pc_base = any(m.base is not None and m.base.family == "pc" for m in memory)
    if any(
        m.writeback.value != "none" and m.base is not None and m.base.family == "pc"
        for m in memory
    ):
        return True
    if pc_base and (base.startswith(("ldm", "stm")) or _NEON_STRUCTURE_RE.match(base)):
        return True
    if any(
        (m.index is not None and m.index.family == "pc")
        or (m.offset_register is not None and m.offset_register.family == "pc")
        for m in memory
    ):
        return True
    if base == "blx" and "pc" in read_families:
        return True
    if writes_pc and (base == "ldrd" or base.startswith(("ldrex", "ldaex"))):
        return True
    if writes_pc and base.startswith(_MULTIPLY_PREFIXES):
        return True
    if base.startswith(("strex", "stlex")) and (pc_base or written_families & read_families):
        return True
    if base == "ldrd":
        # The two targets and the base, or the two targets without writeback,
        # are distinct registers.
        expected = 3 if any(m.writeback.value != "none" for m in memory) else 2
        if len(written_families) < expected:
            return True
    if any(m.writeback.value != "none" for m in memory):
        if (
            base in _SINGLE_TARGET_TRANSFERS
            and len(written_families if base.startswith("ldr") else read_families) == 1
        ):
            return True

    return thumb and base.startswith(("ldm", "pop")) and {"lr", "pc"} <= written_families

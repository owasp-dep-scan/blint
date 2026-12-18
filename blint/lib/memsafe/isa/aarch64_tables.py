"""Register and instruction semantics tables for AArch64."""

from __future__ import annotations

from dataclasses import dataclass

from blint.lib.memsafe.isa.model import InstructionKind, RegisterUse

AARCH64_CONDITIONS: frozenset[str] = frozenset(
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
        "nv",
    }
)

AARCH64_SHIFT_OPS: frozenset[str] = frozenset({"lsl", "lsr", "asr", "ror", "msl"})

AARCH64_EXTEND_OPS: frozenset[str] = frozenset(
    {"uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"}
)

AARCH64_BTI_TARGETS: frozenset[str] = frozenset({"c", "j", "jc"})

AARCH64_SM_MODES: frozenset[str] = frozenset({"sm", "za"})

# The CRm field each barrier option names; a bare ``isb`` means ``sy``.
AARCH64_BARRIER_CODES: dict[str, int] = {
    "oshld": 1,
    "oshst": 2,
    "osh": 3,
    "nshld": 5,
    "nshst": 6,
    "nsh": 7,
    "ishld": 9,
    "ishst": 10,
    "ish": 11,
    "ld": 13,
    "st": 14,
    "sy": 15,
}

# The 5-bit prefetch operation: type (pld, pli, pst), target level (l1 to
# l3, slc) and policy (keep, strm), as ``type:target:policy``.
AARCH64_PREFETCH_OPS: dict[str, int] = {
    f"{kind}{level}{policy}": (type_code << 3) | (level_code << 1) | policy_code
    for type_code, kind in enumerate(("pld", "pli", "pst"))
    for level_code, level in enumerate(("l1", "l2", "l3", "slc"))
    for policy_code, policy in enumerate(("keep", "strm"))
}
AARCH64_PREFETCH_OPS["ir"] = 24  # the instruction-region prefetch (FEAT_PRFMSLC)

# Element widths in bits for SIMD vector arrangements and lanes.
_VECTOR_ARRANGEMENT_BITS: dict[str, int] = {
    "16b": 128,
    "8b": 64,
    "8h": 128,
    "4h": 64,
    "4s": 128,
    "2s": 64,
    "2d": 128,
    "1d": 64,
    "1q": 128,
}

_VECTOR_ELEM_BITS: dict[str, int] = {
    "b": 8,
    "h": 16,
    "s": 32,
    "d": 64,
    "q": 128,
}

# Element groups used by the indexed dot-product forms (``v2.4b[1]``).
_VECTOR_GROUP_BITS: dict[str, int] = {"4b": 32, "2h": 32}


def _build_base_regs() -> dict[str, tuple[str, int]]:
    regs: dict[str, tuple[str, int]] = {}
    for i in range(31):
        fam = f"x{i}"
        regs[f"x{i}"] = (fam, 64)
        regs[f"w{i}"] = (fam, 32)
    regs["fp"] = ("x29", 64)
    regs["lr"] = ("x30", 64)
    regs["sp"] = ("sp", 64)
    regs["wsp"] = ("sp", 32)
    regs["xzr"] = ("xzr", 64)
    regs["wzr"] = ("xzr", 32)
    regs["pc"] = ("pc", 64)
    regs["nzcv"] = ("flags", 0)
    for i in range(32):
        vfam = f"v{i}"
        regs[f"v{i}"] = (vfam, 128)
        regs[f"q{i}"] = (vfam, 128)
        regs[f"d{i}"] = (vfam, 64)
        regs[f"s{i}"] = (vfam, 32)
        regs[f"h{i}"] = (vfam, 16)
        regs[f"b{i}"] = (vfam, 8)
        regs[f"z{i}"] = (f"z{i}", 128)
    for i in range(16):
        regs[f"p{i}"] = (f"p{i}", 16)
        # The predicate-as-counter spelling names the same register.
        regs[f"pn{i}"] = (f"p{i}", 16)
    # The SME array storage (ZA) and the SME2 lookup table (ZT0): ZA is one
    # family whatever slice or tile a form names, and its size is
    # SVL x SVL bytes, so no fixed width is stated; ZT0 is 512 bits.
    regs["za"] = ("za", 0)
    regs["zt0"] = ("zt0", 512)
    return regs


AARCH64_BASE_REGS: dict[str, tuple[str, int]] = _build_base_regs()


def lookup_aarch64_register(token: str) -> RegisterUse | None:
    """Resolve an AArch64 register spelling to a ``RegisterUse``.

    Handles GPRs (``x0``-``x30``, ``w0``-``w30``, ``fp``, ``lr``, ``sp``,
    ``wsp``, ``xzr``, ``wzr``), scalar/SIMD FP registers (``v0``-``v31``,
    ``q/d/s/h/b0``-``31``), vector arrangements and lanes (``v0.16b``,
    ``v0.4s``, ``v0.b[0]``, ``v0.d[1]``), SVE vector/predicate registers
    (``z0.s``, ``p0.s``, ``p0/z``, ``p0/m``), and ``nzcv``.
    """
    raw = (token or "").strip().lower()
    if not raw:
        return None
    direct = AARCH64_BASE_REGS.get(raw)
    if direct is not None:
        family, width = direct
        return RegisterUse(name=raw, family=family, width=width)

    # SVE governing predicate: p0/z, p0/m
    if "/" in raw:
        head, tail = raw.split("/", 1)
        digits = head[2:] if head.startswith("pn") else head[1:]
        if tail in ("z", "m") and head.startswith("p") and digits.isdigit():
            idx = int(digits)
            if 0 <= idx <= 15:
                return RegisterUse(name=raw, family=f"p{idx}", width=16)
        return None

    # Vector arrangement / lane or SVE element qualifier: v0.16b, v0.b[0], z0.s, p0.s
    if "." in raw:
        base, suffix = raw.split(".", 1)
        if not base or not suffix:
            return None
        # The SME tile names the structured result prints (``za0.s``).
        if base == "za" or (base.startswith("za") and base[2:].isdigit()):
            return (
                RegisterUse(name=raw, family="za", width=0) if suffix in _VECTOR_ELEM_BITS else None
            )
        prefix = base[0]
        num_str = base[1:]
        if not num_str.isdigit():
            return None
        idx = int(num_str)

        if prefix == "v" and 0 <= idx <= 31:
            if suffix in _VECTOR_ARRANGEMENT_BITS:
                return RegisterUse(
                    name=raw, family=f"v{idx}", width=_VECTOR_ARRANGEMENT_BITS[suffix]
                )
            if suffix in _VECTOR_ELEM_BITS:
                return RegisterUse(name=raw, family=f"v{idx}", width=_VECTOR_ELEM_BITS[suffix])
            # Indexed lane: b[0], h[3], s[1], d[1], and the dot-product
            # element groups 4b[1] and 2h[1].
            if "[" in suffix and suffix.endswith("]"):
                elem, idx_part = suffix.split("[", 1)
                lane_str = idx_part[:-1].strip()
                if not lane_str.isdigit():
                    return None
                if elem in _VECTOR_ELEM_BITS:
                    return RegisterUse(name=raw, family=f"v{idx}", width=_VECTOR_ELEM_BITS[elem])
                if elem in _VECTOR_GROUP_BITS:
                    return RegisterUse(name=raw, family=f"v{idx}", width=_VECTOR_GROUP_BITS[elem])
            return None

        if prefix == "z" and 0 <= idx <= 31:
            if suffix in _VECTOR_ELEM_BITS:
                return RegisterUse(name=raw, family=f"z{idx}", width=128)
            if "[" in suffix and suffix.endswith("]"):
                elem, idx_part = suffix.split("[", 1)
                lane_str = idx_part[:-1].strip()
                if elem in _VECTOR_ELEM_BITS and lane_str.isdigit():
                    return RegisterUse(name=raw, family=f"z{idx}", width=_VECTOR_ELEM_BITS[elem])
            return None

        if prefix == "p" and 0 <= idx <= 15:
            if suffix in _VECTOR_ELEM_BITS:
                return RegisterUse(name=raw, family=f"p{idx}", width=16)
            return None

    return None


def vector_element_bytes(reg_name: str) -> int | None:
    """Return the single-element byte width for a vector spelling like ``v0.16b``."""
    low = (reg_name or "").strip().lower()
    if "." not in low:
        return None
    suffix = low.split(".", 1)[1]
    if "[" in suffix:
        suffix = suffix.split("[", 1)[0]
    if suffix and suffix[-1] in _VECTOR_ELEM_BITS:
        return _VECTOR_ELEM_BITS[suffix[-1]] // 8
    return None


def make_implicit_aarch64_reg(role: str) -> RegisterUse:
    """Build an implicit ``RegisterUse`` for AArch64 fixed registers."""
    if role == "flags":
        return RegisterUse(name="nzcv", family="flags", width=0, implicit=True)
    if role == "pc":
        return RegisterUse(name="pc", family="pc", width=64, implicit=True)
    reg = lookup_aarch64_register(role)
    if reg is None:
        return RegisterUse(name=role, family=role, width=64, implicit=True)
    return RegisterUse(name=reg.name, family=reg.family, width=reg.width, implicit=True)


# The FP status and control registers and the SVE vector-granule register
# (``vg``) the fork lists as accessed.
_AARCH64_FP_STATE_REGS: frozenset[str] = frozenset({"fpsr", "fpcr", "vg"})


def lookup_aarch64_structured_register(
    asm_name: str, *, implicit: bool = False
) -> RegisterUse | None:
    """Map a register of nyxstone's structured result to the operand model.

    ``asm_name`` is the register spelling the instruction printer uses, the
    same spelling the text parsers key on (``x29``, ``w0``, ``d0``, ...).
    Returns None for registers the model does not carry.
    """
    name = (asm_name or "").strip().lower()
    if not name:
        return None
    if name in _AARCH64_FP_STATE_REGS:
        return RegisterUse(name=name, family=name, width=64, implicit=implicit)
    if name in ("nzcv", "flags"):
        # blint models NZCV as an implicit width-0 ``flags`` family entry.
        return RegisterUse(name="nzcv", family="flags", width=0, implicit=implicit)
    if name == "pc":
        return RegisterUse(name="pc", family="pc", width=64, implicit=implicit)
    # The register tuples of the structure and exclusive-pair forms
    # (``Q0_Q1``, ``X6_X7``) reach the operands as one wide register; the
    # fork expands the members into its register lists, so the operand
    # maps onto the first member and the lists supply the rest.
    if "_" in name:
        name = name.split("_", 1)[0]
    reg = lookup_aarch64_register(name)
    if reg is None:
        return None
    return RegisterUse(name=reg.name, family=reg.family, width=reg.width, implicit=implicit)


@dataclass(frozen=True)
class AArch64Spec:
    """Semantics entry for a single AArch64 mnemonic."""

    pattern: str
    kind: InstructionKind = InstructionKind.OTHER
    implicit_reads: tuple[str, ...] = ()
    implicit_writes: tuple[str, ...] = ()
    mem_width: int | None = None
    reads_flags: bool = False
    writes_flags: bool = False
    condition: str | None = None
    # The load sign-extends the value it reads into the destination.
    signed: bool = False
    # The memory access changes or reads allocation tags only, not data.
    tag_only: bool = False
    # The destination register is also read (a partial or merging write).
    reads_dest: bool = False


def _build_aarch64_specs() -> dict[str, AArch64Spec]:
    specs: dict[str, AArch64Spec] = {}

    def add(names: tuple[str, ...], spec: AArch64Spec) -> None:
        for name in names:
            specs[name] = spec

    # Control-flow instructions.
    specs["bl"] = AArch64Spec(
        pattern="branch_imm",
        kind=InstructionKind.CALL,
        implicit_writes=("x30",),
    )
    add(
        ("blr", "blraaz", "blrabz"),
        AArch64Spec(
            pattern="branch_reg",
            kind=InstructionKind.INDIRECT_CALL,
            implicit_writes=("x30",),
        ),
    )
    add(
        ("blraa", "blrab"),
        AArch64Spec(
            pattern="branch_reg2",
            kind=InstructionKind.INDIRECT_CALL,
            implicit_writes=("x30",),
        ),
    )
    specs["b"] = AArch64Spec(pattern="branch_imm", kind=InstructionKind.JUMP)
    add(
        ("br", "braaz", "brabz"),
        AArch64Spec(pattern="branch_reg", kind=InstructionKind.INDIRECT_JUMP),
    )
    add(
        ("braa", "brab"),
        AArch64Spec(pattern="branch_reg2", kind=InstructionKind.INDIRECT_JUMP),
    )
    # ``b.cond`` and the FEAT_HBC ``bc.cond``. ``al`` and ``nv`` always
    # branch: ConditionHolds is true for cond<3:1> == '111' without
    # reading NZCV.
    for cond in AARCH64_CONDITIONS:
        for prefix in ("b", "bc"):
            specs[f"{prefix}.{cond}"] = AArch64Spec(
                pattern="branch_imm",
                kind=InstructionKind.COND_BRANCH,
                reads_flags=cond not in ("al", "nv"),
                condition=cond,
            )
    add(("cbz", "cbnz"), AArch64Spec(pattern="cbz", kind=InstructionKind.COND_BRANCH))
    add(("tbz", "tbnz"), AArch64Spec(pattern="tbz", kind=InstructionKind.COND_BRANCH))
    specs["ret"] = AArch64Spec(pattern="ret", kind=InstructionKind.RETURN)
    add(
        ("retaa", "retab"),
        AArch64Spec(
            pattern="no_ops",
            kind=InstructionKind.RETURN,
            implicit_reads=("x30", "sp"),
        ),
    )
    add(("eret", "eretaa", "eretab"), AArch64Spec(pattern="no_ops", kind=InstructionKind.RETURN))
    # FEAT_PAuth_LR returns. The immediate of ``retaasppc`` is the offset back
    # to the signing instruction (the extra modifier), not a branch target;
    # the ``r`` forms take that address in a register instead.
    add(
        ("retaasppc", "retabsppc"),
        AArch64Spec(pattern="opt_imm", kind=InstructionKind.RETURN, implicit_reads=("x30", "sp")),
    )
    add(
        ("retaasppcr", "retabsppcr"),
        AArch64Spec(
            pattern="branch_reg", kind=InstructionKind.RETURN, implicit_reads=("x30", "sp")
        ),
    )

    # Traps and supervisor calls.
    add(("brk", "hlt", "udf"), AArch64Spec(pattern="opt_imm", kind=InstructionKind.TRAP))
    add(("svc", "hvc", "smc"), AArch64Spec(pattern="opt_imm"))

    # PC-relative address calculation.
    specs["adr"] = AArch64Spec(pattern="adr")
    specs["adrp"] = AArch64Spec(pattern="adrp")

    # Hints, barriers, SME mode toggles, and PAC.
    add(
        (
            "nop",
            "yield",
            "wfe",
            "wfi",
            "sev",
            "sevl",
            "clrex",
            "pacm",
            "csdb",
            "esb",
            "sb",
            "ssbb",
            "pssbb",
        ),
        AArch64Spec(pattern="no_ops"),
    )
    specs["hint"] = AArch64Spec(pattern="opt_imm")
    specs["bti"] = AArch64Spec(pattern="bti")
    add(("dmb", "dsb", "isb"), AArch64Spec(pattern="barrier"))
    add(("smstop", "smstart"), AArch64Spec(pattern="sm_toggle"))
    add(
        ("paciasp", "pacibsp", "autiasp", "autibsp"),
        AArch64Spec(
            pattern="no_ops",
            implicit_reads=("x30", "sp"),
            implicit_writes=("x30",),
        ),
    )
    # FEAT_PAuth_LR signing and authentication of lr with the PC as an extra
    # modifier: the sign forms take no operand, ``auti*sppc`` takes the
    # offset back to the signing instruction and ``auti*sppcr`` a register.
    add(
        ("paciasppc", "pacibsppc", "pacnbiasppc", "pacnbibsppc"),
        AArch64Spec(pattern="no_ops", implicit_reads=("x30", "sp"), implicit_writes=("x30",)),
    )
    add(
        ("autiasppc", "autibsppc"),
        AArch64Spec(pattern="opt_imm", implicit_reads=("x30", "sp"), implicit_writes=("x30",)),
    )
    add(
        ("autiasppcr", "autibsppcr"),
        AArch64Spec(pattern="branch_reg", implicit_reads=("x30", "sp"), implicit_writes=("x30",)),
    )
    add(
        ("autia1716", "autib1716", "pacia1716", "pacib1716"),
        AArch64Spec(
            pattern="no_ops",
            implicit_reads=("x17", "x16"),
            implicit_writes=("x17",),
        ),
    )
    specs["xpaclri"] = AArch64Spec(
        pattern="no_ops", implicit_reads=("x30",), implicit_writes=("x30",)
    )
    add(
        (
            "paciza",
            "pacizb",
            "pacdza",
            "pacdzb",
            "autiza",
            "autizb",
            "autdza",
            "autdzb",
            "xpaci",
            "xpacd",
        ),
        AArch64Spec(pattern="rmw_1"),
    )
    add(
        ("pacda", "pacdb", "pacia", "pacib", "autda", "autdb", "autia", "autib"),
        AArch64Spec(pattern="rmw_2"),
    )
    specs["pacga"] = AArch64Spec(pattern="alu")

    # System register access.
    specs["mrs"] = AArch64Spec(pattern="mrs")
    specs["msr"] = AArch64Spec(pattern="msr")

    # Cache, TLB and address-translation maintenance (``sys`` aliases).
    specs["dc"] = AArch64Spec(pattern="dc")
    add(("ic", "tlbi", "at", "cfp", "dvp", "cpp", "brb"), AArch64Spec(pattern="sys_alias"))
    specs["sys"] = AArch64Spec(pattern="sys")
    specs["sysl"] = AArch64Spec(pattern="sysl")

    # Single-register loads.
    add(
        ("ldr", "ldur", "ldar", "ldxr", "ldaxr", "ldtr", "ldlar", "ldapr", "ldapur"),
        AArch64Spec(pattern="load"),
    )
    add(
        ("ldrb", "ldurb", "ldarb", "ldxrb", "ldaxrb", "ldtrb", "ldlarb", "ldaprb", "ldapurb"),
        AArch64Spec(pattern="load", mem_width=1),
    )
    add(
        ("ldrsb", "ldursb", "ldtrsb", "ldapursb"),
        AArch64Spec(pattern="load", mem_width=1, signed=True),
    )
    add(
        ("ldrh", "ldurh", "ldarh", "ldxrh", "ldaxrh", "ldtrh", "ldlarh", "ldaprh", "ldapurh"),
        AArch64Spec(pattern="load", mem_width=2),
    )
    add(
        ("ldrsh", "ldursh", "ldtrsh", "ldapursh"),
        AArch64Spec(pattern="load", mem_width=2, signed=True),
    )
    add(
        ("ldrsw", "ldursw", "ldtrsw", "ldapursw"),
        AArch64Spec(pattern="load", mem_width=4, signed=True),
    )
    # Pointer-authenticated loads: always a 64-bit Xt.
    add(("ldraa", "ldrab"), AArch64Spec(pattern="load", mem_width=8))
    # ``ldg`` reads the allocation tag of the granule and merges it into
    # bits 59:56 of Xt, keeping the other bits of Xt.
    specs["ldg"] = AArch64Spec(pattern="load", mem_width=16, tag_only=True, reads_dest=True)

    # Pair loads.
    add(("ldp", "ldnp", "ldxp", "ldaxp"), AArch64Spec(pattern="load_pair"))
    specs["ldpsw"] = AArch64Spec(pattern="load_pair", mem_width=8, signed=True)

    # Single-register stores.
    add(("str", "stur", "stlr", "sttr", "stllr"), AArch64Spec(pattern="store"))
    add(("strb", "sturb", "stlrb", "sttrb", "stllrb"), AArch64Spec(pattern="store", mem_width=1))
    add(("strh", "sturh", "stlrh", "sttrh", "stllrh"), AArch64Spec(pattern="store", mem_width=2))
    # ``stg``/``st2g`` set allocation tags only; ``stzg``/``stz2g`` also zero
    # the data of the granules, so they are real 16- or 32-byte writes.
    specs["stg"] = AArch64Spec(pattern="store", mem_width=16, tag_only=True)
    specs["st2g"] = AArch64Spec(pattern="store", mem_width=32, tag_only=True)
    specs["stzg"] = AArch64Spec(pattern="store", mem_width=16)
    specs["stz2g"] = AArch64Spec(pattern="store", mem_width=32)

    # Pair stores. ``stgp`` stores two registers (16 bytes) and the tag.
    add(("stp", "stnp"), AArch64Spec(pattern="store_pair"))
    specs["stgp"] = AArch64Spec(pattern="store_pair", mem_width=16)

    # Exclusive stores (status_reg, value_reg[, value_reg2], mem).
    add(("stxr", "stlxr"), AArch64Spec(pattern="store_excl"))
    add(("stxrb", "stlxrb"), AArch64Spec(pattern="store_excl", mem_width=1))
    add(("stxrh", "stlxrh"), AArch64Spec(pattern="store_excl", mem_width=2))
    add(("stxp", "stlxp"), AArch64Spec(pattern="store_excl_pair"))

    # LSE atomics: ldadd/ldclr/ldeor/ldset/ldsmax/ldsmin/ldumax/ldumin/swp + ordering + size.
    for root in (
        "ldadd",
        "ldclr",
        "ldeor",
        "ldset",
        "ldsmax",
        "ldsmin",
        "ldumax",
        "ldumin",
        "swp",
    ):
        for order in ("", "a", "l", "al"):
            specs[f"{root}{order}"] = AArch64Spec(pattern="atomic_ldop")
            specs[f"{root}{order}b"] = AArch64Spec(pattern="atomic_ldop", mem_width=1)
            specs[f"{root}{order}h"] = AArch64Spec(pattern="atomic_ldop", mem_width=2)

    for root in ("stadd", "stclr", "steor", "stset", "stsmax", "stsmin", "stumax", "stumin"):
        for order in ("", "l"):
            specs[f"{root}{order}"] = AArch64Spec(pattern="atomic_stop")
            specs[f"{root}{order}b"] = AArch64Spec(pattern="atomic_stop", mem_width=1)
            specs[f"{root}{order}h"] = AArch64Spec(pattern="atomic_stop", mem_width=2)

    # Compare-and-swap (single and pair).
    for order in ("", "a", "l", "al"):
        specs[f"cas{order}"] = AArch64Spec(pattern="atomic_cas")
        specs[f"cas{order}b"] = AArch64Spec(pattern="atomic_cas", mem_width=1)
        specs[f"cas{order}h"] = AArch64Spec(pattern="atomic_cas", mem_width=2)
        specs[f"casp{order}"] = AArch64Spec(pattern="atomic_casp")

    # SIMD structure loads and stores.
    add(("ld1", "ld2", "ld3", "ld4"), AArch64Spec(pattern="load_struct"))
    add(("ld1r", "ld2r", "ld3r", "ld4r"), AArch64Spec(pattern="load_struct_rep"))
    add(("st1", "st2", "st3", "st4"), AArch64Spec(pattern="store_struct"))

    # SVE memory instructions. A contiguous vector load or store reads
    # or writes one vector per active element, so its reach scales with
    # the run-time vector length: the model marks it vl_scaled and
    # leaves the width unset, and a gather or scatter addresses one
    # access per element (element_addressed). The same mnemonics cover
    # both shapes, the operands decide, so both carry the sve_load and
    # sve_store patterns.
    for element in ("b", "h", "w", "d", "q"):
        add((f"ld1{element}", f"ldnt1{element}"), AArch64Spec(pattern="sve_load"))
        add((f"st1{element}", f"stnt1{element}"), AArch64Spec(pattern="sve_store"))
        for count in ("2", "3", "4"):
            add((f"ld{count}{element}",), AArch64Spec(pattern="sve_load"))
            add((f"st{count}{element}",), AArch64Spec(pattern="sve_store"))
    # The sign-extending contiguous and gather forms, the first-fault
    # (ldff1*) and non-fault (ldnf1*) loads, which read like ld1* but may
    # stop at a faulting element, and the non-temporal sign-extending
    # gathers of SVE2.
    for sign in ("", "s"):
        for element in ("b", "h", "w", "d"):
            if sign and element == "d":
                continue
            suffix = f"{sign}{element}"
            add(
                (f"ld1{suffix}", f"ldff1{suffix}", f"ldnf1{suffix}"),
                AArch64Spec(pattern="sve_load", signed=bool(sign)),
            )
            if sign:
                add((f"ldnt1{suffix}",), AArch64Spec(pattern="sve_load", signed=True))
    # The broadcast forms, one element copied to every lane of a vector
    # (ld1rs* sign-extend it), and the quadword and octoword broadcasts
    # (ld1rq*, ld1ro*), which read a fixed 16 or 32 bytes.
    add(("ld1rb", "ld1rh", "ld1rw", "ld1rd"), AArch64Spec(pattern="sve_load"))
    add(("ld1rsb", "ld1rsh", "ld1rsw"), AArch64Spec(pattern="sve_load", signed=True))
    for element in ("b", "h", "w", "d"):
        add((f"ld1rq{element}", f"ld1ro{element}"), AArch64Spec(pattern="sve_load"))

    # SVE prefetches (prfu is the unscaled form).
    add(
        ("prfb", "prfh", "prfw", "prfd", "prfub", "prfuh", "prfuw", "prfud"),
        AArch64Spec(pattern="prefetch"),
    )

    # Prefetch.
    add(("prfm", "prfum"), AArch64Spec(pattern="prefetch"))

    # Comparisons and flag-only tests (never write op0).
    add(("cmp", "cmn", "tst"), AArch64Spec(pattern="cmp", writes_flags=True))
    add(("fcmp", "fcmpe"), AArch64Spec(pattern="fcmp", writes_flags=True))
    add(
        ("ccmp", "ccmn", "fccmp", "fccmpe"),
        AArch64Spec(pattern="ccmp", reads_flags=True, writes_flags=True),
    )

    # Conditional select / set / inc / inv / neg (read flags).
    add(
        ("csel", "csinc", "csinv", "csneg", "fcsel"), AArch64Spec(pattern="csel", reads_flags=True)
    )
    add(("cset", "csetm"), AArch64Spec(pattern="cset", reads_flags=True))
    add(("cinc", "cinv", "cneg"), AArch64Spec(pattern="cinc", reads_flags=True))

    # Flag-setting ALU.
    add(("adds", "subs", "ands", "bics", "negs"), AArch64Spec(pattern="alu", writes_flags=True))
    add(
        ("adcs", "sbcs", "ngcs"),
        AArch64Spec(pattern="alu", reads_flags=True, writes_flags=True),
    )

    # Flag-reading (non-flag-setting) ALU.
    add(("adc", "sbc", "ngc"), AArch64Spec(pattern="alu", reads_flags=True))

    # Read-modify-write ALU / bitfield / SIMD accumulate.
    add(
        (
            "movk",
            "bfm",
            "bfi",
            "bfxil",
            "bfc",
            "bit",
            "bif",
            "bsl",
            "ins",
            "fmla",
            "fmls",
            "mla",
            "mls",
            "umlal",
            "umlal2",
            "smlal",
            "smlal2",
            "umlsl",
            "umlsl2",
            "smlsl",
            "smlsl2",
            "tbx",
            "sli",
            "sri",
            "aese",
            "aesd",
            # The sve-aes2 multi-vector forms read and write a register pair:
            # the AES rounds with the round key broadcast from a third
            # operand, pmlal accumulating into its pair.
            "aesemc",
            "aesdimc",
            "pmlal",
            "sdot",
            "udot",
            "usdot",
            "sudot",
            # Narrowing "2" forms write the upper half of Vd and keep the
            # lower half, so they read Vd.
            "xtn2",
            "sqxtn2",
            "uqxtn2",
            "sqxtun2",
            "shrn2",
            "rshrn2",
            "sqshrn2",
            "uqshrn2",
            "sqrshrn2",
            "uqrshrn2",
            "sqshrun2",
            "sqrshrun2",
            "fcvtn2",
            "fcvtxn2",
            "bfcvtn2",
            "addhn2",
            "subhn2",
            "raddhn2",
            "rsubhn2",
        ),
        AArch64Spec(pattern="rmw_alu"),
    )

    # The cryptography extensions' dedicated forms whose first operand is an
    # accumulator: the SHA-1, SHA-256 and SHA-512 combine and schedule forms,
    # SM3's tt and part forms, and SM4's round form all read the state they
    # overwrite.
    add(
        (
            "sha1c",
            "sha1p",
            "sha1m",
            "sha1su0",
            "sha1su1",
            "sha256h",
            "sha256h2",
            "sha256su0",
            "sha256su1",
            "sha512h",
            "sha512h2",
            "sha512su0",
            "sha512su1",
            "sm3tt1a",
            "sm3tt1b",
            "sm3tt2a",
            "sm3tt2b",
            "sm3partw1",
            "sm3partw2",
            "sm4e",
        ),
        AArch64Spec(pattern="rmw_alu"),
    )

    # The cryptography forms that write a fresh result: the fixed rotate of
    # SHA-1, the SHA-3 helpers, SM3's ternary select and SM4's key-schedule
    # form read only their sources. irg seeds a pointer with the modifier
    # register; the third (SP default) operand of the two-register alias
    # stays unprinted and the fork's lists do not carry it.
    add(
        (
            "sha1h",
            "eor3",
            "rax1",
            "xar",
            "bcax",
            "sm3ss1",
            "sm4ekey",
            "irg",
        ),
        AArch64Spec(pattern="alu"),
    )

    # General data-processing, FP, SIMD, SVE, SME instructions (write op0, read remaining).
    add(
        (
            "add",
            "sub",
            "neg",
            "addsvl",
            "addspl",
            "cntb",
            "cnth",
            "cntw",
            "cntd",
            "and",
            "bic",
            "orr",
            "orn",
            "eor",
            "eon",
            "mvn",
            "mov",
            "movz",
            "movn",
            "movi",
            "mvni",
            "fmov",
            "lsl",
            "lsr",
            "asr",
            "ror",
            "lslv",
            "lsrv",
            "asrv",
            "rorv",
            "mul",
            "mneg",
            "madd",
            "msub",
            "smull",
            "smull2",
            "smnegl",
            "smaddl",
            "smsubl",
            "smulh",
            "umull",
            "umull2",
            "umnegl",
            "umaddl",
            "umsubl",
            "umulh",
            "sdiv",
            "udiv",
            "sbfx",
            "ubfx",
            "sbfiz",
            "ubfiz",
            "sbfm",
            "ubfm",
            "extr",
            "sxtb",
            "sxth",
            "sxtw",
            "uxtb",
            "uxth",
            "uxtw",
            "clz",
            "cls",
            "rbit",
            "rev",
            "rev16",
            "rev32",
            "rev64",
            "fadd",
            "fsub",
            "fmul",
            "fdiv",
            "fnmul",
            "fmadd",
            "fmsub",
            "fnmadd",
            "fnmsub",
            "fnmls",
            "fnmla",
            "fabs",
            "fneg",
            "fsqrt",
            "fmin",
            "fmax",
            "fminnm",
            "fmaxnm",
            "fcvt",
            "fcvtn",
            "fcvtxn",
            "fcvtl",
            "fcvtl2",
            "fcvtzs",
            "fcvtzu",
            "fcvtas",
            "fcvtau",
            "fcvtms",
            "fcvtmu",
            "fcvtns",
            "fcvtnu",
            "fcvtps",
            "fcvtpu",
            "scvtf",
            "ucvtf",
            "frintm",
            "frinta",
            "frinti",
            "frintn",
            "frintp",
            "frintx",
            "frintz",
            "faddp",
            "addv",
            "addp",
            "saddlv",
            "uaddlv",
            "uminv",
            "umaxv",
            "sminv",
            "smaxv",
            "fminv",
            "fmaxv",
            "cmeq",
            "cmge",
            "cmgt",
            "cmhi",
            "cmhs",
            "cmle",
            "cmlt",
            "cmtst",
            "fcmeq",
            "fcmge",
            "fcmgt",
            "fcmle",
            "fcmlt",
            "dup",
            "umov",
            "smov",
            "ext",
            "tbl",
            "uzp1",
            "uzp2",
            "zip1",
            "zip2",
            "trn1",
            "trn2",
            "xtn",
            "sqxtn",
            "uqxtn",
            "sqxtun",
            "shl",
            "ushl",
            "sshl",
            "ushr",
            "sshr",
            "ushll",
            "ushll2",
            "sshll",
            "sshll2",
            "shrn",
            "rshrn",
            "sqshrn",
            "uqshrn",
            "sqrshrn",
            "uqrshrn",
            "sqshrun",
            "sqrshrun",
            "addhn",
            "subhn",
            "raddhn",
            "rsubhn",
            "cnt",
            "not",
            "abs",
            "smin",
            "smax",
            "umin",
            "umax",
            "pmul",
            "pmull",
            "pmull2",
            "pmullb",
            "pmullt",
            "aesmc",
            "aesimc",
            "sqadd",
            "uqadd",
            "sqsub",
            "uqsub",
            "saddl",
            "uaddl",
            "ssubl",
            "usubl",
            "saddl2",
            "uaddl2",
            "ssubl2",
            "usubl2",
            "saddw",
            "uaddw",
            "ssubw",
            "usubw",
            "saddw2",
            "uaddw2",
            "ssubw2",
            "usubw2",
            "smaxp",
            "sminp",
            "umaxp",
            "uminp",
            "fmaxp",
            "fminp",
            "fmaxnmp",
            "fminnmp",
            "crc32b",
            "crc32h",
            "crc32w",
            "crc32x",
            "crc32cb",
            "crc32ch",
            "crc32cw",
            "crc32cx",
        ),
        AArch64Spec(pattern="alu"),
    )

    # The SVE predicate compares set NZCV from the result predicate.
    add(
        tuple(f"cmp{cc}" for cc in ("gt", "eq", "ge", "lt", "le", "lo", "ls", "hi", "hs", "ne")),
        AArch64Spec(pattern="alu", writes_flags=True),
    )
    return specs


AARCH64_SPECS: dict[str, AArch64Spec] = _build_aarch64_specs()


# Floating-point instructions that round or can raise an exception read FPCR
# (rounding mode, trap and flush controls) and accumulate into FPSR. The
# moves, sign changes and selects are exact and touch neither.
_FP_STATE_MNEMONICS: frozenset[str] = frozenset(
    [
        "fadd",
        "faddp",
        "fccmp",
        "fccmpe",
        "fcmeq",
        "fcmge",
        "fcmgt",
        "fcmle",
        "fcmlt",
        "fcmp",
        "fcmpe",
        "fcvt",
        "fcvtas",
        "fcvtau",
        "fcvtl",
        "fcvtl2",
        "fcvtms",
        "fcvtmu",
        "fcvtn",
        "fcvtn2",
        "fcvtns",
        "fcvtnu",
        "fcvtps",
        "fcvtpu",
        "fcvtxn",
        "fcvtxn2",
        "fcvtzs",
        "fcvtzu",
        "fdiv",
        "fmadd",
        "fmax",
        "fmaxnm",
        "fmaxnmp",
        "fmaxp",
        "fmaxv",
        "fmin",
        "fminnm",
        "fminnmp",
        "fminp",
        "fminv",
        "fmla",
        "fmls",
        "fmsub",
        "fmul",
        "fnmadd",
        "fnmla",
        "fnmls",
        "fnmsub",
        "fnmul",
        "frinta",
        "frinti",
        "frintm",
        "frintn",
        "frintp",
        "frintx",
        "frintz",
        "fsqrt",
        "fsub",
        "scvtf",
        "ucvtf",
        "bfcvtn2",
    ]
)
# The Advanced SIMD saturating forms set FPSR.QC; the SVE forms of the
# non-narrowing ones do not.
_SATURATING_MNEMONICS: frozenset[str] = frozenset(
    [
        "sqadd",
        "sqsub",
        "uqadd",
        "uqsub",
        "sqrshrn",
        "sqrshrn2",
        "sqrshrun",
        "sqrshrun2",
        "sqshrn",
        "sqshrn2",
        "sqshrun",
        "sqshrun2",
        "sqxtn",
        "sqxtn2",
        "sqxtun",
        "sqxtun2",
        "uqrshrn",
        "uqrshrn2",
        "uqshrn",
        "uqshrn2",
        "uqxtn",
        "uqxtn2",
    ]
)


def aarch64_fp_state_access(mnemonic: str, *, sve: bool) -> tuple[bool, bool]:
    """Whether the instruction reads FPCR and whether it writes FPSR."""
    if mnemonic in _FP_STATE_MNEMONICS:
        return True, True
    return False, mnemonic in _SATURATING_MNEMONICS and not sve


def aarch64_store_exclusive_unpredictable(
    status: RegisterUse, sources: list[RegisterUse], base: RegisterUse | None
) -> bool:
    """Whether a store-exclusive names its status register as a source or its base.

    The manual makes ``stxr``, ``stlxr``, ``stxp`` and ``stlxp`` CONSTRAINED
    UNPREDICTABLE when the status register ``s`` equals a transferred register
    ``t`` or ``t2``, or equals the base register ``n`` while ``n`` is not the
    stack pointer (register number 31 is ``sp`` there, ``wzr`` as the status).
    """
    if any(source.family == status.family for source in sources):
        return True
    return base is not None and base.family != "sp" and base.family == status.family

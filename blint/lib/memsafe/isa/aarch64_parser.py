"""Operand tokenizer and parser for AArch64 instructions."""

from __future__ import annotations

import re
from dataclasses import replace

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    parse_signed_int,
    split_mnemonic_and_operands,
    split_operands_balanced,
)
from blint.lib.memsafe.isa.aarch64_tables import (
    AARCH64_BARRIER_CODES,
    AARCH64_BTI_TARGETS,
    AARCH64_CONDITIONS,
    AARCH64_EXTEND_OPS,
    AARCH64_PREFETCH_OPS,
    AARCH64_SHIFT_OPS,
    AARCH64_SM_MODES,
    AARCH64_SPECS,
    aarch64_fp_state_access,
    aarch64_store_exclusive_unpredictable,
    lookup_aarch64_register,
    make_implicit_aarch64_reg,
    vector_element_bytes,
)
from blint.lib.memsafe.isa.arm32_tables import UNPREDICTABLE_DETAIL
from blint.lib.memsafe.isa.model import (
    ArchExtras,
    Immediate,
    Instruction,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)

_SVE_OPERAND = re.compile(r"\bz\d")
_LITERAL_LOAD_MNEMONICS: frozenset[str] = frozenset({"ldr", "ldrsw", "prfm"})
# The encoded value of each named SVE predicate pattern.
_SVE_PRED_PATTERNS: dict[str, int] = {
    "pow2": 0,
    **{f"vl{n}": n for n in range(1, 9)},
    "vl16": 9,
    "vl32": 10,
    "vl64": 11,
    "vl128": 12,
    "vl256": 13,
    "mul4": 29,
    "mul3": 30,
    "all": 31,
}


def _parse_shift_extend(token: str) -> tuple[str, int] | None:
    """Parse an AArch64 shift or extend modifier such as ``lsl #3`` or ``uxtw``."""
    parts = (token or "").strip().split()
    if not parts or len(parts) > 2:
        return None
    op = parts[0].lower()
    if op in AARCH64_SHIFT_OPS:
        if len(parts) != 2:
            return None
        amt = parse_signed_int(parts[1])
        if amt is None or amt < 0:
            return None
        return op, amt
    if op in AARCH64_EXTEND_OPS:
        if len(parts) == 1:
            return op, 0
        amt = parse_signed_int(parts[1])
        if amt is None or amt < 0:
            return None
        return op, amt
    return None


def _parse_float_imm(token: str) -> float | None:
    """Parse an AArch64 floating-point immediate such as ``#0.0`` or ``#1.00000000``."""
    s = (token or "").strip()
    if s.startswith("#"):
        s = s[1:].strip()
    if not s or ("." not in s and "e" not in s.lower()):
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _is_sysreg_name(token: str) -> bool:
    """Return True if ``token`` is a valid AArch64 system register identifier."""
    s = (token or "").strip()
    if not s or not s[0].isalpha():
        return False
    return all(ch.isalnum() or ch == "_" for ch in s)


def _expand_vector_range(start_tok: str, end_tok: str) -> list[RegisterUse] | None:
    """Expand a SIMD vector range like ``v0.16b - v3.16b`` (mod 32)."""
    s = start_tok.strip().lower()
    e = end_tok.strip().lower()
    if "." not in s or "." not in e:
        return None
    s_base, s_arr = s.split(".", 1)
    e_base, e_arr = e.split(".", 1)
    kind = s_base[:1]
    if s_arr != e_arr or kind not in ("v", "z") or not e_base.startswith(kind):
        return None
    if not s_base[1:].isdigit() or not e_base[1:].isdigit():
        return None
    s_idx = int(s_base[1:])
    e_idx = int(e_base[1:])
    if not (0 <= s_idx <= 31 and 0 <= e_idx <= 31):
        return None
    count = ((e_idx - s_idx) % 32) + 1
    if count > 4:
        return None
    regs: list[RegisterUse] = []
    for offset in range(count):
        reg = lookup_aarch64_register(f"{kind}{(s_idx + offset) % 32}.{s_arr}")
        if reg is None:
            return None
        regs.append(reg)
    return regs


def _parse_reg_list(token: str) -> tuple[tuple[RegisterUse, ...], int | None] | None:
    """Parse an AArch64 vector register list such as ``{ v0.16b, v1.16b }`` or ``{ v0.b }[0]``."""
    tok = (token or "").strip()
    if not tok.startswith("{"):
        return None
    close_idx = tok.find("}")
    if close_idx < 0:
        return None
    inner = tok[1:close_idx].strip()
    tail = tok[close_idx + 1 :].strip()
    lane: int | None = None
    if tail:
        if not (tail.startswith("[") and tail.endswith("]")):
            return None
        lane_val = parse_signed_int(tail[1:-1])
        if lane_val is None or lane_val < 0:
            return None
        lane = lane_val
    if not inner:
        return None

    regs: list[RegisterUse] = []
    if "-" in inner and "," not in inner:
        lhs, rhs = inner.split("-", 1)
        expanded = _expand_vector_range(lhs, rhs)
        if not expanded:
            return None
        regs.extend(expanded)
    else:
        for item in inner.split(","):
            reg = lookup_aarch64_register(item.strip())
            if reg is None:
                return None
            regs.append(reg)
    return tuple(regs), lane


# The z0-z31 and p0-p15 families; ZA and ZT0 are not vector-length registers
# of this kind (ZA scales, ZT0 is fixed) and have their own handling.
_SVE_FAMILY = re.compile(r"^[zp]\d+$")
_SVE_PREDICATE = re.compile(r"^pn?\d+(/[zm])?$", re.IGNORECASE)
# The element size the SVE mnemonic suffix names (``ld1d`` moves 8 bytes
# per element; ``q`` names the 16-byte quadword).
_SVE_ELEMENT_BYTES = {"b": 1, "h": 2, "s": 4, "d": 8, "q": 16}


# ``ld1w``, ``ldff1sb``, ``ld1rqd``, ``stnt1h``: the root names the access
# shape, the optional ``s`` a sign extension, the last letter the memory
# element size.
_SVE_MNEMONIC = re.compile(
    r"^(?P<root>ld1rq|ld1ro|ld1r|ldff1|ldnf1|ldnt1|stnt1|ld1|st1|ld[234]|st[234])"
    r"(?P<signed>s?)(?P<element>[bhwdq])$"
)
# The ZA array and tile operands of the SME memory forms: ``za[w12, 0]``
# and ``za0h.s[w12, 0]``, naming the slice register and the slice offset.
_ZA_SLICE = re.compile(
    r"^za\d*[hv]?(?:\.[bhsdq])?\[\s*(?P<slice>w\d+)\s*,\s*[^\],]+\]$", re.IGNORECASE
)


def _sve_memory_element_bytes(mnemonic: str) -> int | None:
    """The bytes of one memory element an SVE or SME mnemonic names."""
    match = _SVE_MNEMONIC.match(mnemonic)
    if match is None:
        return None
    return _SVE_ELEMENT_BYTES.get(match.group("element").replace("w", "s"))


def _parse_za_operand(token: str) -> tuple[RegisterUse, RegisterUse] | None:
    """Parse a ZA slice operand into the ZA register and its slice register.

    ``{za0h.s[w12, 0]}`` (the braces of the tile loads and stores) and the
    bare ``za[w12, 0]`` of ``ldr`` and ``str`` both resolve; any other
    spelling returns None.
    """
    tok = (token or "").strip()
    if tok.startswith("{") and tok.endswith("}"):
        tok = tok[1:-1].strip()
    match = _ZA_SLICE.match(tok)
    if match is None:
        return None
    slice_reg = lookup_aarch64_register(match.group("slice"))
    za = lookup_aarch64_register("za")
    if slice_reg is None or za is None:
        return None
    return za, slice_reg


def _mark_register_spill(memory: list[MemoryAccess], reg: RegisterUse) -> None:
    """Mark the access of ``ldr``/``str`` on a Z, P or ZA register as vector-length scaled.

    A ``z`` register holds VL bytes, a ``p`` register VL/8 bytes and ZA
    SVL x SVL bytes, none of which the binary states, so the access has no
    byte width; ZT0 is a fixed 64 bytes and keeps its width.
    """
    family = reg.family
    if family == "za" or _SVE_FAMILY.match(family):
        memory[-1] = _vl_scaled_register_access(
            memory[-1], divisor=8 if family[:1] == "p" else 1
        )


def _vl_scaled_register_access(mem: MemoryAccess, divisor: int = 1, count: int = 1) -> MemoryAccess:
    """Mark an access whose byte extent depends on the vector length."""
    return replace(
        mem,
        width=None,
        vl_scaled=True,
        vl_unit_divisor=divisor,
        vl_unit_count=count,
    )


def _is_predicate_token(token: str) -> bool:
    """Whether the operand token names a governing SVE predicate register."""
    return _SVE_PREDICATE.match((token or "").strip()) is not None


def _vl_index_facts(token: str) -> dict[str, object]:
    """The vector-length facts an index register spelling carries.

    ``[x2, z3.d]`` addresses one access per active element of z3, so
    the total reach scales with the vector length no matter which
    element size the load moves; the elements are the container the
    spelling names (``z3.d`` holds 8-byte elements).
    """
    low = (token or "").strip().lower()
    if not low.startswith(("z", "p")):
        return {}
    return {
        "element_addressed": True,
        "index_is_vector": True,
        "element_container_bytes": vector_element_bytes(low) or 0,
    }


def _vl_base_facts(token: str) -> dict[str, object]:
    """The vector-length facts a base register spelling carries.

    ``[z2.d]`` uses each active element of the vector as one address,
    the gather with the vector itself for a base.
    """
    low = (token or "").strip().lower()
    if not low.startswith(("z", "p")):
        return {}
    return {
        "element_addressed": True,
        "base_is_vector": True,
        "element_container_bytes": vector_element_bytes(low) or 0,
    }


def parse_aarch64_memory(expr: str, address: int = 0) -> MemoryAccess | None:
    """Parse an AArch64 memory operand.

    Supports:
    - ``[base]`` and the vector-base gather ``[z2.d]``
    - ``[base, #disp]``
    - ``[base, #disp]!`` (pre-indexed writeback)
    - ``[base], #disp`` (post-indexed writeback by immediate)
    - ``[base], index`` (post-indexed writeback by register; the register
      is ``offset_register``, ``index`` stays None and the address is the
      base alone)
    - ``[base, index]`` and ``[base, index, lsl/sxtw/uxtw/sxtx #n]``
    - ``[base, #imm, mul vl]`` (the displacement counts vector lengths)
    - ``#imm`` (PC-relative literal address resolved against ``address``)
    """
    text = (expr or "").strip()
    if not text:
        return None

    if not text.startswith("["):
        imm = parse_signed_int(text)
        if imm is None:
            return None
        return MemoryAccess(
            base=make_implicit_aarch64_reg("pc"),
            displacement=imm,
            direction=MemoryDirection.READ,
            pc_relative_address=(address + imm) & 0xFFFFFFFFFFFFFFFF,
        )

    close_idx = text.find("]")
    if close_idx < 0:
        return None
    inner = text[1:close_idx].strip()
    tail = text[close_idx + 1 :].strip()
    if not inner or "[" in inner or "]" in inner:
        return None

    inner_parts = [p.strip() for p in inner.split(",")]
    if any(not p for p in inner_parts) or len(inner_parts) > 3:
        return None

    base = lookup_aarch64_register(inner_parts[0])
    if base is None:
        return None
    base_facts = _vl_base_facts(inner_parts[0])

    # Pre-indexed: [base, #disp]! or [base]!
    if tail == "!":
        if len(inner_parts) == 1:
            return MemoryAccess(
                base=base,
                displacement=0,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.PRE,
                writeback_offset=0,
            )
        if len(inner_parts) == 2:
            disp = parse_signed_int(inner_parts[1])
            if disp is None:
                return None
            return MemoryAccess(
                base=base,
                displacement=disp,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.PRE,
                writeback_offset=disp,
            )
        return None

    # Post-indexed: [base], #disp or [base], index
    if tail:
        if not tail.startswith(",") or len(inner_parts) != 1:
            return None
        post_tok = tail[1:].strip()
        if not post_tok:
            return None
        post_imm = parse_signed_int(post_tok)
        if post_imm is not None:
            return MemoryAccess(
                base=base,
                displacement=0,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=post_imm,
            )
        post_reg = lookup_aarch64_register(post_tok)
        if post_reg is not None:
            return MemoryAccess(
                base=base,
                displacement=0,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=None,
                offset_register=post_reg,
            )
        return None

    # No tail: [base], [base, #disp], [base, index], [base, index, mod]
    if len(inner_parts) == 1:
        return MemoryAccess(
            base=base,
            displacement=0,
            direction=MemoryDirection.READ,
            **base_facts,
        )

    if len(inner_parts) == 2:
        disp = parse_signed_int(inner_parts[1])
        if disp is not None:
            return MemoryAccess(
                base=base, displacement=disp, direction=MemoryDirection.READ, **base_facts
            )
        idx_reg = lookup_aarch64_register(inner_parts[1])
        if idx_reg is None:
            return None
        return MemoryAccess(
            base=base,
            index=idx_reg,
            scale=1,
            displacement=0,
            direction=MemoryDirection.READ,
            **base_facts,
            **_vl_index_facts(inner_parts[1]),
        )

    # len(inner_parts) == 3: [base, index, shift/extend], or the
    # SVE [base, #imm, mul vl] whose displacement counts vector lengths.
    # The count is kept in its units, not as a byte offset, exactly as
    # the structured result reports it.
    if inner_parts[2].strip().lower() == "mul vl":
        units = parse_signed_int(inner_parts[1])
        if units is None:
            return None
        return MemoryAccess(
            base=base,
            displacement=0,
            direction=MemoryDirection.READ,
            vl_scaled=True,
            displacement_in_vl_units=units != 0,
            vl_displacement=units,
        )
    idx_reg = lookup_aarch64_register(inner_parts[1])
    mod = _parse_shift_extend(inner_parts[2])
    if idx_reg is None or mod is None:
        return None
    shift_op, shift_amt = mod
    return MemoryAccess(
        base=base,
        index=idx_reg,
        scale=1 << shift_amt,
        displacement=0,
        direction=MemoryDirection.READ,
        shift_op=shift_op,
        **base_facts,
        **_vl_index_facts(inner_parts[1]),
    )


def _merge_post_index_ops(ops: list[str]) -> list[str]:
    """Rejoin top-level ``[base], #disp`` or ``[base], xM`` split by comma balancing."""
    if len(ops) >= 2 and ops[-2].startswith("[") and ops[-2].endswith("]"):
        return [*ops[:-2], f"{ops[-2]}, {ops[-1]}"]
    return ops


def _finalize_mem(
    mem: MemoryAccess,
    *,
    width: int | None,
    direction: MemoryDirection,
    signed: bool = False,
    tag_only: bool = False,
) -> MemoryAccess:
    return replace(mem, width=width, direction=direction, signed=signed, tag_only=tag_only)


def _is_sve_register(reg: RegisterUse) -> bool:
    """True for SVE ``z`` and ``p`` registers, whose size depends on the vector length."""
    return _SVE_FAMILY.match(reg.family) is not None


def _scalar_width(spec_width: int | None, reg: RegisterUse) -> int | None:
    """Memory width for a single-register load or store of ``reg``."""
    if spec_width is not None:
        return spec_width
    if _is_sve_register(reg):
        return None
    return max(1, reg.width // 8)


def _with_zero_extension(reg: RegisterUse, partial: set[str]) -> RegisterUse:
    """Mark register writes that clear the rest of the register family.

    Every write to a ``w`` register zeroes bits 63:32 of the ``x`` register.
    Writes to a SIMD and FP register through a scalar name (``b``, ``h``,
    ``s``, ``d``) or a 64-bit arrangement (``8b``, ``4h``, ``2s``, ``1d``)
    zero the rest of the 128-bit ``v`` register. Lane writes (``v0.s[1]``
    and structure loads to one lane) keep the other lanes and are left
    unmarked.
    """
    if reg.implicit or reg.name in partial or "[" in reg.name:
        return reg
    fam = reg.family
    if (fam.startswith("x") and fam != "xzr") or fam == "sp":
        return replace(reg, zero_extends=True) if reg.width == 32 else reg
    if fam.startswith("v") and 0 < reg.width < 128:
        return replace(reg, zero_extends=True)
    return reg


def parse_aarch64(
    assembly: str,
    *,
    address: int = 0,
    size: int = 4,
    raw_bytes: bytes = b"",
) -> Instruction:
    """Parse one nyxstone-disassembled AArch64 instruction."""
    mnemonic, operand_text = split_mnemonic_and_operands(assembly)
    if not mnemonic:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic="",
            operand_text="",
            arch="aarch64",
            detail="empty assembly line",
        )

    def _fail(detail: str) -> Instruction:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic=mnemonic,
            operand_text=operand_text,
            arch="aarch64",
            detail=detail,
        )

    spec = AARCH64_SPECS.get(mnemonic)
    if spec is None:
        return _fail(f"unsupported mnemonic: {mnemonic}")

    # The printer appends a note to some atomics ("// acquire semantics
    # dropped since destination is zero"); it is not an operand.
    raw_ops = split_operands_balanced(operand_text.split("//", 1)[0])
    if raw_ops is None:
        return _fail("unbalanced operand syntax")

    ops = _merge_post_index_ops(raw_ops)

    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = spec.kind
    target: int | None = None
    pc_relative_target: int | None = None
    condition: str | None = spec.condition
    operand_shift: tuple[str, int] | None = None

    partial_writes: set[str] = set()

    def _attach_mem(
        mem_tok: str,
        *,
        width: int | None,
        direction: MemoryDirection,
        allow_literal: bool = False,
    ) -> bool:
        nonlocal pc_relative_target
        mem = parse_aarch64_memory(mem_tok, address=address)
        if mem is None:
            return False
        if mem.pc_relative_address is not None and not allow_literal:
            return False
        memory.append(
            _finalize_mem(
                mem,
                width=width,
                direction=direction,
                signed=spec.signed,
                tag_only=spec.tag_only,
            )
        )
        if mem.base is not None:
            regs_read.append(mem.base)
            if mem.writeback in (WritebackMode.PRE, WritebackMode.POST):
                regs_written.append(mem.base)
        if mem.index is not None:
            regs_read.append(mem.index)
        if mem.offset_register is not None:
            regs_read.append(mem.offset_register)
        if mem.pc_relative_address is not None:
            pc_relative_target = mem.pc_relative_address
        return True

    def _extract_trailing_shift(items: list[str]) -> list[str]:
        nonlocal operand_shift
        if len(items) >= 3:
            mod = _parse_shift_extend(items[-1])
            if mod is not None:
                operand_shift = mod
                return items[:-1]
        return items

    pat = spec.pattern

    if pat == "no_ops":
        if ops:
            return _fail(f"expected 0 operands for {mnemonic}")

    elif pat == "opt_imm":
        if len(ops) > 1:
            return _fail(f"expected 0 or 1 operand for {mnemonic}")
        if len(ops) == 1:
            val = parse_signed_int(ops[0])
            if val is None:
                return _fail(f"invalid immediate for {mnemonic}: {ops[0]}")
            immediates.append(Immediate(value=val))

    elif pat == "bti":
        if len(ops) > 1:
            return _fail(f"expected 0 or 1 operand for {mnemonic}")
        if len(ops) == 1 and ops[0].strip().lower() not in AARCH64_BTI_TARGETS:
            return _fail(f"invalid bti target: {ops[0]}")

    elif pat == "sm_toggle":
        if len(ops) > 1:
            return _fail(f"expected 0 or 1 operand for {mnemonic}")
        if len(ops) == 1 and ops[0].strip().lower() not in AARCH64_SM_MODES:
            return _fail(f"invalid SME mode for {mnemonic}: {ops[0]}")

    elif pat == "barrier":
        if len(ops) > 1:
            return _fail(f"expected 0 or 1 operand for {mnemonic}")
        if len(ops) == 1:
            low = ops[0].strip().lower()
            if low in AARCH64_BARRIER_CODES:
                immediates.append(Immediate(value=AARCH64_BARRIER_CODES[low]))
            else:
                val = parse_signed_int(low)
                if val is None:
                    return _fail(f"invalid barrier option: {ops[0]}")
                immediates.append(Immediate(value=val))
        elif mnemonic == "isb":
            # A bare ``isb`` is ``isb sy``.
            immediates.append(Immediate(value=AARCH64_BARRIER_CODES["sy"]))

    elif pat == "branch_imm":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        imm = parse_signed_int(ops[0])
        if imm is None:
            return _fail(f"invalid branch offset: {ops[0]}")
        target = (address + imm) & 0xFFFFFFFFFFFFFFFF
        immediates.append(Immediate(value=imm, resolved_address=target))

    elif pat == "branch_reg":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        if r0 is None:
            return _fail(f"invalid target register: {ops[0]}")
        regs_read.append(r0)

    elif pat == "branch_reg2":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        r1 = lookup_aarch64_register(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_read.extend((r0, r1))

    elif pat == "cbz":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        imm = parse_signed_int(ops[1])
        if r0 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_read.append(r0)
        target = (address + imm) & 0xFFFFFFFFFFFFFFFF
        immediates.append(Immediate(value=imm, resolved_address=target))

    elif pat == "tbz":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        bit = parse_signed_int(ops[1])
        imm = parse_signed_int(ops[2])
        if r0 is None or bit is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_read.append(r0)
        target = (address + imm) & 0xFFFFFFFFFFFFFFFF
        immediates.extend((Immediate(value=bit), Immediate(value=imm, resolved_address=target)))

    elif pat == "ret":
        if len(ops) == 0:
            regs_read.append(make_implicit_aarch64_reg("x30"))
        elif len(ops) == 1:
            r0 = lookup_aarch64_register(ops[0])
            if r0 is None:
                return _fail(f"invalid return register: {ops[0]}")
            regs_read.append(r0)
        else:
            return _fail(f"expected 0 or 1 operand for {mnemonic}")

    elif pat in ("adr", "adrp"):
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        imm = parse_signed_int(ops[1])
        if r0 is None or imm is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        # The address wraps in 64 bits when the page lies below zero.
        resolved = (
            ((address & ~0xFFF) + imm) if pat == "adrp" else (address + imm)
        ) & 0xFFFFFFFFFFFFFFFF
        pc_relative_target = resolved
        immediates.append(Immediate(value=imm, resolved_address=resolved))

    elif pat == "mrs":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        if r0 is None or not _is_sysreg_name(ops[1]):
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(r0)
        if ops[1].strip().lower() == "nzcv":
            regs_read.append(RegisterUse(name="nzcv", family="flags", width=0))

    elif pat == "msr":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        if not _is_sysreg_name(ops[0]):
            return _fail(f"invalid system register for {mnemonic}: {ops[0]}")
        if ops[0].strip().lower() == "nzcv":
            regs_written.append(RegisterUse(name="nzcv", family="flags", width=0))
        r1 = lookup_aarch64_register(ops[1])
        if r1 is not None:
            regs_read.append(r1)
        else:
            imm = parse_signed_int(ops[1])
            if imm is None:
                return _fail(f"invalid source operand for {mnemonic}: {ops[1]}")
            immediates.append(Immediate(value=imm))

    elif pat == "rmw_1":
        if len(ops) != 1:
            return _fail(f"expected 1 operand for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        if r0 is None:
            return _fail(f"invalid register operand: {ops[0]}")
        regs_read.append(r0)
        regs_written.append(r0)

    elif pat == "rmw_2":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        r1 = lookup_aarch64_register(ops[1])
        if r0 is None or r1 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        regs_read.extend((r0, r1))
        regs_written.append(r0)

    elif pat == "load":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        za_operand = _parse_za_operand(ops[0])
        rt = za_operand[0] if za_operand else lookup_aarch64_register(ops[0])
        if rt is None:
            return _fail(f"invalid target register for {mnemonic}: {ops[0]}")
        width = _scalar_width(spec.mem_width, rt)
        if spec.reads_dest:
            regs_read.append(rt)
        if not _attach_mem(
            ops[1],
            width=width,
            direction=MemoryDirection.READ,
            allow_literal=mnemonic in _LITERAL_LOAD_MNEMONICS,
        ):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[1]}")
        _mark_register_spill(memory, rt)
        if za_operand:
            regs_read.append(za_operand[1])
        regs_written.append(rt)

    elif pat == "load_pair":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        rt1 = lookup_aarch64_register(ops[0])
        rt2 = lookup_aarch64_register(ops[1])
        if rt1 is None or rt2 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        width = spec.mem_width if spec.mem_width is not None else 2 * max(1, rt1.width // 8)
        if not _attach_mem(ops[2], width=width, direction=MemoryDirection.READ):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[2]}")
        regs_written.extend((rt1, rt2))

    elif pat == "store":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        za_operand = _parse_za_operand(ops[0])
        rt = za_operand[0] if za_operand else lookup_aarch64_register(ops[0])
        if rt is None:
            return _fail(f"invalid source register for {mnemonic}: {ops[0]}")
        width = _scalar_width(spec.mem_width, rt)
        if not _attach_mem(ops[1], width=width, direction=MemoryDirection.WRITE):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[1]}")
        _mark_register_spill(memory, rt)
        regs_read.append(rt)
        if za_operand:
            regs_read.append(za_operand[1])

    elif pat in ("sve_load", "sve_store"):
        # ``ld1b { z0.b }, p0/z, [x1]`` and ``st1w { z0.s }, p0, [x1, x2, lsl #2]``:
        # a vector register list, the governing predicate, the address. The
        # access moves one vector per active element, so no byte width is
        # stated anywhere and the model keeps the reach VL-scaled; a
        # gather's vector index (``[x2, z3.d]``) already carries its
        # per-element facts from the memory parser.
        if len(ops) not in (2, 3):
            return _fail(f"expected 2 or 3 operands for {mnemonic}")
        za_operand = _parse_za_operand(ops[0])
        if za_operand is not None:
            # An SME tile slice (``{za0h.s[w12, 0]}``): the tile is written
            # by a load or read by a store.
            regs = (za_operand[0],)
        else:
            rlist = _parse_reg_list(ops[0])
            if rlist is None:
                rt = lookup_aarch64_register(ops[0])
                if rt is None:
                    return _fail(f"invalid register list for {mnemonic}: {ops[0]}")
                regs = (rt,)
            else:
                regs = rlist[0]
        rest = ops[1:]
        if rest and _is_predicate_token(rest[0]):
            pred = lookup_aarch64_register(rest[0].split("/", 1)[0])
            if pred is None:
                return _fail(f"invalid predicate register for {mnemonic}: {rest[0]}")
            regs_read.append(pred)
            rest = rest[1:]
        if len(rest) != 1:
            return _fail(f"invalid memory operand for {mnemonic}: {ops[-1]}")
        direction = MemoryDirection.WRITE if pat == "sve_store" else MemoryDirection.READ
        if not _attach_mem(rest[0], width=None, direction=direction):
            return _fail(f"invalid memory operand for {mnemonic}: {rest[0]}")
        if za_operand is not None:
            regs_read.append(za_operand[1])
        if pat == "sve_store":
            regs_read.extend(regs)
        else:
            regs_written.extend(regs)
        mem = memory[-1]
        element_bytes = _sve_memory_element_bytes(mnemonic)
        root = _SVE_MNEMONIC.match(mnemonic)
        root_name = root.group("root") if root else ""
        if root_name in ("ld1rq", "ld1ro"):
            # The quadword and octoword broadcasts read 16 or 32 bytes.
            memory[-1] = replace(mem, width=16 if root_name == "ld1rq" else 32, vl_scaled=False)
        elif root_name == "ld1r":
            # One element is read and copied to every lane.
            memory[-1] = replace(mem, width=element_bytes, vl_scaled=False)
        elif mem.element_addressed:
            # A gather or scatter makes one access per active element, each
            # as wide as the mnemonic's memory element.
            container = mem.element_container_bytes
            index = mem.index
            if element_bytes == 16:
                # ``ld1q`` and ``st1q`` move quadwords through the doubleword
                # elements of the vector base; an omitted index is xzr.
                container = 16
                if index is None:
                    index = lookup_aarch64_register("xzr")
                    regs_read.append(index)
            memory[-1] = replace(
                mem,
                width=element_bytes,
                vl_scaled=False,
                element_container_bytes=container,
                index=index,
            )
        else:
            # A contiguous access moves one vector per active element and
            # a multi-vector form moves one per register of the list. A
            # narrower memory element than the register element (``ld1b
            # {z0.s}``) makes the unit VL divided by the ratio.
            register_bytes = (
                vector_element_bytes(regs[0].name) if za_operand is None and regs else None
            )
            ratio = (
                register_bytes // element_bytes
                if register_bytes and element_bytes and register_bytes > element_bytes
                else 1
            )
            memory[-1] = _vl_scaled_register_access(
                mem, divisor=ratio, count=len(regs) if za_operand is None else 1
            )

    elif pat == "store_pair":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        rt1 = lookup_aarch64_register(ops[0])
        rt2 = lookup_aarch64_register(ops[1])
        if rt1 is None or rt2 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        width = spec.mem_width if spec.mem_width is not None else 2 * max(1, rt1.width // 8)
        if not _attach_mem(ops[2], width=width, direction=MemoryDirection.WRITE):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[2]}")
        regs_read.extend((rt1, rt2))

    elif pat == "store_excl":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        ws = lookup_aarch64_register(ops[0])
        rt = lookup_aarch64_register(ops[1])
        if ws is None or rt is None:
            return _fail(f"invalid register operands for {mnemonic}")
        width = spec.mem_width if spec.mem_width is not None else max(1, rt.width // 8)
        if not _attach_mem(ops[2], width=width, direction=MemoryDirection.WRITE):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[2]}")
        if aarch64_store_exclusive_unpredictable(ws, [rt], memory[-1].base):
            return _fail(UNPREDICTABLE_DETAIL)
        regs_written.append(ws)
        regs_read.append(rt)

    elif pat == "store_excl_pair":
        if len(ops) != 4:
            return _fail(f"expected 4 operands for {mnemonic}")
        ws = lookup_aarch64_register(ops[0])
        rt1 = lookup_aarch64_register(ops[1])
        rt2 = lookup_aarch64_register(ops[2])
        if ws is None or rt1 is None or rt2 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        width = 2 * max(1, rt1.width // 8)
        if not _attach_mem(ops[3], width=width, direction=MemoryDirection.WRITE):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[3]}")
        if aarch64_store_exclusive_unpredictable(ws, [rt1, rt2], memory[-1].base):
            return _fail(UNPREDICTABLE_DETAIL)
        regs_written.append(ws)
        regs_read.extend((rt1, rt2))

    elif pat == "atomic_ldop":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        rs = lookup_aarch64_register(ops[0])
        rt = lookup_aarch64_register(ops[1])
        if rs is None or rt is None:
            return _fail(f"invalid register operands for {mnemonic}")
        width = spec.mem_width if spec.mem_width is not None else max(1, rs.width // 8)
        if not _attach_mem(ops[2], width=width, direction=MemoryDirection.READ_WRITE):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[2]}")
        regs_read.append(rs)
        regs_written.append(rt)

    elif pat == "atomic_stop":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        rs = lookup_aarch64_register(ops[0])
        if rs is None:
            return _fail(f"invalid register operand for {mnemonic}")
        width = spec.mem_width if spec.mem_width is not None else max(1, rs.width // 8)
        if not _attach_mem(ops[1], width=width, direction=MemoryDirection.READ_WRITE):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[1]}")
        regs_read.append(rs)

    elif pat == "atomic_cas":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        rs = lookup_aarch64_register(ops[0])
        rt = lookup_aarch64_register(ops[1])
        if rs is None or rt is None:
            return _fail(f"invalid register operands for {mnemonic}")
        width = spec.mem_width if spec.mem_width is not None else max(1, rs.width // 8)
        if not _attach_mem(ops[2], width=width, direction=MemoryDirection.READ_WRITE):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[2]}")
        regs_read.extend((rs, rt))
        regs_written.append(rs)

    elif pat == "atomic_casp":
        if len(ops) != 5:
            return _fail(f"expected 5 operands for {mnemonic}")
        rs1 = lookup_aarch64_register(ops[0])
        rs2 = lookup_aarch64_register(ops[1])
        rt1 = lookup_aarch64_register(ops[2])
        rt2 = lookup_aarch64_register(ops[3])
        if rs1 is None or rs2 is None or rt1 is None or rt2 is None:
            return _fail(f"invalid register operands for {mnemonic}")
        width = 2 * max(1, rs1.width // 8)
        if not _attach_mem(ops[4], width=width, direction=MemoryDirection.READ_WRITE):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[4]}")
        regs_read.extend((rs1, rs2, rt1, rt2))
        regs_written.extend((rs1, rs2))

    elif pat in ("load_struct", "load_struct_rep", "store_struct"):
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        rlist = _parse_reg_list(ops[0])
        if rlist is None:
            return _fail(f"invalid register list for {mnemonic}: {ops[0]}")
        reg_tuple, lane = rlist
        if any(_is_sve_register(r) for r in reg_tuple):
            return _fail(f"SVE structure access is not modelled: {mnemonic}")
        if pat == "load_struct_rep" or lane is not None:
            width = sum(vector_element_bytes(r.name) or max(1, r.width // 8) for r in reg_tuple)
        else:
            width = sum(max(1, r.width // 8) for r in reg_tuple)
        direction = MemoryDirection.WRITE if pat == "store_struct" else MemoryDirection.READ
        if not _attach_mem(ops[1], width=width, direction=direction):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[1]}")
        if pat == "store_struct":
            regs_read.extend(reg_tuple)
        else:
            regs_written.extend(reg_tuple)
            if lane is not None:
                # A single-lane load keeps the other lanes of each register.
                regs_read.extend(reg_tuple)
                partial_writes.update(r.name for r in reg_tuple)

    elif pat == "prefetch":
        if len(ops) not in (2, 3):
            return _fail(f"expected 2 or 3 operands for {mnemonic}")
        # The SVE forms keep the governing predicate between the hint and
        # the address (``prfb pldl1keep, p0, [x1]``).
        hint_at, mem_at = 0, 1
        if len(ops) == 3 and _is_predicate_token(ops[1]):
            pred = lookup_aarch64_register(ops[1].split("/", 1)[0])
            if pred is None:
                return _fail(f"invalid predicate register for {mnemonic}: {ops[1]}")
            regs_read.append(pred)
            hint_at, mem_at = 0, 2
        prf_imm = parse_signed_int(ops[hint_at])
        if prf_imm is None:
            prf_imm = AARCH64_PREFETCH_OPS.get(ops[hint_at].strip().lower())
        if prf_imm is not None:
            immediates.append(Immediate(value=prf_imm))
        elif not _is_sysreg_name(ops[hint_at]):
            return _fail(f"invalid prefetch op: {ops[hint_at]}")
        # A prefetch is a hint: it names an address but accesses no bytes.
        if not _attach_mem(
            ops[mem_at],
            width=None,
            direction=MemoryDirection.PREFETCH,
            allow_literal=mnemonic in _LITERAL_LOAD_MNEMONICS,
        ):
            return _fail(f"invalid memory operand for {mnemonic}: {ops[mem_at]}")

    elif pat == "dc":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        dc_op = ops[0].strip().lower()
        xt = lookup_aarch64_register(ops[1])
        if not _is_sysreg_name(dc_op) or xt is None:
            return _fail(f"invalid operands for {mnemonic}")
        regs_read.append(xt)
        if dc_op in ("zva", "gva", "gzva"):
            # Zeroes (or, for gva, tags) a block whose size is in DCZID_EL0,
            # not in the instruction, at Xt aligned down to that size.
            memory.append(
                MemoryAccess(
                    base=xt,
                    width=None,
                    direction=MemoryDirection.WRITE,
                    tag_only=dc_op == "gva",
                )
            )

    elif pat == "sys_alias":
        if len(ops) not in (1, 2) or not _is_sysreg_name(ops[0]):
            return _fail(f"invalid operands for {mnemonic}")
        if len(ops) == 2:
            xt = lookup_aarch64_register(ops[1])
            if xt is None:
                return _fail(f"invalid register operand for {mnemonic}: {ops[1]}")
            regs_read.append(xt)

    elif pat in ("sys", "sysl"):
        regs_tok = [ops[0]] if pat == "sysl" else ops[4:]
        fields = ops[1:] if pat == "sysl" else ops[:4]
        if len(fields) != 4 or len(regs_tok) > 1 or (pat == "sysl" and not regs_tok):
            return _fail(f"invalid operands for {mnemonic}")
        for tok in (fields[0], fields[3]):
            val = parse_signed_int(tok)
            if val is None:
                return _fail(f"invalid operands for {mnemonic}")
            immediates.append(Immediate(value=val))
        if regs_tok:
            xt = lookup_aarch64_register(regs_tok[0])
            if xt is None:
                return _fail(f"invalid register operand for {mnemonic}: {regs_tok[0]}")
            (regs_written if pat == "sysl" else regs_read).append(xt)

    elif pat == "cmp":
        core = _extract_trailing_shift(ops)
        if len(core) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = lookup_aarch64_register(core[0])
        if r0 is None:
            return _fail(f"invalid register operand for {mnemonic}: {core[0]}")
        regs_read.append(r0)
        r1 = lookup_aarch64_register(core[1])
        if r1 is not None:
            regs_read.append(r1)
        else:
            imm = parse_signed_int(core[1])
            if imm is None:
                return _fail(f"invalid operand for {mnemonic}: {core[1]}")
            immediates.append(Immediate(value=imm))

    elif pat == "fcmp":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        if r0 is None:
            return _fail(f"invalid register operand for {mnemonic}: {ops[0]}")
        regs_read.append(r0)
        r1 = lookup_aarch64_register(ops[1])
        if r1 is not None:
            regs_read.append(r1)
        elif _parse_float_imm(ops[1]) is not None:
            pass
        else:
            imm = parse_signed_int(ops[1])
            if imm is None:
                return _fail(f"invalid operand for {mnemonic}: {ops[1]}")
            immediates.append(Immediate(value=imm))

    elif pat == "ccmp":
        if len(ops) != 4:
            return _fail(f"expected 4 operands for {mnemonic}")
        r0 = lookup_aarch64_register(ops[0])
        if r0 is None:
            return _fail(f"invalid register operand for {mnemonic}: {ops[0]}")
        regs_read.append(r0)
        r1 = lookup_aarch64_register(ops[1])
        if r1 is not None:
            regs_read.append(r1)
        else:
            imm1 = parse_signed_int(ops[1])
            if imm1 is None:
                return _fail(f"invalid second operand for {mnemonic}: {ops[1]}")
            immediates.append(Immediate(value=imm1))
        nzcv_imm = parse_signed_int(ops[2])
        cond_tok = ops[3].strip().lower()
        if nzcv_imm is None or cond_tok not in AARCH64_CONDITIONS:
            return _fail(f"invalid flags/condition for {mnemonic}")
        immediates.append(Immediate(value=nzcv_imm))
        condition = cond_tok

    elif pat == "csel":
        if len(ops) != 4:
            return _fail(f"expected 4 operands for {mnemonic}")
        rd = lookup_aarch64_register(ops[0])
        rn = lookup_aarch64_register(ops[1])
        rm = lookup_aarch64_register(ops[2])
        cond_tok = ops[3].strip().lower()
        if rd is None or rn is None or rm is None or cond_tok not in AARCH64_CONDITIONS:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(rd)
        regs_read.extend((rn, rm))
        condition = cond_tok

    elif pat == "cset":
        if len(ops) != 2:
            return _fail(f"expected 2 operands for {mnemonic}")
        rd = lookup_aarch64_register(ops[0])
        cond_tok = ops[1].strip().lower()
        if rd is None or cond_tok not in AARCH64_CONDITIONS:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(rd)
        condition = cond_tok

    elif pat == "cinc":
        if len(ops) != 3:
            return _fail(f"expected 3 operands for {mnemonic}")
        rd = lookup_aarch64_register(ops[0])
        rn = lookup_aarch64_register(ops[1])
        cond_tok = ops[2].strip().lower()
        if rd is None or rn is None or cond_tok not in AARCH64_CONDITIONS:
            return _fail(f"invalid operands for {mnemonic}")
        regs_written.append(rd)
        regs_read.append(rn)
        condition = cond_tok

    elif pat in ("alu", "rmw_alu"):
        core = _extract_trailing_shift(ops)
        if not core:
            return _fail(f"expected at least 1 operand for {mnemonic}")
        dest_list = _parse_reg_list(core[0]) if core[0].startswith("{") else None
        if dest_list is not None:
            # SVE2.1 multi-vector forms write a register list.
            rd = dest_list[0][0]
            regs_written.extend(dest_list[0])
        else:
            rd = lookup_aarch64_register(core[0])
            if rd is None:
                return _fail(f"invalid destination register for {mnemonic}: {core[0]}")
            regs_written.append(rd)
        # SIMD 2-operand immediate ``bic``/``orr`` read and modify the destination
        # vector, and a lane destination (``mov v0.s[1], w1``, ``fmov v0.d[1], x1``)
        # keeps the other lanes. The scalar immediate forms overwrite
        # their destination without reading it (``orr x0, x1, #0x100``).
        # The SVE merging forms (``mov z0.s, p0/m, z1.s``) keep the
        # destination where the predicate is false, so they read it.
        merging = any("/m" in src_tok for src_tok in core[1:])
        if (
            pat == "rmw_alu"
            or merging
            or "[" in rd.name
            or (
                mnemonic in ("bic", "orr")
                and rd.family.startswith(("v", "z"))
                and len(core) == 2
                and parse_signed_int(core[1]) is not None
            )
        ):
            # A read-modify-write list destination (the sve-aes2 pmlal
            # accumulator pair) reads every register of the list.
            if dest_list is not None:
                regs_read.extend(dest_list[0])
            else:
                regs_read.append(rd)
        for src_tok in core[1:]:
            if src_tok.startswith("{"):
                rlist = _parse_reg_list(src_tok)
                if rlist is None:
                    return _fail(f"invalid register list operand: {src_tok}")
                regs_read.extend(rlist[0])
                continue
            rsrc = lookup_aarch64_register(src_tok)
            if rsrc is not None:
                regs_read.append(rsrc)
                continue
            imm = parse_signed_int(src_tok)
            if imm is not None:
                immediates.append(Immediate(value=imm))
                continue
            if _parse_float_imm(src_tok) is not None:
                continue
            if mnemonic in ("cntb", "cnth", "cntw", "cntd"):
                token = src_tok.strip().lower()
                if token.startswith("mul "):
                    multiplier = parse_signed_int(token[4:])
                    if multiplier is not None:
                        immediates.append(Immediate(value=multiplier))
                        continue
                if token in _SVE_PRED_PATTERNS:
                    immediates.append(Immediate(value=_SVE_PRED_PATTERNS[token]))
                    continue
                if token.startswith("mul "):
                    continue
            return _fail(f"unrecognized operand for {mnemonic}: {src_tok}")
        if mnemonic in ("cntb", "cnth", "cntw", "cntd"):
            # The printer leaves out the pattern ``all`` and the multiplier 1;
            # the encoded instruction carries both.
            if not immediates:
                immediates.append(Immediate(value=_SVE_PRED_PATTERNS["all"]))
            if len(immediates) == 1:
                immediates.append(Immediate(value=1))

    else:
        return _fail(f"unhandled semantics pattern {pat!r} for {mnemonic}")

    if (
        pat in ("load", "load_pair", "store", "store_pair")
        and not spec.tag_only
        and memory
        and memory[-1].writeback in (WritebackMode.PRE, WritebackMode.POST)
        and memory[-1].base is not None
        and memory[-1].base.family != "sp"
    ):
        # A load or store with base update whose transferred register is the
        # base is CONSTRAINED UNPREDICTABLE (the manual's ``wback && n == t``).
        transferred = [lookup_aarch64_register(op) for op in ops[: 2 if "pair" in pat else 1]]
        if any(reg is not None and reg.family == memory[-1].base.family for reg in transferred):
            return _fail(UNPREDICTABLE_DETAIL)

    for role in spec.implicit_reads:
        regs_read.append(make_implicit_aarch64_reg(role))
    for role in spec.implicit_writes:
        regs_written.append(make_implicit_aarch64_reg(role))
    reads_fpcr, writes_fpsr = aarch64_fp_state_access(
        mnemonic, sve=_SVE_OPERAND.search(operand_text) is not None
    )
    if reads_fpcr:
        regs_read.append(make_implicit_aarch64_reg("fpcr"))
    if writes_fpsr:
        regs_written.append(make_implicit_aarch64_reg("fpsr"))
    if mnemonic in ("cntb", "cnth", "cntw", "cntd"):
        # The element counts scale by the vector length, which VG holds.
        regs_read.append(make_implicit_aarch64_reg("vg"))
    # ``al`` and ``nv`` hold without reading NZCV (ConditionHolds).
    if spec.reads_flags and condition not in ("al", "nv"):
        regs_read.append(make_implicit_aarch64_reg("flags"))
    if spec.writes_flags:
        regs_written.append(make_implicit_aarch64_reg("flags"))

    return Instruction(
        address=address,
        size=size,
        bytes=raw_bytes,
        mnemonic=mnemonic,
        operand_text=operand_text,
        arch="aarch64",
        parsed=True,
        kind=kind,
        regs_read=dedup_regs(regs_read),
        regs_written=dedup_regs([_with_zero_extension(r, partial_writes) for r in regs_written]),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
        extras=ArchExtras(condition=condition, operand_shift=operand_shift),
    )

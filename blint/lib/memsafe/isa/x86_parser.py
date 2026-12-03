"""Operand tokenizer and parser for x86 (i386) and x86_64 instructions."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace

from blint.lib.memsafe.isa._common import (
    dedup_regs,
    parse_signed_int,
    split_operands_balanced,
)
from blint.lib.memsafe.isa.model import (
    ArchExtras,
    Immediate,
    Instruction,
    InstructionKind,
    MemoryAccess,
    MemoryDirection,
    RegisterUse,
    WritebackMode,
)
from blint.lib.memsafe.isa.x86_tables import (
    X86_64_GPR_FAMILIES,
    X86_BASED_SEGMENTS,
    X86_NO_INDEX_REGISTERS,
    X86_PREFIXES,
    X86_REP_PREFIXES,
    X86_SEGMENTS,
    X86_SIZE_KEYWORDS,
    X86_SPECS,
    X86_TRAP_INT_VECTORS,
    X86Spec,
    is_x86_64_arch,
    lookup_x86_register,
    make_implicit_x86_reg,
)

_VALID_SCALES: frozenset[int] = frozenset({1, 2, 4, 8})

# Legacy prefix bytes that may precede the opcode (and an optional REX byte).
_LEGACY_PREFIX_BYTES: frozenset[int] = frozenset(
    {0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67}
)

_X86_ARCHES: frozenset[str] = frozenset({"x86_64", "i386"})

_BIT_TEST_MNEMONICS: frozenset[str] = frozenset({"bt", "bts", "btr", "btc"})
_SIGN_EXTENDING_LOADS: frozenset[str] = frozenset({"movsx", "movsxd"})
_FAR_LOAD_SEGMENTS: dict[str, str] = {
    "lds": "ds",
    "les": "es",
    "lfs": "fs",
    "lgs": "gs",
    "lss": "ss",
}


def _has_operand_size_prefix(raw_bytes: bytes) -> bool:
    """Return True when the encoding carries a 0x66 operand-size prefix.

    Nyxstone prints ``push 1`` and ``push fs`` the same way with and without
    the prefix, so the stack slot size of those forms comes from the bytes.
    """
    for byte in raw_bytes:
        if byte == 0x66:
            return True
        if byte not in _LEGACY_PREFIX_BYTES:
            return False
    return False


@dataclass(frozen=True)
class _RegOp:
    reg: RegisterUse


@dataclass(frozen=True)
class _ImmOp:
    value: int


@dataclass(frozen=True)
class _MemOp:
    access: MemoryAccess


@dataclass(frozen=True)
class _FarPtrOp:
    segment: int
    offset: int


_X86Operand = _RegOp | _ImmOp | _MemOp | _FarPtrOp


def _scan_bracket_tokens(inner: str) -> list[tuple[str, str]] | None:
    """Lex the inside of an Intel memory bracket expression into OP and ATOM tokens."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "+-*":
            tokens.append(("OP", ch))
            i += 1
            continue
        if ch.isalnum() or ch == "_":
            start = i
            while i < n and (inner[i].isalnum() or inner[i] == "_"):
                i += 1
            tokens.append(("ATOM", inner[start:i]))
            continue
        return None
    return tokens


def _parse_mem_prefix(prefix: str) -> tuple[int | None, str | None] | None:
    """Parse optional Intel size keyword (``dword ptr``) and segment (``fs:``)."""
    if not prefix:
        return None, None
    width: int | None = None
    segment: str | None = None
    parts = prefix.split()
    i = 0
    while i < len(parts):
        tok = parts[i].lower()
        if tok.endswith(":"):
            seg = tok[:-1]
            if seg not in X86_SEGMENTS or segment is not None:
                return None
            segment = seg
            i += 1
            continue
        if tok in X86_SIZE_KEYWORDS:
            if width is not None:
                return None
            width = X86_SIZE_KEYWORDS[tok]
            i += 1
            if i < len(parts) and parts[i].lower() == "ptr":
                i += 1
            continue
        if tok == "ptr" and width is not None:
            i += 1
            continue
        return None
    return width, segment


def parse_x86_memory(
    expr: str,
    arch: str,
    address: int = 0,
    size: int = 0,
) -> MemoryAccess | None:
    """Parse an Intel-syntax memory operand.

    Accepts optional size specifier (``byte/word/dword/qword/... ptr``),
    optional segment override (``fs:``, ``gs:``, ...), and bracket expression
    ``[base + index*scale + disp]`` (both ``reg*scale`` and ``scale*reg``),
    ``[rip + disp]``, or ``[abs]``.
    """
    text = (expr or "").strip()
    if not text or not text.endswith("]"):
        return None
    open_idx = text.find("[")
    if open_idx < 0:
        return None
    inner = text[open_idx + 1 : -1].strip()
    if not inner or "[" in inner or "]" in inner:
        return None

    prefix_parsed = _parse_mem_prefix(text[:open_idx].strip())
    if prefix_parsed is None:
        return None
    width, segment = prefix_parsed

    if ":" in inner:
        seg_part, rest = inner.split(":", 1)
        seg_low = seg_part.strip().lower()
        if seg_low not in X86_SEGMENTS or segment is not None:
            return None
        segment = seg_low
        inner = rest.strip()
        if not inner:
            return None

    tokens = _scan_bracket_tokens(inner)
    if not tokens:
        return None

    base: RegisterUse | None = None
    index: RegisterUse | None = None
    scale = 1
    displacement = 0

    pos = 0
    n = len(tokens)
    term_count = 0
    while pos < n:
        sign = 1
        if term_count > 0:
            if tokens[pos][0] != "OP" or tokens[pos][1] not in ("+", "-"):
                return None
            while pos < n and tokens[pos][0] == "OP" and tokens[pos][1] in ("+", "-"):
                if tokens[pos][1] == "-":
                    sign = -sign
                pos += 1
        else:
            while pos < n and tokens[pos][0] == "OP" and tokens[pos][1] in ("+", "-"):
                if tokens[pos][1] == "-":
                    sign = -sign
                pos += 1

        if pos >= n or tokens[pos][0] != "ATOM":
            return None
        lhs = tokens[pos][1]
        pos += 1
        term_count += 1

        if pos < n and tokens[pos] == ("OP", "*"):
            pos += 1
            if pos >= n or tokens[pos][0] != "ATOM":
                return None
            rhs = tokens[pos][1]
            pos += 1
            if pos < n and tokens[pos] == ("OP", "*"):
                return None

            lhs_reg = lookup_x86_register(lhs, arch)
            rhs_reg = lookup_x86_register(rhs, arch)
            lhs_int = None if lhs_reg is not None else parse_signed_int(lhs)
            rhs_int = None if rhs_reg is not None else parse_signed_int(rhs)

            if lhs_reg is not None and rhs_int is not None:
                reg, factor = lhs_reg, rhs_int
            elif rhs_reg is not None and lhs_int is not None:
                reg, factor = rhs_reg, lhs_int
            elif lhs_int is not None and rhs_int is not None:
                displacement += sign * (lhs_int * rhs_int)
                continue
            else:
                return None

            if sign < 0 or factor not in _VALID_SCALES:
                return None
            if reg.name in X86_NO_INDEX_REGISTERS:
                continue
            if index is None:
                index = reg
                scale = factor
            elif factor == 1 and base is None:
                base = reg
            else:
                return None
        else:
            reg = lookup_x86_register(lhs, arch)
            if reg is not None:
                if sign < 0:
                    return None
                if reg.name in X86_NO_INDEX_REGISTERS:
                    continue
                if base is None:
                    base = reg
                elif index is None:
                    index = reg
                    scale = 1
                else:
                    return None
            else:
                val = parse_signed_int(lhs)
                if val is None:
                    return None
                displacement += sign * val

    if term_count == 0:
        return None

    # The rip-relative address needs the instruction length; with no size
    # known it stays unresolved instead of being off by the length.
    pc_rel: int | None = None
    if base is not None and base.family == "rip" and size > 0:
        pc_rel = address + size + displacement

    return MemoryAccess(
        base=base,
        index=index,
        scale=scale,
        displacement=displacement,
        width=width,
        direction=MemoryDirection.READ,
        segment=segment,
        pc_relative_address=pc_rel,
    )


def _parse_x86_operand(
    token: str,
    arch: str,
    address: int,
    size: int,
) -> _X86Operand | None:
    """Classify and parse a single Intel-syntax operand."""
    tok = (token or "").strip()
    if not tok:
        return None
    if "[" in tok:
        mem = parse_x86_memory(tok, arch, address=address, size=size)
        return _MemOp(mem) if mem is not None else None
    reg = lookup_x86_register(tok, arch)
    if reg is not None:
        return _RegOp(reg)
    imm = parse_signed_int(tok)
    if imm is not None:
        return _ImmOp(imm)
    if ":" in tok:
        seg_s, off_s = tok.split(":", 1)
        seg_v = parse_signed_int(seg_s)
        off_v = parse_signed_int(off_s)
        if seg_v is not None and off_v is not None:
            return _FarPtrOp(segment=seg_v, offset=off_v)
    return None


def _split_x86_prefixes(assembly: str) -> tuple[list[str], str, str]:
    """Extract leading x86 prefixes, base mnemonic, and operand text."""
    cleaned = " ".join((assembly or "").strip().split())
    if not cleaned:
        return [], "", ""
    prefixes: list[str] = []
    rest = cleaned
    while rest:
        head, sep, tail = rest.partition(" ")
        low = head.lower()
        if low in X86_PREFIXES:
            prefixes.append(low)
            rest = tail.lstrip() if sep else ""
        else:
            return prefixes, low, tail.lstrip() if sep else ""
    return prefixes, "", ""


def _with_mem_meta(
    access: MemoryAccess,
    *,
    width: int | None,
    direction: MemoryDirection,
) -> MemoryAccess:
    return replace(access, width=width, direction=direction)


def _infer_mem_width(
    access: MemoryAccess,
    spec: X86Spec,
    ops: list[_X86Operand],
    ptr_size: int,
) -> int:
    """Resolve memory access width in bytes.

    Priority: explicit size keyword > mnemonic default width > paired register
    width > architecture pointer size.
    """
    if access.width is not None:
        return access.width
    if spec.default_mem_width is not None:
        return spec.default_mem_width
    for op in ops:
        if isinstance(op, _RegOp) and op.reg.width > 0:
            return max(1, op.reg.width // 8)
    return ptr_size


def _select_spec(
    base_mnem: str,
    prefixes: list[str],
    parsed_ops: list[_X86Operand],
) -> X86Spec | None:
    """Resolve the semantics entry, disambiguating SSE vs string ``movsd``/``cmpsd``."""
    has_rep = any(p in X86_REP_PREFIXES for p in prefixes)
    if base_mnem == "movsd":
        is_string = (
            has_rep
            or len(parsed_ops) == 0
            or (
                len(parsed_ops) == 2
                and isinstance(parsed_ops[0], _MemOp)
                and isinstance(parsed_ops[1], _MemOp)
            )
        )
        if is_string:
            return X86Spec(pattern="string_movs", string_width=4, reads_flags=True)
    if base_mnem == "cmpsd":
        is_sse = not has_rep and len(parsed_ops) >= 2 and isinstance(parsed_ops[0], _RegOp)
        if is_sse:
            return X86Spec(pattern="rmw_r_r", default_mem_width=8)
    return X86_SPECS.get(base_mnem)


def parse_x86(
    assembly: str,
    *,
    arch: str,
    address: int = 0,
    size: int = 0,
    raw_bytes: bytes = b"",
) -> Instruction:
    """Parse one nyxstone-disassembled x86 (i386) or x86_64 instruction."""
    prefixes, base_mnem, operand_text = _split_x86_prefixes(assembly)
    if not prefixes and not base_mnem:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic="",
            operand_text="",
            arch=arch,
            detail="empty assembly line",
        )

    full_mnemonic = " ".join((*prefixes, base_mnem)) if base_mnem else " ".join(prefixes)

    # Standalone prefix byte (nyxstone frequently emits ``lock`` on its own line).
    if not base_mnem:
        return Instruction(
            address=address,
            size=size,
            bytes=raw_bytes,
            mnemonic=full_mnemonic,
            operand_text="",
            arch=arch,
            parsed=True,
            kind=InstructionKind.OTHER,
        )

    def _fail(detail: str) -> Instruction:
        return Instruction.not_parsed(
            address=address,
            size=size,
            raw_bytes=raw_bytes,
            mnemonic=full_mnemonic,
            operand_text=operand_text,
            arch=arch,
            detail=detail,
        )

    if base_mnem not in X86_SPECS:
        return _fail(f"unsupported mnemonic: {full_mnemonic}")

    raw_ops = split_operands_balanced(operand_text)
    if raw_ops is None:
        return _fail("unbalanced operand syntax")

    parsed_ops: list[_X86Operand] = []
    for raw_op in raw_ops:
        op = _parse_x86_operand(raw_op, arch, address=address, size=size)
        if op is None:
            return _fail(f"unrecognized operand: {raw_op}")
        parsed_ops.append(op)

    spec = _select_spec(base_mnem, prefixes, parsed_ops)
    if spec is None:
        return _fail(f"unsupported mnemonic: {full_mnemonic}")

    is_64 = is_x86_64_arch(arch)
    ptr_size = 8 if is_64 else 4
    addr_mask = (1 << (8 * ptr_size)) - 1
    has_rep = any(p in X86_REP_PREFIXES for p in prefixes)

    regs_read: list[RegisterUse] = []
    regs_written: list[RegisterUse] = []
    memory: list[MemoryAccess] = []
    immediates: list[Immediate] = []
    kind = spec.kind
    target: int | None = None
    pc_relative_target: int | None = None
    address_operand: MemoryAccess | None = None

    def _imp(role: str) -> RegisterUse:
        return make_implicit_x86_reg(role, arch)

    def _record_mem_addr_regs(m: MemoryAccess) -> None:
        nonlocal pc_relative_target
        if m.segment in X86_BASED_SEGMENTS:
            seg_reg = lookup_x86_register(m.segment, arch)
            if seg_reg is not None:
                regs_read.append(seg_reg)
        if m.base is not None:
            regs_read.append(m.base)
        if m.index is not None:
            regs_read.append(m.index)
        if m.pc_relative_address is not None:
            pc_relative_target = m.pc_relative_address

    def _branch_target(disp: int) -> int | None:
        # A relative target needs the instruction length, and wraps at the
        # address size (a backward i386 branch near zero lands near 4 GiB).
        return (address + size + disp) & addr_mask if size > 0 else None

    def _stack_slot(op: _X86Operand) -> int:
        """Stack slot size of a push/pop operand."""
        if isinstance(op, _RegOp):
            if op.reg.family in X86_SEGMENTS:
                return 2 if _has_operand_size_prefix(raw_bytes) else ptr_size
            if op.reg.width in (16, 32, 64):
                return op.reg.width // 8
            return ptr_size
        if isinstance(op, _MemOp):
            return op.access.width if op.access.width is not None else ptr_size
        return 2 if _has_operand_size_prefix(raw_bytes) else ptr_size

    def _use_read(op: _X86Operand, width_override: int | None = None) -> None:
        if isinstance(op, _RegOp):
            regs_read.append(op.reg)
        elif isinstance(op, _MemOp):
            w = (
                width_override
                if width_override is not None
                else _infer_mem_width(op.access, spec, parsed_ops, ptr_size)
            )
            memory.append(_with_mem_meta(op.access, width=w, direction=MemoryDirection.READ))
            _record_mem_addr_regs(op.access)
        elif isinstance(op, _ImmOp):
            immediates.append(Immediate(value=op.value))

    def _use_write(op: _X86Operand, width_override: int | None = None) -> bool:
        if isinstance(op, _RegOp):
            regs_written.append(op.reg)
            return True
        if isinstance(op, _MemOp):
            w = (
                width_override
                if width_override is not None
                else _infer_mem_width(op.access, spec, parsed_ops, ptr_size)
            )
            memory.append(_with_mem_meta(op.access, width=w, direction=MemoryDirection.WRITE))
            _record_mem_addr_regs(op.access)
            return True
        return False

    def _use_rmw(op: _X86Operand, width_override: int | None = None) -> bool:
        if isinstance(op, _RegOp):
            regs_read.append(op.reg)
            regs_written.append(op.reg)
            return True
        if isinstance(op, _MemOp):
            w = (
                width_override
                if width_override is not None
                else _infer_mem_width(op.access, spec, parsed_ops, ptr_size)
            )
            memory.append(_with_mem_meta(op.access, width=w, direction=MemoryDirection.READ_WRITE))
            _record_mem_addr_regs(op.access)
            return True
        return False

    def _add_accumulator_regs(op: _X86Operand) -> None:
        """Implicit registers of one-operand mul/imul/div/idiv by operand width.

        Byte forms use only AX: mul/imul read AL and write AX, div/idiv read
        AX and write AL (quotient) and AH (remainder). Wider forms use the
        rDX:rAX pair of that width.
        """
        if isinstance(op, _RegOp):
            width = op.reg.width // 8
        elif isinstance(op, _MemOp):
            width = _infer_mem_width(op.access, spec, parsed_ops, ptr_size)
        else:
            width = 4
        is_div = base_mnem in ("div", "idiv")
        if width == 1:
            if is_div:
                regs_read.append(_imp("ax"))
                regs_written.extend((_imp("al"), _imp("ah")))
            else:
                regs_read.append(_imp("al"))
                regs_written.append(_imp("ax"))
            return
        acc, high = {2: ("ax", "dx"), 8: ("rax", "rdx")}.get(width, ("eax", "edx"))
        regs_read.append(_imp(acc))
        if is_div:
            regs_read.append(_imp(high))
        regs_written.extend((_imp(acc), _imp(high)))

    pat = spec.pattern
    zero_idiom = spec.zero_idiom and _is_zero_idiom(parsed_ops)

    if pat == "nop":
        # Multi-byte nops such as ``nop dword ptr [rax + rax]`` carry no side effects.
        pass

    elif pat == "no_ops":
        if parsed_ops:
            return _fail(f"expected 0 operands for {full_mnemonic}")

    elif pat == "opt_imm":
        if len(parsed_ops) > 1:
            return _fail(f"expected 0 or 1 operand for {full_mnemonic}")
        if len(parsed_ops) == 1:
            if not isinstance(parsed_ops[0], _ImmOp):
                return _fail(f"expected immediate operand for {full_mnemonic}")
            immediates.append(Immediate(value=parsed_ops[0].value))

    elif pat == "trap_ops":
        # The operands were parsed only to reject malformed text.
        pass

    elif pat == "int":
        if len(parsed_ops) != 1 or not isinstance(parsed_ops[0], _ImmOp):
            return _fail(f"expected immediate operand for {full_mnemonic}")
        vector = parsed_ops[0].value & 0xFF
        immediates.append(Immediate(value=parsed_ops[0].value))
        kind = InstructionKind.TRAP if vector in X86_TRAP_INT_VECTORS else InstructionKind.OTHER

    elif pat == "prefetch":
        if len(parsed_ops) != 1 or not isinstance(parsed_ops[0], _MemOp):
            return _fail(f"expected memory operand for {full_mnemonic}")
        acc = parsed_ops[0].access
        memory.append(
            _with_mem_meta(
                acc,
                width=acc.width if acc.width is not None else 1,
                direction=MemoryDirection.PREFETCH,
            )
        )
        _record_mem_addr_regs(acc)

    elif pat == "vzero":
        if parsed_ops:
            return _fail(f"expected 0 operands for {full_mnemonic}")
        for i in range(16 if is_64 else 8):
            ymm = make_implicit_x86_reg(f"ymm{i}", arch)
            vec = replace(ymm, zero_extends=True)
            if base_mnem == "vzeroupper":
                regs_read.append(ymm)
            regs_written.append(vec)

    elif pat in ("xstate_save", "xstate_restore"):
        if len(parsed_ops) != 1 or not isinstance(parsed_ops[0], _MemOp):
            return _fail(f"expected memory operand for {full_mnemonic}")
        direction = MemoryDirection.WRITE if pat == "xstate_save" else MemoryDirection.READ
        memory.append(_with_mem_meta(parsed_ops[0].access, width=None, direction=direction))
        _record_mem_addr_regs(parsed_ops[0].access)

    elif pat == "load_far":
        if len(parsed_ops) != 2:
            return _fail(f"expected 2 operands for {full_mnemonic}")
        op0, op1 = parsed_ops
        if not isinstance(op0, _RegOp) or not isinstance(op1, _MemOp):
            return _fail(f"invalid operands for {full_mnemonic}")
        regs_written.append(op0.reg)
        regs_written.append(make_implicit_x86_reg(_FAR_LOAD_SEGMENTS[base_mnem], arch))
        memory.append(
            _with_mem_meta(
                op1.access, width=op0.reg.width // 8 + 2, direction=MemoryDirection.READ
            )
        )
        _record_mem_addr_regs(op1.access)

    elif pat == "mov_scalar":
        if len(parsed_ops) != 2:
            return _fail(f"expected 2 operands for {full_mnemonic}")
        if isinstance(parsed_ops[0], _RegOp) and isinstance(parsed_ops[1], _RegOp):
            regs_read.append(parsed_ops[0].reg)
        if not _use_write(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])

    elif pat == "fma":
        if len(parsed_ops) != 3:
            return _fail(f"expected 3 operands for {full_mnemonic}")
        if not _use_rmw(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])
        _use_read(parsed_ops[2])

    elif pat == "call":
        if len(parsed_ops) != 1:
            return _fail(f"expected 1 operand for {full_mnemonic}")
        op0 = parsed_ops[0]
        if isinstance(op0, _ImmOp):
            kind = InstructionKind.CALL
            target = _branch_target(op0.value)
            immediates.append(Immediate(value=op0.value, resolved_address=target))
        elif isinstance(op0, _RegOp):
            kind = InstructionKind.INDIRECT_CALL
            regs_read.append(op0.reg)
        elif isinstance(op0, _MemOp):
            kind = InstructionKind.INDIRECT_CALL
            w = op0.access.width if op0.access.width is not None else ptr_size
            memory.append(_with_mem_meta(op0.access, width=w, direction=MemoryDirection.READ))
            _record_mem_addr_regs(op0.access)
        elif isinstance(op0, _FarPtrOp):
            kind = InstructionKind.CALL
            immediates.append(Immediate(value=op0.offset))
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=-ptr_size,
                width=ptr_size,
                direction=MemoryDirection.WRITE,
                writeback=WritebackMode.PRE,
                writeback_offset=-ptr_size,
            )
        )

    elif pat == "jmp":
        if len(parsed_ops) != 1:
            return _fail(f"expected 1 operand for {full_mnemonic}")
        op0 = parsed_ops[0]
        if isinstance(op0, _ImmOp):
            kind = InstructionKind.JUMP
            target = _branch_target(op0.value)
            immediates.append(Immediate(value=op0.value, resolved_address=target))
        elif isinstance(op0, _RegOp):
            kind = InstructionKind.INDIRECT_JUMP
            regs_read.append(op0.reg)
        elif isinstance(op0, _MemOp):
            kind = InstructionKind.INDIRECT_JUMP
            w = op0.access.width if op0.access.width is not None else ptr_size
            memory.append(_with_mem_meta(op0.access, width=w, direction=MemoryDirection.READ))
            _record_mem_addr_regs(op0.access)
        elif isinstance(op0, _FarPtrOp):
            kind = InstructionKind.JUMP
            immediates.append(Immediate(value=op0.offset))

    elif pat == "cond_branch":
        if len(parsed_ops) != 1 or not isinstance(parsed_ops[0], _ImmOp):
            return _fail(f"expected immediate target for {full_mnemonic}")
        target = _branch_target(parsed_ops[0].value)
        immediates.append(Immediate(value=parsed_ops[0].value, resolved_address=target))

    elif pat == "ret":
        if len(parsed_ops) > 1:
            return _fail(f"expected 0 or 1 operand for {full_mnemonic}")
        extra_pop = 0
        if len(parsed_ops) == 1:
            if not isinstance(parsed_ops[0], _ImmOp):
                return _fail(f"expected immediate pop count for {full_mnemonic}")
            extra_pop = parsed_ops[0].value
            immediates.append(Immediate(value=extra_pop))
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=0,
                width=ptr_size,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=ptr_size + extra_pop,
            )
        )

    elif pat == "retf":
        if len(parsed_ops) > 1:
            return _fail(f"expected 0 or 1 operand for {full_mnemonic}")
        extra_pop = 0
        if len(parsed_ops) == 1:
            if not isinstance(parsed_ops[0], _ImmOp):
                return _fail(f"expected immediate pop count for {full_mnemonic}")
            extra_pop = parsed_ops[0].value
            immediates.append(Immediate(value=extra_pop))
        # Far returns default to a 32-bit operand size even in 64-bit mode;
        # they pop the return offset and the code selector.
        slot = {"retfq": 8, "retfw": 2}.get(base_mnem, 4)
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=0,
                width=2 * slot,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=2 * slot + extra_pop,
            )
        )

    elif pat == "iret":
        if parsed_ops:
            return _fail(f"expected 0 operands for {full_mnemonic}")
        # iret pops the return offset, code selector and flags, plus the stack
        # pointer and stack selector in 64-bit mode or on a privilege change.
        # The stack pointer may come from the stack, so the writeback offset is
        # unknown.
        slot = {"iretq": 8, "iretd": 4}.get(base_mnem, 2)
        slots = 5 if is_64 else 3
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=0,
                width=slots * slot,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=None,
            )
        )

    elif pat == "push":
        if len(parsed_ops) != 1:
            return _fail(f"expected 1 operand for {full_mnemonic}")
        slot = _stack_slot(parsed_ops[0])
        _use_read(parsed_ops[0], width_override=slot)
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=-slot,
                width=slot,
                direction=MemoryDirection.WRITE,
                writeback=WritebackMode.PRE,
                writeback_offset=-slot,
            )
        )

    elif pat == "pop":
        if len(parsed_ops) != 1:
            return _fail(f"expected 1 operand for {full_mnemonic}")
        if isinstance(parsed_ops[0], _ImmOp):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        slot = _stack_slot(parsed_ops[0])
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=0,
                width=slot,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=slot,
            )
        )
        if not _use_write(parsed_ops[0], width_override=slot):
            return _fail(f"invalid destination operand for {full_mnemonic}")

    elif pat == "leave":
        if parsed_ops:
            return _fail(f"expected 0 operands for {full_mnemonic}")
        sp_reg = _imp("@sp")
        bp_reg = _imp("@bp")
        regs_read.append(bp_reg)
        regs_written.extend((sp_reg, bp_reg))
        memory.append(
            MemoryAccess(
                base=bp_reg,
                displacement=0,
                width=ptr_size,
                direction=MemoryDirection.READ,
            )
        )

    elif pat == "enter":
        if (
            len(parsed_ops) != 2
            or not isinstance(parsed_ops[0], _ImmOp)
            or not isinstance(parsed_ops[1], _ImmOp)
        ):
            return _fail(f"expected 2 immediate operands for {full_mnemonic}")
        immediates.extend(
            (Immediate(value=parsed_ops[0].value), Immediate(value=parsed_ops[1].value))
        )
        alloc = parsed_ops[0].value & 0xFFFF
        level = parsed_ops[1].value & 0x1F
        sp_reg = _imp("@sp")
        bp_reg = _imp("@bp")
        regs_read.extend((sp_reg, bp_reg))
        regs_written.extend((sp_reg, bp_reg))
        # enter pushes the frame pointer, sets it to the new stack top and
        # then lowers the stack pointer by the allocation size. A non-zero
        # nesting level also copies level - 1 outer frame pointers from the
        # old frame and pushes the new frame pointer; that case leaves the
        # writeback offset unknown.
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=-ptr_size,
                width=ptr_size,
                direction=MemoryDirection.WRITE,
                writeback=WritebackMode.PRE,
                writeback_offset=-(ptr_size + alloc) if level == 0 else None,
            )
        )
        if level > 1:
            memory.append(
                MemoryAccess(
                    base=bp_reg,
                    displacement=-(level - 1) * ptr_size,
                    width=(level - 1) * ptr_size,
                    direction=MemoryDirection.READ,
                )
            )
        if level > 0:
            memory.append(
                MemoryAccess(
                    base=sp_reg,
                    displacement=-(level + 1) * ptr_size,
                    width=level * ptr_size,
                    direction=MemoryDirection.WRITE,
                )
            )

    elif pat == "pushf":
        if parsed_ops:
            return _fail(f"expected 0 operands for {full_mnemonic}")
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=-ptr_size,
                width=ptr_size,
                direction=MemoryDirection.WRITE,
                writeback=WritebackMode.PRE,
                writeback_offset=-ptr_size,
            )
        )

    elif pat == "popf":
        if parsed_ops:
            return _fail(f"expected 0 operands for {full_mnemonic}")
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=0,
                width=ptr_size,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=ptr_size,
            )
        )

    elif pat == "pusha":
        if parsed_ops:
            return _fail(f"expected 0 operands for {full_mnemonic}")
        sp_reg = _imp("@sp")
        for rname in ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"):
            regs_read.append(_imp(rname))
        regs_written.append(sp_reg)
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=-32,
                width=32,
                direction=MemoryDirection.WRITE,
                writeback=WritebackMode.PRE,
                writeback_offset=-32,
            )
        )

    elif pat == "popa":
        if parsed_ops:
            return _fail(f"expected 0 operands for {full_mnemonic}")
        sp_reg = _imp("@sp")
        regs_read.append(sp_reg)
        for rname in ("edi", "esi", "ebp", "ebx", "edx", "ecx", "eax", "esp"):
            regs_written.append(_imp(rname))
        memory.append(
            MemoryAccess(
                base=sp_reg,
                displacement=0,
                width=32,
                direction=MemoryDirection.READ,
                writeback=WritebackMode.POST,
                writeback_offset=32,
            )
        )

    elif pat == "xlat":
        if len(parsed_ops) > 1:
            return _fail(f"expected 0 or 1 operand for {full_mnemonic}")
        bx_reg = _imp("@bx")
        al_reg = _imp("al")
        regs_read.extend((bx_reg, al_reg))
        regs_written.append(al_reg)
        if len(parsed_ops) == 1 and isinstance(parsed_ops[0], _MemOp):
            memory.append(
                _with_mem_meta(parsed_ops[0].access, width=1, direction=MemoryDirection.READ)
            )
            _record_mem_addr_regs(parsed_ops[0].access)
        else:
            memory.append(
                MemoryAccess(base=bx_reg, index=al_reg, width=1, direction=MemoryDirection.READ)
            )

    elif pat == "lea":
        if len(parsed_ops) != 2:
            return _fail(f"expected 2 operands for {full_mnemonic}")
        op0, op1 = parsed_ops
        if not isinstance(op0, _RegOp) or not isinstance(op1, _MemOp):
            return _fail(f"invalid lea operands: {operand_text}")
        regs_written.append(op0.reg)
        _record_mem_addr_regs(op1.access)
        address_operand = MemoryAccess(
            base=op1.access.base,
            index=op1.access.index,
            scale=op1.access.scale,
            displacement=op1.access.displacement,
            width=None,
            direction=MemoryDirection.READ,
            segment=op1.access.segment,
            pc_relative_address=op1.access.pc_relative_address,
        )

    elif pat == "mov":
        if len(parsed_ops) != 2:
            return _fail(f"expected 2 operands for {full_mnemonic}")
        if not _use_write(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])

    elif pat == "mov_half":
        if len(parsed_ops) != 2:
            return _fail(f"expected 2 operands for {full_mnemonic}")
        if isinstance(parsed_ops[0], _RegOp):
            regs_read.append(parsed_ops[0].reg)
            regs_written.append(parsed_ops[0].reg)
        elif not _use_write(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])

    elif pat == "write_only":
        if len(parsed_ops) != 1:
            return _fail(f"expected 1 operand for {full_mnemonic}")
        if not _use_write(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")

    elif pat == "read_only":
        if len(parsed_ops) not in (1, 2):
            return _fail(f"expected 1 or 2 operands for {full_mnemonic}")
        for op in parsed_ops:
            _use_read(op)

    elif pat == "rmw_1":
        if len(parsed_ops) != 1:
            return _fail(f"expected 1 operand for {full_mnemonic}")
        if not _use_rmw(parsed_ops[0]):
            return _fail(f"invalid operand for {full_mnemonic}")

    elif zero_idiom:
        _use_write(parsed_ops[0])

    elif pat == "rmw_2":
        if len(parsed_ops) != 2:
            return _fail(f"expected 2 operands for {full_mnemonic}")
        if not _use_rmw(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])

    elif pat == "shift":
        if len(parsed_ops) == 1:
            if not _use_rmw(parsed_ops[0]):
                return _fail(f"invalid operand for {full_mnemonic}")
        elif len(parsed_ops) == 2:
            if not _use_rmw(parsed_ops[0]):
                return _fail(f"invalid destination operand for {full_mnemonic}")
            _use_read(parsed_ops[1])
        else:
            return _fail(f"expected 1 or 2 operands for {full_mnemonic}")

    elif pat == "shift_double":
        if len(parsed_ops) != 3:
            return _fail(f"expected 3 operands for {full_mnemonic}")
        if not _use_rmw(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])
        _use_read(parsed_ops[2])

    elif pat == "mul_div":
        if len(parsed_ops) != 1:
            return _fail(f"expected 1 operand for {full_mnemonic}")
        _use_read(parsed_ops[0])
        _add_accumulator_regs(parsed_ops[0])

    elif pat == "imul":
        if len(parsed_ops) == 1:
            _use_read(parsed_ops[0])
            _add_accumulator_regs(parsed_ops[0])
        elif len(parsed_ops) == 2:
            if not _use_rmw(parsed_ops[0]):
                return _fail(f"invalid destination operand for {full_mnemonic}")
            _use_read(parsed_ops[1])
        elif len(parsed_ops) == 3:
            if not _use_write(parsed_ops[0]):
                return _fail(f"invalid destination operand for {full_mnemonic}")
            _use_read(parsed_ops[1])
            _use_read(parsed_ops[2])
        else:
            return _fail(f"expected 1, 2, or 3 operands for {full_mnemonic}")

    elif pat == "xchg":
        if len(parsed_ops) != 2:
            return _fail(f"expected 2 operands for {full_mnemonic}")
        if not _use_rmw(parsed_ops[0]) or not _use_rmw(parsed_ops[1]):
            return _fail(f"invalid operands for {full_mnemonic}")

    elif pat == "cmpxchg":
        if len(parsed_ops) != 2:
            return _fail(f"expected 2 operands for {full_mnemonic}")
        if not _use_rmw(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])

    elif pat == "w_r_r":
        if len(parsed_ops) != 3:
            return _fail(f"expected 3 operands for {full_mnemonic}")
        if not _use_write(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])
        _use_read(parsed_ops[2])

    elif pat == "rmw_r_r":
        if len(parsed_ops) != 3:
            return _fail(f"expected 3 operands for {full_mnemonic}")
        if not _use_rmw(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        _use_read(parsed_ops[1])
        _use_read(parsed_ops[2])

    elif pat == "mulx":
        if len(parsed_ops) != 3:
            return _fail(f"expected 3 operands for {full_mnemonic}")
        if not _use_write(parsed_ops[0]) or not _use_write(parsed_ops[1]):
            return _fail(f"invalid destination operands for {full_mnemonic}")
        _use_read(parsed_ops[2])

    elif pat == "fxch":
        if len(parsed_ops) > 1:
            return _fail(f"expected 0 or 1 operand for {full_mnemonic}")
        if len(parsed_ops) == 1:
            if not isinstance(parsed_ops[0], _RegOp):
                return _fail(f"expected register operand for {full_mnemonic}")
            regs_read.append(parsed_ops[0].reg)
            regs_written.append(parsed_ops[0].reg)

    elif pat == "fpu_arith":
        if len(parsed_ops) == 0:
            st0 = _imp("st0")
            st1 = _imp("st1")
            regs_read.extend((st0, st1))
            regs_written.extend((st0, st1))
        elif len(parsed_ops) == 1:
            _use_read(parsed_ops[0])
            st0 = _imp("st0")
            regs_read.append(st0)
            regs_written.append(st0)
        elif len(parsed_ops) == 2:
            if not _use_rmw(parsed_ops[0]):
                return _fail(f"invalid destination operand for {full_mnemonic}")
            _use_read(parsed_ops[1])
        else:
            return _fail(f"expected 0, 1, or 2 operands for {full_mnemonic}")

    elif pat == "fpu_cmp":
        if len(parsed_ops) == 0:
            regs_read.extend((_imp("st0"), _imp("st1")))
        elif len(parsed_ops) == 1:
            regs_read.append(_imp("st0"))
            _use_read(parsed_ops[0])
        elif len(parsed_ops) == 2:
            _use_read(parsed_ops[0])
            _use_read(parsed_ops[1])
        else:
            return _fail(f"expected 0, 1, or 2 operands for {full_mnemonic}")

    elif pat == "vex_move":
        if len(parsed_ops) == 2:
            if not _use_write(parsed_ops[0]):
                return _fail(f"invalid destination operand for {full_mnemonic}")
            _use_read(parsed_ops[1])
        elif len(parsed_ops) == 3:
            if not _use_write(parsed_ops[0]):
                return _fail(f"invalid destination operand for {full_mnemonic}")
            _use_read(parsed_ops[1])
            _use_read(parsed_ops[2])
        else:
            return _fail(f"expected 2 or 3 operands for {full_mnemonic}")

    elif pat == "vex_alu":
        if len(parsed_ops) not in (3, 4):
            return _fail(f"expected 3 or 4 operands for {full_mnemonic}")
        if not _use_write(parsed_ops[0]):
            return _fail(f"invalid destination operand for {full_mnemonic}")
        for op in parsed_ops[1:]:
            _use_read(op)

    elif pat.startswith("string_"):
        w = spec.string_width or ptr_size
        si_reg = _imp("@si")
        di_reg = _imp("@di")
        ax_reg = _imp("@ax")
        dx_reg = _imp("dx")

        if pat == "string_movs":
            if (
                len(parsed_ops) == 2
                and isinstance(parsed_ops[0], _MemOp)
                and isinstance(parsed_ops[1], _MemOp)
            ):
                memory.append(
                    _with_mem_meta(parsed_ops[0].access, width=w, direction=MemoryDirection.WRITE)
                )
                _record_mem_addr_regs(parsed_ops[0].access)
                memory.append(
                    _with_mem_meta(parsed_ops[1].access, width=w, direction=MemoryDirection.READ)
                )
                _record_mem_addr_regs(parsed_ops[1].access)
            elif len(parsed_ops) == 0:
                memory.append(
                    MemoryAccess(
                        base=di_reg, width=w, direction=MemoryDirection.WRITE, segment="es"
                    )
                )
                memory.append(MemoryAccess(base=si_reg, width=w, direction=MemoryDirection.READ))
            else:
                return _fail(f"invalid operands for {full_mnemonic}")
            regs_read.extend((si_reg, di_reg))
            regs_written.extend((si_reg, di_reg))

        elif pat == "string_stos":
            if (
                len(parsed_ops) == 2
                and isinstance(parsed_ops[0], _MemOp)
                and isinstance(parsed_ops[1], _RegOp)
            ):
                memory.append(
                    _with_mem_meta(parsed_ops[0].access, width=w, direction=MemoryDirection.WRITE)
                )
                _record_mem_addr_regs(parsed_ops[0].access)
                regs_read.append(parsed_ops[1].reg)
            elif len(parsed_ops) == 0:
                memory.append(
                    MemoryAccess(
                        base=di_reg, width=w, direction=MemoryDirection.WRITE, segment="es"
                    )
                )
                regs_read.append(ax_reg)
            else:
                return _fail(f"invalid operands for {full_mnemonic}")
            regs_read.append(di_reg)
            regs_written.append(di_reg)

        elif pat == "string_lods":
            if (
                len(parsed_ops) == 2
                and isinstance(parsed_ops[0], _RegOp)
                and isinstance(parsed_ops[1], _MemOp)
            ):
                regs_written.append(parsed_ops[0].reg)
                memory.append(
                    _with_mem_meta(parsed_ops[1].access, width=w, direction=MemoryDirection.READ)
                )
                _record_mem_addr_regs(parsed_ops[1].access)
            elif len(parsed_ops) == 0:
                regs_written.append(ax_reg)
                memory.append(MemoryAccess(base=si_reg, width=w, direction=MemoryDirection.READ))
            else:
                return _fail(f"invalid operands for {full_mnemonic}")
            regs_read.append(si_reg)
            regs_written.append(si_reg)

        elif pat == "string_scas":
            if (
                len(parsed_ops) == 2
                and isinstance(parsed_ops[0], _RegOp)
                and isinstance(parsed_ops[1], _MemOp)
            ):
                regs_read.append(parsed_ops[0].reg)
                memory.append(
                    _with_mem_meta(parsed_ops[1].access, width=w, direction=MemoryDirection.READ)
                )
                _record_mem_addr_regs(parsed_ops[1].access)
            elif len(parsed_ops) == 0:
                regs_read.append(ax_reg)
                memory.append(
                    MemoryAccess(
                        base=di_reg, width=w, direction=MemoryDirection.READ, segment="es"
                    )
                )
            else:
                return _fail(f"invalid operands for {full_mnemonic}")
            regs_read.append(di_reg)
            regs_written.append(di_reg)

        elif pat == "string_cmps":
            if (
                len(parsed_ops) == 2
                and isinstance(parsed_ops[0], _MemOp)
                and isinstance(parsed_ops[1], _MemOp)
            ):
                memory.append(
                    _with_mem_meta(parsed_ops[0].access, width=w, direction=MemoryDirection.READ)
                )
                _record_mem_addr_regs(parsed_ops[0].access)
                memory.append(
                    _with_mem_meta(parsed_ops[1].access, width=w, direction=MemoryDirection.READ)
                )
                _record_mem_addr_regs(parsed_ops[1].access)
            elif len(parsed_ops) == 0:
                memory.append(MemoryAccess(base=si_reg, width=w, direction=MemoryDirection.READ))
                memory.append(
                    MemoryAccess(
                        base=di_reg, width=w, direction=MemoryDirection.READ, segment="es"
                    )
                )
            else:
                return _fail(f"invalid operands for {full_mnemonic}")
            regs_read.extend((si_reg, di_reg))
            regs_written.extend((si_reg, di_reg))

        elif pat == "string_ins":
            if (
                len(parsed_ops) == 2
                and isinstance(parsed_ops[0], _MemOp)
                and isinstance(parsed_ops[1], _RegOp)
            ):
                memory.append(
                    _with_mem_meta(parsed_ops[0].access, width=w, direction=MemoryDirection.WRITE)
                )
                _record_mem_addr_regs(parsed_ops[0].access)
                regs_read.append(parsed_ops[1].reg)
            elif len(parsed_ops) == 0:
                memory.append(
                    MemoryAccess(
                        base=di_reg, width=w, direction=MemoryDirection.WRITE, segment="es"
                    )
                )
                regs_read.append(dx_reg)
            else:
                return _fail(f"invalid operands for {full_mnemonic}")
            regs_read.append(di_reg)
            regs_written.append(di_reg)

        elif pat == "string_outs":
            if (
                len(parsed_ops) == 2
                and isinstance(parsed_ops[0], _RegOp)
                and isinstance(parsed_ops[1], _MemOp)
            ):
                regs_read.append(parsed_ops[0].reg)
                memory.append(
                    _with_mem_meta(parsed_ops[1].access, width=w, direction=MemoryDirection.READ)
                )
                _record_mem_addr_regs(parsed_ops[1].access)
            elif len(parsed_ops) == 0:
                regs_read.append(dx_reg)
                memory.append(MemoryAccess(base=si_reg, width=w, direction=MemoryDirection.READ))
            else:
                return _fail(f"invalid operands for {full_mnemonic}")
            regs_read.append(si_reg)
            regs_written.append(si_reg)

        if has_rep:
            cx_reg = _imp("@cx")
            regs_read.append(cx_reg)
            regs_written.append(cx_reg)
            memory[:] = [replace(m, count_register=cx_reg) for m in memory]

    else:
        return _fail(f"unhandled semantics pattern {pat!r} for {full_mnemonic}")

    for role in spec.implicit_reads:
        regs_read.append(_imp(role))
    for role in spec.implicit_writes:
        regs_written.append(_imp(role))
    if spec.reads_flags:
        regs_read.append(_imp("@flags"))
    if spec.writes_flags:
        regs_written.append(_imp("@flags"))

    if (
        base_mnem in _BIT_TEST_MNEMONICS
        and len(parsed_ops) == 2
        and isinstance(parsed_ops[0], _MemOp)
        and isinstance(parsed_ops[1], _RegOp)
        and memory
    ):
        # A register bit offset is signed and not reduced modulo the operand
        # size, so the byte touched can lie anywhere around the base address.
        memory[0] = replace(memory[0], address_unknown=True)
    if base_mnem in _SIGN_EXTENDING_LOADS:
        memory[:] = [
            replace(m, signed=True) if m.direction == MemoryDirection.READ else m for m in memory
        ]

    return Instruction(
        address=address,
        size=size,
        bytes=raw_bytes,
        mnemonic=full_mnemonic,
        operand_text=operand_text,
        arch=arch,
        parsed=True,
        kind=kind,
        regs_read=dedup_regs(regs_read),
        regs_written=_mark_zero_extending_writes(
            dedup_regs(regs_written), base_mnem=base_mnem, is_64=is_64
        ),
        memory=tuple(memory),
        immediates=tuple(immediates),
        target=target,
        pc_relative_target=pc_relative_target,
        conditional=base_mnem == "into",
        address_operand=address_operand,
        extras=ArchExtras(locked="lock" in prefixes),
    )


def _is_zero_idiom(ops: list[_X86Operand]) -> bool:
    """Return True when the two source registers of a zero idiom are the same.

    Legacy two-operand forms compare the destination with the source; VEX
    three-operand forms compare the two sources.
    """
    if len(ops) == 2:
        first, second = ops
    elif len(ops) == 3:
        first, second = ops[1], ops[2]
    else:
        return False
    return (
        isinstance(first, _RegOp)
        and isinstance(second, _RegOp)
        and isinstance(ops[0], _RegOp)
        and first.reg.name == second.reg.name
    )


def _mark_zero_extending_writes(
    regs: tuple[RegisterUse, ...], *, base_mnem: str, is_64: bool
) -> tuple[RegisterUse, ...]:
    """Set ``zero_extends`` on writes that clear the rest of the register.

    In 64-bit mode a 32-bit general-purpose write clears bits 63:32. A VEX or
    EVEX encoded write to an xmm or ymm register clears the bits above it up
    to the widest vector register, while legacy SSE writes leave them alone.
    """
    vex = base_mnem.startswith("v") and base_mnem not in ("vzeroupper", "vzeroall")
    out: list[RegisterUse] = []
    for reg in regs:
        if reg.zero_extends:
            out.append(reg)
            continue
        gpr32 = is_64 and reg.width == 32 and reg.family in X86_64_GPR_FAMILIES
        vec = vex and reg.family.startswith("xmm") and reg.width in (128, 256)
        out.append(replace(reg, zero_extends=True) if gpr32 or vec else reg)
    return tuple(out)


def apply_x86_prefix_records(instructions: Sequence[Instruction]) -> list[Instruction]:
    """Fold standalone ``lock`` records into the instruction that follows.

    Nyxstone prints a ``lock`` prefix as its own one-byte record ahead of the
    instruction it locks. This returns a new list in which the record after
    each such ``lock`` (when it starts right where the prefix ends) carries
    ``extras.locked=True``. The ``lock`` records themselves are kept. Records
    for other architectures and not-parsed records pass through unchanged.
    """
    out = list(instructions)
    for idx in range(len(out) - 1):
        prefix = out[idx]
        if (
            prefix.arch not in _X86_ARCHES
            or not prefix.parsed
            or prefix.mnemonic != "lock"
            or prefix.operand_text
        ):
            continue
        nxt = out[idx + 1]
        if not nxt.parsed or nxt.extras.locked:
            continue
        if prefix.size > 0 and nxt.address != prefix.address + prefix.size:
            continue
        out[idx + 1] = replace(nxt, extras=replace(nxt.extras, locked=True))
    return out

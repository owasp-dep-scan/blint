"""Shared helpers for ISA operand tokenizers and parsers."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TypeVar

from blint.lib.memsafe.isa.model import RegisterUse

_T = TypeVar("_T")


def all_present(items: Iterable[_T | None]) -> list[_T] | None:
    """Return ``items`` as a list, or None when any of them is None."""
    out: list[_T] = []
    for item in items:
        if item is None:
            return None
        out.append(item)
    return out


def split_mnemonic_and_operands(assembly: str) -> tuple[str, str]:
    """Split a disassembled instruction line into ``(mnemonic, operand_text)``."""
    cleaned = " ".join((assembly or "").strip().split())
    if not cleaned:
        return "", ""
    parts = cleaned.split(None, 1)
    return parts[0].lower(), parts[1] if len(parts) > 1 else ""


def split_operands_balanced(operand_text: str) -> list[str] | None:
    """Split ``operand_text`` on top-level commas, respecting ``[]``, ``{}``, ``()``.

    Returns ``None`` on unbalanced brackets, braces, or parentheses.
    """
    text = (operand_text or "").strip()
    if not text:
        return []
    parts: list[str] = []
    buf: list[str] = []
    sq = br = pa = 0
    for ch in text:
        if ch == "[":
            sq += 1
        elif ch == "]":
            sq -= 1
            if sq < 0:
                return None
        elif ch == "{":
            br += 1
        elif ch == "}":
            br -= 1
            if br < 0:
                return None
        elif ch == "(":
            pa += 1
        elif ch == ")":
            pa -= 1
            if pa < 0:
                return None
        elif ch == "," and sq == 0 and br == 0 and pa == 0:
            item = "".join(buf).strip()
            if not item:
                return None
            parts.append(item)
            buf = []
            continue
        buf.append(ch)
    if sq != 0 or br != 0 or pa != 0:
        return None
    tail = "".join(buf).strip()
    if not tail:
        return None
    parts.append(tail)
    return parts


def parse_signed_int(token: str) -> int | None:
    """Parse a signed integer in decimal, ``0x`` hex, or trailing ``h`` hex form.

    Accepts an optional leading ``#`` (ARM/AArch64 immediate prefix).
    """
    s = (token or "").strip()
    if s.startswith("#"):
        s = s[1:].strip()
    if not s:
        return None
    sign = 1
    if s[0] == "+":
        s = s[1:].strip()
    elif s[0] == "-":
        sign = -1
        s = s[1:].strip()
    if not s:
        return None
    low = s.lower()
    try:
        if low.startswith("0x"):
            val = int(low, 16)
        elif low.endswith("h") and len(low) > 1 and low[0].isdigit():
            val = int(low[:-1], 16)
        elif low.isdigit():
            val = int(low, 10)
        else:
            return None
    except ValueError:
        return None
    return sign * val


def dedup_regs(regs: list[RegisterUse]) -> tuple[RegisterUse, ...]:
    """Deduplicate register uses while preserving first-seen order.

    If the same ``(name, family, width, high_byte)`` appears both explicitly
    and implicitly, keep the explicit one.
    """
    seen: dict[tuple[str, str, int, bool], RegisterUse] = {}
    order: list[tuple[str, str, int, bool]] = []
    for reg in regs:
        key = (reg.name, reg.family, reg.width, reg.high_byte)
        if key not in seen:
            seen[key] = reg
            order.append(key)
        elif seen[key].implicit and not reg.implicit:
            seen[key] = reg
    return tuple(seen[k] for k in order)


def sign_extend(value: int, bits: int) -> int:
    """The two's-complement value of the low ``bits`` of ``value``."""
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value

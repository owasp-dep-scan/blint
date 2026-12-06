"""Decoder for the one AArch64 operand the fork leaves in its encoding.

The structured result decodes the operand values of AArch64 instructions
(conditions, logical immediates, shift and extend modifiers, bitfield
fields, flags and system registers). The SVE logical immediate is the
exception: it keeps the ``N:immr:imms`` encoding of the 64-bit pattern.
"""

from __future__ import annotations


def decode_logical_immediate(encoded: int, bits: int) -> int | None:
    """The value of an ``N:immr:imms`` logical immediate (the ARM ARM DecodeBitMasks)."""
    n = (encoded >> 12) & 1
    immr = (encoded >> 6) & 0x3F
    imms = encoded & 0x3F
    if bits == 32 and n:
        return None
    combined = (n << 6) | (~imms & 0x3F)
    if combined == 0:
        return None
    esize = 1 << (combined.bit_length() - 1)
    if esize < 2 or esize > bits:
        return None
    levels = esize - 1
    s = imms & levels
    r = immr & levels
    if s == levels:
        return None
    ones = (1 << (s + 1)) - 1
    mask = (1 << esize) - 1
    rotated = ((ones >> r) | (ones << (esize - r))) & mask
    value = 0
    for shift in range(0, bits, esize):
        value |= rotated << shift
    return value

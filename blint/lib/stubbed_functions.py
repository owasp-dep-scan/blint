"""ELF functions whose entry returns at once although the unwind table says more.

Editing the first instructions of a compiled function to ``return <constant>``
leaves the unwind table untouched: the frame description entry (FDE) still
covers the original body, and still describes the stack frame that body used to
build. A compiler removes code that cannot be reached, so its own
constant-returning functions have an FDE exactly as long as the two or three
instructions they consist of. The contradiction between the entry bytes and
the unwind record is what this module reports.

Two grades of evidence exist, named in each record's ``evidence``:

``frame_never_built``
    The unwind record says the stack frame is set up inside the very bytes
    that now return a constant (FDE call-frame instructions, DWARF 5 section
    6.4.2), or, on 32-bit Arm, that the function saved registers at all
    (EHABI32 section 10.3). Code that agrees with its own unwind record
    cannot look like this.
``unreachable_body``
    The record has no frame, or one that is only complete some instructions
    later, as Android's arm64 compilers write it. The rest of the extent is
    code that nothing known enters: no other function start, symbol, relocated
    pointer or direct branch leads into it. Hand-written assembly with several
    entry points under one FDE is what these gates keep out.

32-bit Arm has no extents in its table, only starts, and linkers fold
neighbours that share one unwind word into a single row. Only entries with a
frame record are claimed there, and the block says that the assessment is
partial. Only the listed encodings are recognised, and a function that was
patched anywhere but at its entry is not seen at all.
"""

from __future__ import annotations

import bisect
import contextlib
import re
import struct

import lief

from blint.lib.binary_common import SHF_EXECINSTR
from blint.lib.funcdisc.unwind import (
    DW_EH_PE_DATAREL,
    DW_EH_PE_SDATA4,
    DW_EH_PE_UDATA4,
    ELF_ARM_EXIDX,
    ELF_EH_FRAME,
    ELF_EH_FRAME_HDR,
    MAX_FUNCTION_ENTRIES,
    _decode_eh_value,
    _decode_prel31,
    _parse_cie,
    _read_uleb128,
)
from blint.lib.jni import defined_symbol_relocation_map, relative_relocation_map
from blint.logger import LOG

# Bytes that must remain in the extent after the returning sequence. Over 3.9
# million FDEs of unmodified arm64 and x86-64 files, no constant-returning
# entry left any at all, so this only has to keep a stray word out.
MIN_REMAINING_BYTES = 16
# Records listed per binary; the count is always the full one.
MAX_STUB_RECORDS = 64
# The longest recognised returning sequence (endbr64, movabs, repz ret).
MAX_ENTRY_BYTES = 24

ARM64, X86_64, ARM32 = "arm64", "x86_64", "arm32"
_ARCHITECTURES = {
    lief.ELF.ARCH.AARCH64: ARM64,
    lief.ELF.ARCH.X86_64: X86_64,
    lief.ELF.ARCH.ARM: ARM32,
}

# ---------------------------------------------------------------- encodings

# Arm ARM (DDI 0487) C6.2: BTI, BTI c/j/jc, PACIASP and PACIBSP may precede
# the body; AUTIASP and AUTIBSP may precede the return.
_A64_LANDING = frozenset((0xD503241F, 0xD503245F, 0xD503249F, 0xD50324DF, 0xD503233F, 0xD503237F))
_A64_AUTH = frozenset((0xD50323BF, 0xD50323FF))
_A64_RETURNS = frozenset((0xD65F03C0, 0xD65F0BFF, 0xD65F0FFF))
_A64_ZERO = frozenset((0x2A1F03E0, 0xAA1F03E0))  # mov w0, wzr / mov x0, xzr


def _decode_arm64_entry(code: bytes, offset: int) -> tuple[int, int | None] | None:
    """``(length, constant)`` of a returning entry; the constant of a void one is None."""
    words = struct.unpack_from(f"<{min(4, (len(code) - offset) // 4)}I", code, offset)
    index = 0
    value: int | None = None
    if words and words[0] in _A64_LANDING:
        index = 1
    if index < len(words):
        word = words[index]
        opcode = word & 0x7F80001F
        if opcode in (0x52800000, 0x12800000):  # MOVZ / MOVN with Rd = 0
            wide = bool(word >> 31)
            shift = 16 * ((word >> 21) & 3)
            if not wide and shift > 16:
                return None
            value = ((word >> 5) & 0xFFFF) << shift
            if opcode == 0x12800000:
                value ^= 0xFFFFFFFFFFFFFFFF if wide else 0xFFFFFFFF
            index += 1
        elif word in _A64_ZERO:
            value = 0
            index += 1
    if index < len(words) and words[index] in _A64_AUTH:
        index += 1
    if index < len(words) and words[index] in _A64_RETURNS:
        return (index + 1) * 4, value
    return None


# Intel SDM volume 2 encodings of "set eax, rax or al to a constant", each
# with the operand width in bytes and whether the immediate is sign-extended.
_X64_ENTRY = re.compile(
    rb"(?:\xf3\x0f\x1e\xfa)?"
    rb"(?:\xb8(?P<eax>.{4})"
    rb"|\x48\xb8(?P<rax>.{8})"
    rb"|\x48\xc7\xc0(?P<rax_s32>.{4})"
    rb"|\xb0(?P<al>.)"
    rb"|\x6a(?P<push8>.)\x58"
    rb"|\x68(?P<push32>.{4})\x58"
    rb"|(?P<zero>\x48?[\x31\x33\x29\x2b]\xc0|[\x30\x32]\xc0)"
    rb"|(?P<ones32>\x83\xc8\xff)|(?P<ones64>\x48\x83\xc8\xff))?"
    rb"(?:\xf3)?\xc3",
    re.DOTALL,
)
_X64_SIGNED = {"rax_s32", "push8", "push32"}


def _decode_x86_64_entry(code: bytes, offset: int) -> tuple[int, int | None] | None:
    match = _X64_ENTRY.match(code, offset, offset + MAX_ENTRY_BYTES)
    if match is None:
        return None
    length = match.end() - offset
    kind = match.lastgroup
    if kind is None:
        return length, None
    if kind == "zero":
        return length, 0
    if kind in ("ones32", "ones64"):
        return length, 0xFFFFFFFF if kind == "ones32" else 0xFFFFFFFFFFFFFFFF
    value = int.from_bytes(match.group(kind), "little", signed=kind in _X64_SIGNED)
    return length, value & 0xFFFFFFFFFFFFFFFF


def _thumb_modified_immediate(imm12: int) -> int:
    """ThumbExpandImm (Arm ARM DDI 0406, A6.3.2)."""
    byte = imm12 & 0xFF
    if imm12 >> 10 == 0:
        return (byte, byte * 0x00010001, byte * 0x01000100, byte * 0x01010101)[imm12 >> 8]
    rotation = imm12 >> 7
    unrotated = 0x80 | (imm12 & 0x7F)
    return ((unrotated >> rotation) | (unrotated << (32 - rotation))) & 0xFFFFFFFF


_THUMB_RETURNS = frozenset((0x4770, 0x46F7))  # bx lr / mov pc, lr
_ARM_RETURNS = frozenset((0xE12FFF1E, 0xE1A0F00E))


def _decode_arm32_entry(code: bytes, offset: int) -> tuple[int, int | None] | None:
    """Thumb first, then ARM: the table does not say which, and no recognised
    sequence of one is a recognised sequence of the other."""
    if len(code) - offset < 8:
        return None
    first, second, third, _ = struct.unpack_from("<4H", code, offset)
    if first in _THUMB_RETURNS:
        return 2, None
    if first >> 8 == 0x20 and second in _THUMB_RETURNS:  # movs r0, #imm8
        return 4, first & 0xFF
    if third in _THUMB_RETURNS and second & 0x8F00 == 0:
        imm12 = ((first >> 10) & 1) << 11 | ((second >> 12) & 7) << 8 | (second & 0xFF)
        if first & 0xFBEF == 0xF04F:  # mov.w r0, #imm
            return 6, _thumb_modified_immediate(imm12)
        if first & 0xFBEF == 0xF06F:  # mvn r0, #imm
            return 6, _thumb_modified_immediate(imm12) ^ 0xFFFFFFFF
        if first & 0xFBF0 == 0xF240:  # movw r0, #imm16
            return 6, (first & 0xF) << 12 | imm12
    word, following = struct.unpack_from("<2I", code, offset)
    if word in _ARM_RETURNS:
        return 4, None
    if following in _ARM_RETURNS:
        if word & 0xFFFFF000 in (0xE3A00000, 0xE3E00000):  # mov / mvn r0, #imm
            rotation = 2 * ((word >> 8) & 0xF)
            byte = word & 0xFF
            value = ((byte >> rotation) | (byte << (32 - rotation))) & 0xFFFFFFFF
            return 8, value ^ 0xFFFFFFFF if word & 0x00400000 else value
        if word & 0xFFF0F000 == 0xE3000000:  # movw r0, #imm16
            return 8, (word >> 4) & 0xF000 | word & 0xFFF
    return None


_ENTRY_DECODERS = {
    ARM64: _decode_arm64_entry,
    X86_64: _decode_x86_64_entry,
    ARM32: _decode_arm32_entry,
}

# The no-operation forms compilers and assemblers align x86 code with.
_X64_PADDING = re.compile(
    rb"(?:[\x66\x2e]*\x0f\x1f(?:\x00|\x40.|\x44..|\x80.{4}|\x84.{5})|[\x66\x2e]*\x90|\xcc|\x00)+",
    re.DOTALL,
)
_A64_PADDING = frozenset((0, 0xD503201F, 0xD4200000, 0xD4200020))
_THUMB_PADDING = frozenset((0, 0xBF00, 0x46C0, 0xD4D4, 0xDEFE))


def _code_bytes(arch: str, body: bytes) -> int:
    """How many bytes of ``body`` are something other than padding."""
    if arch == X86_64:
        return len(_X64_PADDING.sub(b"", body))
    if arch == ARM64:
        words = struct.unpack_from(f"<{len(body) // 4}I", body)
        return 4 * sum(word not in _A64_PADDING for word in words)
    halfwords = struct.unpack_from(f"<{len(body) // 2}H", body)
    return 2 * sum(half not in _THUMB_PADDING for half in halfwords)


# ------------------------------------------------------------ unwind records

# Operand shapes of the call-frame instructions (DWARF 5 table 7.29 and the
# GNU and AArch64 additions): u = LEB128, b = LEB128-counted block, digits =
# that many bytes.
_CFA_OPERANDS = {
    0x00: "", 0x02: "1", 0x03: "2", 0x04: "4", 0x05: "uu", 0x06: "u", 0x07: "u",
    0x08: "u", 0x09: "uu", 0x0A: "", 0x0B: "", 0x0C: "uu", 0x0D: "u", 0x0E: "u",
    0x0F: "b", 0x10: "ub", 0x11: "uu", 0x12: "uu", 0x13: "u", 0x14: "uu",
    0x15: "uu", 0x16: "ub", 0x2D: "", 0x2E: "u", 0x2F: "uu",
}  # fmt: skip
# Those that move the canonical frame address or save a register.
_CFA_FRAME = frozenset((0x05, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x2F))


def _first_frame_change(data: bytes, cursor: int, end: int, code_alignment: int) -> int | None:
    """Offset into the function at which its unwind row first gains a frame.

    A rule given at offset zero describes how the function is entered, not
    something its code did, so it does not count.
    """
    location = 0
    while cursor < end:
        opcode = data[cursor]
        cursor += 1
        primary = opcode >> 6
        if primary == 1:
            location += (opcode & 0x3F) * code_alignment
            continue
        if primary:
            if primary == 2:
                if location:
                    return location
                _, cursor = _read_uleb128(data, cursor, end)
            continue
        operands = _CFA_OPERANDS.get(opcode)
        if operands is None:
            return None
        if opcode in _CFA_FRAME and location:
            return location
        for operand in operands:
            if operand in "ub":
                value, cursor = _read_uleb128(data, cursor, end)
                if value is None:
                    return None
                if operand == "b":
                    cursor += value
            else:
                width = int(operand)
                location += (
                    int.from_bytes(data[cursor : cursor + width], "little") * code_alignment
                )
                cursor += width
    return None


def _read_fde(data: bytes, base: int, offset: int) -> tuple[int, int, int | None] | None:
    """``(start, size, first_frame_change)`` of the FDE at ``offset`` in ``data``."""
    if offset < 0:
        return None
    try:
        length, cie_delta = struct.unpack_from("<II", data, offset)
        # The 64-bit record form is legal but no linker emits it for code of
        # this size; it is left unread rather than half-supported.
        if length in (0, 0xFFFFFFFF) or cie_delta == 0:
            return None
        end = offset + 4 + length
        cie = offset + 4 - cie_delta
        if cie < 0 or end > len(data):
            return None
        cie_length, cie_id = struct.unpack_from("<II", data, cie)
        cie_end = cie + 4 + cie_length
        if cie_id != 0 or cie_end > len(data):
            return None
        encoding = _parse_cie(data, cie + 8, cie_end)
        if encoding is None:
            return None
        start, consumed = _decode_eh_value(data, offset + 8, encoding, base)
        cursor = offset + 8 + consumed
        size, consumed = _decode_eh_value(data, cursor, encoding & 0x0F, base)
        if start is None or not size or size < 0:
            return None
        cursor += consumed
        augmentation_end = data.index(b"\x00", cie + 9, cie_end)
        augmentation = data[cie + 9 : augmentation_end]
        code_alignment, _ = _read_uleb128(data, augmentation_end + 1, cie_end)
        if augmentation.startswith(b"z"):
            skip, cursor = _read_uleb128(data, cursor, end)
            if skip is None:
                return None
            cursor += skip
        change = None
        # A signal frame ("S") describes the interrupted context, not code.
        if code_alignment and b"S" not in augmentation:
            change = _first_frame_change(data, cursor, end, code_alignment)
        return start, size, change
    except (IndexError, ValueError, struct.error):
        return None


class CodeView:
    """The loaded bytes, function starts and relocated pointers of one ELF file.

    Everything is read through the program headers, which survive a removed
    section table; section names are only the fallback for the unwind tables.
    """

    def __init__(self, parsed_obj, metadata: dict):
        self.parsed_obj = parsed_obj
        self.metadata = metadata
        self.arch = _ARCHITECTURES.get(parsed_obj.header.machine_type)
        if parsed_obj.header.identity_data != lief.ELF.Header.ELF_DATA.LSB:
            self.arch = None
        self.word_size = (
            8 if parsed_obj.header.identity_class == lief.ELF.Header.CLASS.ELF64 else 4
        )
        self.segments: list[tuple[int, bytes, bool]] = []
        for segment in parsed_obj.segments:
            if segment.type == lief.ELF.Segment.TYPE.LOAD:
                content = bytes(segment.content)
                if content:
                    executable = bool(int(segment.flags) & 1)
                    self.segments.append((int(segment.virtual_address), content, executable))
        self.code = [(base, data) for base, data, executable in self.segments if executable]
        # Sorted function starts with the FDE offset or table row behind each.
        self.starts: list[int] = []
        self._rows: dict[int, int] = {}
        self._frame_data: tuple[int, bytes] | None = None
        self._extra_starts: list[int] = []
        self._pointers: dict[int, int] | None = None
        self.pointer_notes: list[str] = []

    def find(self, address: int) -> tuple[int, bytes] | None:
        """``(base, bytes)`` of the loaded segment holding ``address``."""
        for base, data, _ in self.segments:
            if base <= address < base + len(data):
                return base, data
        return None

    def find_code(self, address: int) -> tuple[int, bytes] | None:
        for base, data in self.code:
            if base <= address < base + len(data):
                return base, data
        return None

    def instruction_ranges(self) -> list[tuple[int, bytes]]:
        """The executable sections, or the executable segments without any.

        One segment often holds the read-only data as well, and data read as
        instructions branches everywhere.
        """
        ranges = []
        for section in self.parsed_obj.sections:
            if int(section.flags) & SHF_EXECINSTR and section.size:
                address = int(section.virtual_address)
                if held := self.find_code(address):
                    offset = address - held[0]
                    ranges.append((address, held[1][offset : offset + int(section.size)]))
        return ranges or self.code

    @property
    def pointers(self) -> dict[int, int]:
        """``{slot: target}`` for every pointer the dynamic linker fills in."""
        if self._pointers is None:
            self._pointers, self.pointer_notes = relative_relocation_map(self.parsed_obj)
            for slot, target in defined_symbol_relocation_map(self.parsed_obj).items():
                self._pointers.setdefault(slot, target)
        return self._pointers

    # -------------------------------------------------------- function starts

    def _table_address(self, segment_type, section_name: str) -> tuple[int, int] | None:
        for segment in self.parsed_obj.segments:
            if segment.type == segment_type and segment.virtual_size:
                return int(segment.virtual_address), int(segment.virtual_size)
        section = self.parsed_obj.get_section(section_name)
        if section is None or isinstance(section, lief.lief_errors) or not section.size:
            return None
        return int(section.virtual_address), int(section.size)

    def load_starts(self) -> str | None:
        """Read the unwind table's function starts; a reason when it cannot."""
        loader = self._load_arm_starts if self.arch == ARM32 else self._load_frame_starts
        reason = loader()
        self.starts = sorted(self._rows)
        if reason is None and not self.starts:
            reason = "unreadable_unwind_table"
        return reason

    def _load_frame_starts(self) -> str | None:
        table = self._table_address(lief.ELF.Segment.TYPE.GNU_EH_FRAME, ELF_EH_FRAME_HDR)
        if table and (held := self.find(table[0])) and self._load_frame_index(table[0], *held):
            return None
        # No usable search table: the records themselves are walked in order.
        section = self.parsed_obj.get_section(ELF_EH_FRAME)
        if section is None or isinstance(section, lief.lief_errors) or not section.size:
            return "unreadable_unwind_table" if table else "no_unwind_table"
        held = self.find(int(section.virtual_address))
        if held is None:
            return "unreadable_unwind_table"
        base, data = held
        self._frame_data = held
        cursor = int(section.virtual_address) - base
        end = min(len(data), cursor + int(section.size))
        while cursor + 8 <= end and len(self._rows) < MAX_FUNCTION_ENTRIES:
            length, cie_delta = struct.unpack_from("<II", data, cursor)
            if length in (0, 0xFFFFFFFF):
                break
            if cie_delta and (record := _read_fde(data, base, cursor)):
                self._rows[record[0]] = cursor
            cursor += 4 + length
        return None

    def _load_frame_index(self, address: int, base: int, data: bytes) -> bool:
        """Read ``.eh_frame_hdr``: sorted ``(start, FDE address)`` pairs."""
        offset = address - base
        if offset + 12 > len(data) or data[offset] != 1:
            return False
        frame_encoding, count_encoding, row_encoding = data[offset + 1 : offset + 4]
        if row_encoding != DW_EH_PE_DATAREL | DW_EH_PE_SDATA4 or count_encoding != DW_EH_PE_UDATA4:
            return False
        frame_address, consumed = _decode_eh_value(data, offset + 4, frame_encoding, base)
        if not frame_address or consumed != 4:
            return False
        self._frame_data = self.find(frame_address)
        if self._frame_data is None:
            return False
        count = min(
            struct.unpack_from("<I", data, offset + 8)[0],
            (len(data) - offset - 12) // 8,
            MAX_FUNCTION_ENTRIES,
        )
        # The record offset is kept relative to the segment that holds it.
        delta = address - self._frame_data[0]
        rows = struct.iter_unpack("<ii", data[offset + 12 : offset + 12 + 8 * count])
        self._rows = {address + start: delta + record for start, record in rows}
        return bool(self._rows)

    def _load_arm_starts(self) -> str | None:
        table = self._table_address(lief.ELF.Segment.TYPE.ARM_EXIDX, ELF_ARM_EXIDX)
        if table is None:
            return "no_unwind_table"
        held = self.find(table[0])
        if held is None:
            return "unreadable_unwind_table"
        self._frame_data = held
        base, data = held
        offset = table[0] - base
        count = min(table[1], len(data) - offset) // 8
        for row in range(offset, offset + 8 * min(count, MAX_FUNCTION_ENTRIES), 8):
            word = struct.unpack_from("<I", data, row)[0]
            start = (base + row + _decode_prel31(word)) & ~1
            if self.find_code(start):
                self._rows[start] = row
        return None

    def add_known_starts(self) -> None:
        """32-bit Arm: starts the folded table lost but other records name.

        A Thumb function pointer keeps its low bit in the relocated word, and
        a function symbol keeps its type.
        """
        known = {target & ~1 for target in self.pointers.values() if target & 1}
        known.update(self.symbol_sizes())
        self._extra_starts = sorted(
            start for start in known if start not in self._rows and self.find_code(start)
        )
        self.starts = sorted({*self._rows, *self._extra_starts})

    def symbol_sizes(self, functions_only: bool = True) -> dict[int, int]:
        """Defined code symbols as ``{address: st_size}``, mapping symbols left out."""
        sizes: dict[int, int] = {}
        mask = ~1 if self.arch == ARM32 else -1
        for bucket in ("symtab_symbols", "dynamic_symbols"):
            for symbol in self.metadata.get(bucket) or []:
                if symbol.get("is_imported") or str(symbol.get("name") or "").startswith("$"):
                    continue
                if functions_only and not symbol.get("is_function"):
                    continue
                with contextlib.suppress(TypeError, ValueError):
                    address = int(symbol.get("value") or "0", 16) & mask
                    if address:
                        sizes[address] = max(sizes.get(address, 0), int(symbol.get("size") or 0))
        return sizes

    def entry_returns(self, start: int) -> bool:
        """Whether the bytes at ``start`` are a recognised returning sequence."""
        held = self.find_code(start)
        return (
            held is not None and _ENTRY_DECODERS[self.arch](held[1], start - held[0]) is not None
        )

    # ------------------------------------------------------- function extents

    def next_start(self, address: int) -> int | None:
        index = bisect.bisect_right(self.starts, address)
        return self.starts[index] if index < len(self.starts) else None

    def extent(self, start: int) -> tuple[int, bool, int | None] | None:
        """``(size, exact, first_frame_change)`` of the function at ``start``.

        For 32-bit Arm the size is the distance to the next known start, and
        the third item is 0 when the unwind record saves registers.
        """
        if self._frame_data is None:
            return None
        base, data = self._frame_data
        if self.arch != ARM32:
            record = _read_fde(data, base, self._rows[start]) if start in self._rows else None
            if record is None or record[0] != start:
                return None
            return record[1], True, record[2]
        held = self.find_code(start)
        if held is None:
            return None
        end = self.next_start(start) or held[0] + len(held[1])
        return end - start, False, 0 if self._arm_saves_registers(start) else None

    def _arm_saves_registers(self, start: int) -> bool:
        """Whether the EHABI row covering ``start`` unwinds a real frame.

        The first unwinding instruction is enough: 0xb0 is "finish", which is
        all a leaf that never touches the stack has.
        """
        row = self._rows.get(start)
        if row is None:
            index = bisect.bisect_right(self._row_starts(), start) - 1
            if index < 0:
                return False
            row = self._rows[self._row_starts()[index]]
        base, data = self._frame_data or (0, b"")
        word = struct.unpack_from("<I", data, row + 4)[0]
        if word == 1:  # EXIDX_CANTUNWIND
            return False
        if word >> 31:  # the short form, inline
            return word >> 24 == 0x80 and (word >> 16) & 0xFF != 0xB0
        address = base + row + 4 + _decode_prel31(word)
        held = self.find(address)
        if held is None or address - held[0] + 8 > len(held[1]):
            return False
        first, second = struct.unpack_from("<2I", held[1], address - held[0])
        if first >> 31:
            shift = 16 if (first >> 24) & 0xF == 0 else 8
            return (first >> shift) & 0xFF != 0xB0
        return (second >> 16) & 0xFF != 0xB0

    def _row_starts(self) -> list[int]:
        if not hasattr(self, "_sorted_rows"):
            self._sorted_rows = sorted(self._rows)
        return self._sorted_rows


# ------------------------------------------------------------------ detector


def _branch_targets(view: CodeView, ranges: list[tuple[int, int]]) -> set[int]:
    """The indices of ``ranges`` that a direct branch from outside enters.

    Short x86 jumps are not followed: a one-byte displacement cannot be told
    from data without decoding the whole file, and it reaches only 127 bytes.
    """
    order = sorted(range(len(ranges)), key=lambda item: ranges[item][0])
    lows = [ranges[item][0] for item in order]
    lowest, highest = lows[0], max(high for _, high in ranges)
    scan = _arm64_branches if view.arch == ARM64 else _x86_64_branches
    entered: set[int] = set()
    for base, data in view.instruction_ranges():
        for source, target in scan(base, data, lowest, highest):
            position = order[bisect.bisect_right(lows, target) - 1]
            low, high = ranges[position]
            if target < high and not low <= source < high:
                entered.add(position)
    return entered


def _arm64_branches(base: int, data: bytes, lowest: int, highest: int) -> list[tuple[int, int]]:
    """``(source, target)`` of the direct branches into ``[lowest, highest)``."""
    words = struct.unpack_from(f"<{len(data) // 4}I", data)
    # In units of instructions relative to the segment, to keep this loop, which
    # sees every word of the file, short.
    low, high = (lowest - base) // 4, (highest - base + 3) // 4
    found = [
        (index, target)
        for index, word in enumerate(words)
        if word & 0x7C000000 == 0x14000000  # b / bl
        and low <= (target := index + ((word & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) < high
    ]
    # Conditional branches reach 1 MiB, tbz and tbnz 32 KiB.
    near = range(max(0, low - 0x40000), min(len(words), high + 0x40000))
    for index in near:
        word = words[index]
        if word & 0xFF000000 == 0x54000000 or word & 0x7E000000 == 0x34000000:
            target = index + ((word >> 5 & 0x7FFFF) ^ 0x40000) - 0x40000
        elif word & 0x7E000000 == 0x36000000:
            target = index + ((word >> 5 & 0x3FFF) ^ 0x2000) - 0x2000
        else:
            continue
        if low <= target < high:
            found.append((index, target))
    return [(base + 4 * source, base + 4 * target) for source, target in found]


def _x86_64_branches(base: int, data: bytes, lowest: int, highest: int) -> list[tuple[int, int]]:
    found = []
    for match in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", data):
        end = match.end() + 4
        if end <= len(data):
            target = base + end + int.from_bytes(data[end - 4 : end], "little", signed=True)
            if lowest <= target < highest:
                found.append((base + match.start(), target))
    return found


def _reject_second_entries(
    view: CodeView, candidates: list[dict]
) -> tuple[list[dict], dict[str, int]]:
    """The candidates whose remaining code nothing else enters.

    ``frame_never_built`` records need no such proof. The second item is the
    number dropped per reason.
    """
    excluded: dict[str, int] = {}
    open_records = [item for item in candidates if item["evidence"] == "unreachable_body"]
    if not open_records:
        return candidates, excluded
    rejected: set[int] = set()
    entries = set(view.starts)
    symbols = view.symbol_sizes(functions_only=False)
    entries.update(symbols)
    entries.update(view.pointers.values())
    ordered = sorted(entries)
    ranges = [
        (item["start"] + item["length"], item["start"] + item["size"]) for item in open_records
    ]
    entered = _branch_targets(view, ranges)
    for index, (item, (low, high)) in enumerate(zip(open_records, ranges, strict=True)):
        position = bisect.bisect_left(ordered, low)
        reason = None
        if position < len(ordered) and ordered[position] < high:
            reason = "second_entry_point"
        elif 0 < symbols.get(item["start"], 0) < item["size"]:
            # The symbol table sizes the function below the FDE, so the FDE
            # covers more than this one function.
            reason = "symbol_smaller_than_extent"
        elif index in entered:
            reason = "entered_by_branch"
        if reason:
            excluded[reason] = excluded.get(reason, 0) + 1
            rejected.add(item["start"])
    return [item for item in candidates if item["start"] not in rejected], excluded


def find_stubbed_functions(view: CodeView) -> tuple[list[dict], dict]:
    """Every stubbed function of ``view`` and the metadata block's counters."""
    if view.arch is None:
        return [], {"assessed": False, "reason": "architecture_not_supported"}
    if not view.code:
        return [], {"assessed": False, "reason": "no_loaded_code"}
    if reason := view.load_starts():
        return [], {"assessed": False, "reason": reason}
    block: dict = {"assessed": True}
    if view.arch == ARM32:
        view.add_known_starts()
        block["assessed"] = "partial"
        block["reason"] = "arm32_unwind_table_has_no_extents"
    decode = _ENTRY_DECODERS[view.arch]
    candidates: list[dict] = []
    checked = without_evidence = erased = 0
    base, data = view.code[0]
    for start in view.starts:
        if not base <= start < base + len(data):
            held = view.find_code(start)
            if held is None:
                continue
            base, data = held
        checked += 1
        decoded = decode(data, start - base)
        if decoded is None:
            continue
        length, value = decoded
        extent = view.extent(start)
        if extent is None:
            without_evidence += 1
            continue
        size, exact, change = extent
        if size - length < MIN_REMAINING_BYTES or start - base + size > len(data):
            continue
        remaining = data[start - base + length : start - base + size]
        # The frame is not built when nothing but the return sequence, or
        # padding after it, stands before the point where the table has one.
        frame = change is not None and (
            view.arch == ARM32
            or change <= length
            or not _code_bytes(view.arch, remaining[: change - length])
        )
        if view.arch == ARM32 and not frame:
            # Most of these are ordinary leaf functions followed by others in
            # one folded row, and nothing here can tell a patched one apart.
            without_evidence += 1
            continue
        is_code = _code_bytes(view.arch, remaining) >= MIN_REMAINING_BYTES
        if not is_code and not frame:
            erased += 1
            continue
        candidates.append(
            {
                "start": start,
                "length": length,
                "size": size,
                "exact": exact,
                "value": value,
                "evidence": "frame_never_built" if frame else "unreachable_body",
                "erased": not is_code,
            }
        )
    candidates, excluded = _reject_second_entries(view, candidates)
    if erased:
        excluded["only_padding_follows"] = erased
    block["functions_checked"] = checked
    block["count"] = len(candidates)
    if excluded:
        block["excluded"] = dict(sorted(excluded.items()))
    if without_evidence:
        block["entries_not_assessed"] = without_evidence
    return candidates, block


def _names(metadata: dict, addresses: set[int], mask: int) -> dict[int, str]:
    names: dict[int, str] = {}
    for bucket in ("symtab_symbols", "dynamic_symbols", "functions", "discovered_functions"):
        for entry in metadata.get(bucket) or []:
            if len(names) == len(addresses):
                return names
            if not entry.get("name") or str(entry["name"]).startswith("$"):
                continue
            with contextlib.suppress(TypeError, ValueError):
                address = int(entry.get("address") or entry.get("value") or "0", 16) & mask
                if address in addresses:
                    names.setdefault(address, entry["name"])
    return names


def attach_stub_facts(metadata: dict, parsed_obj) -> None:
    """Record ``stubbed_functions`` and, where it applies, ``tls_certificate_check``.

    Runs after function discovery, so that the records can carry the names
    the other buckets use. A file that cannot be read leaves a block that
    says so.
    """
    from blint.lib.tls_verify_state import tls_certificate_check

    try:
        view = CodeView(parsed_obj, metadata)
        stubs, block = find_stubbed_functions(view)
        listed = stubs[:MAX_STUB_RECORDS]
        mask = ~1 if view.arch == ARM32 else -1
        names = _names(metadata, {item["start"] for item in listed}, mask) if listed else {}
        if stubs:
            block["functions"] = [
                {
                    "name": names.get(item["start"], f"sub_{item['start']:x}"),
                    "address": hex(item["start"]),
                    "extent_size": item["size"],
                    "extent_exact": item["exact"],
                    "entry_size": item["length"],
                    "returned_constant": item["value"],
                    "evidence": item["evidence"],
                    **({"body_erased": True} if item["erased"] else {}),
                }
                for item in listed
            ]
            block["truncated"] = len(stubs) > len(listed)
        metadata["stubbed_functions"] = block
        if tls := tls_certificate_check(view, stubs, block):
            metadata["tls_certificate_check"] = tls
    except Exception as e:  # pylint: disable=broad-except
        # Damaged headers can fail in any reader above. The parse goes on, and
        # the block names the failure so that it never reads as a clean result.
        LOG.debug(f"Stub detection failed for {metadata.get('name')}: {type(e).__name__}: {e}")
        metadata.setdefault("stubbed_functions", {"assessed": False, "reason": "unreadable_file"})

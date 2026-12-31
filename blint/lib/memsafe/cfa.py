"""The call-frame information of an ELF binary, run per instruction.

Every FDE carries a program of ``DW_CFA_*`` operations that describes,
for the instructions of one function, where the canonical frame address
sits and which registers the frame saved where. This module reads the
``.eh_frame`` and ``.debug_frame`` sections raw, walks their CIE and FDE
records, and runs each FDE's program up to every instruction address it
covers, so a caller asks for the CFA rule and the saved-register slots
of one address and gets exactly the rows the program names.

The ARM32 ``.ARM.exidx`` index stores a different program per function:
a compact bytecode for the whole function with no addresses in it,
whose ops describe how an unwinder restores the frame from the
function body's stack pointer back to the caller's. Running it names
the registers the frame saved, where, and how many bytes the frame
holds, as whole-function facts. Slots the program counts from a
register's value are reported against that register, and the caller
resolves it.

A program this module cannot run (an unknown opcode, a pointer encoding
that needs a base address this reader does not have, a personality form
without opcodes, a program past the size caps) keeps the rows read so
far and records where they stop; nothing past that point is reported as
a fact.
"""

from __future__ import annotations

import bisect
import contextlib
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from blint.lib.debuginfo.sections import decompress_section

# ELF section flags and compression header types.
_SHF_COMPRESSED = 0x800

# DWARF CFI opcodes, from the DWARF 5 specification, section 6.4.2.
DW_CFA_nop = 0x00
DW_CFA_set_loc = 0x01
DW_CFA_advance_loc1 = 0x02
DW_CFA_advance_loc2 = 0x03
DW_CFA_advance_loc4 = 0x04
DW_CFA_offset_extended = 0x05
DW_CFA_restore_extended = 0x06
DW_CFA_undefined = 0x07
DW_CFA_same_value = 0x08
DW_CFA_register = 0x09
DW_CFA_remember_state = 0x0A
DW_CFA_restore_state = 0x0B
DW_CFA_def_cfa = 0x0C
DW_CFA_def_cfa_register = 0x0D
DW_CFA_def_cfa_offset = 0x0E
DW_CFA_def_cfa_expression = 0x0F
DW_CFA_expression = 0x10
DW_CFA_offset_extended_sf = 0x11
DW_CFA_def_cfa_sf = 0x12
DW_CFA_def_cfa_offset_sf = 0x13
DW_CFA_val_offset = 0x14
DW_CFA_val_offset_sf = 0x15
DW_CFA_val_expression = 0x16
# The vendor opcode 0x2d is DW_CFA_AARCH64_negate_ra_state on AArch64
# and DW_CFA_GNU_window_save on SPARC; only the first is modelled.
DW_CFA_AARCH64_negate_ra_state = 0x2D
DW_CFA_GNU_args_size = 0x2E

# DW_EH_PE value formats (the low nibble) and applications (bits 4-6).
DW_EH_PE_absptr = 0x00
DW_EH_PE_uleb128 = 0x01
DW_EH_PE_udata2 = 0x02
DW_EH_PE_udata4 = 0x03
DW_EH_PE_udata8 = 0x04
DW_EH_PE_sleb128 = 0x09
DW_EH_PE_sdata2 = 0x0A
DW_EH_PE_sdata4 = 0x0B
DW_EH_PE_sdata8 = 0x0C
DW_EH_PE_pcrel = 0x10
DW_EH_PE_textrel = 0x20
DW_EH_PE_datarel = 0x30
DW_EH_PE_funcrel = 0x40
DW_EH_PE_aligned = 0x50
DW_EH_PE_indirect = 0x80
DW_EH_PE_omit = 0xFF

# The size caps of one FDE's run. A program past any of them keeps the
# rows before the cap and states nothing from there on.
MAX_ROWS = 4096
MAX_REGISTERS = 256
MAX_REMEMBER_DEPTH = 64

# The first word of a .ARM.exidx row and the values of its second word.
_EXIDX_COMPACT = 0x80000000
_EXIDX_CANTUNWIND = 0x00000001


class CfiError(Exception):
    """One record or program this module cannot read."""


@dataclass(frozen=True)
class CfaRule:
    """Where the canonical frame address sits at one instruction.

    ``register`` is a DWARF register number and ``offset`` the signed
    addend: the CFA is that register's value plus the offset. An
    expression-formed rule sets ``expression`` instead; the CFA is real
    but this engine cannot compute it. A rule with no register and no
    expression is one the program has not defined.
    """

    register: int | None = None
    offset: int = 0
    expression: bool = False


@dataclass(frozen=True)
class CfaRow:
    """The frame state one FDE program names from this address on.

    ``saved`` maps a DWARF register number to its slot's signed offset
    from the CFA. A register absent from the map has no CFA slot in
    this row: the program never saved it, restored it, or gave it a
    rule that is not a stack slot at a CFA offset. ``unknown`` names
    the registers of that last kind (a register, expression or value
    rule): their caller value is recoverable, but not from a slot this
    row can place. ``ra`` is the return address's slot, negative when
    the program saved it on the stack; None when it has no CFA slot.
    """

    address: int
    cfa: CfaRule
    saved: dict[int, int] = field(default_factory=dict)
    ra: int | None = None
    unknown: frozenset[int] = frozenset()


@dataclass(frozen=True)
class EncodedPointer:
    """A DW_EH_PE pointer as its record stores it.

    ``raw`` is the number in the field, ``encoding`` says how to read it and
    ``field_address`` is where the field sits, which a pc-relative one counts
    from. :func:`resolve_eh_pointer` turns it into an address.
    """

    raw: int
    encoding: int
    field_address: int


@dataclass(frozen=True)
class Fde:
    """One frame description entry and the program it carries.

    ``machine`` is the ELF machine name of the binary the FDE came
    from, which decides what the vendor opcodes mean.
    """

    start: int
    end: int  # exclusive
    source: str  # "eh_frame" or "debug_frame"
    cie_version: int
    code_alignment: int
    data_alignment: int
    ra_column: int
    address_size: int
    initial_instructions: bytes
    instructions: bytes
    machine: str = ""
    # Precomputed rows for a format whose unwind table is not a CFA
    # program (Windows x64 UNWIND_INFO): when present the program is not
    # run and these rows are the FDE's facts.
    rows: tuple[CfaRow, ...] = ()
    rows_end: int | None = None
    # The language-specific data area the entry names, unresolved. None when
    # it names none.
    lsda: EncodedPointer | None = None


@dataclass(frozen=True)
class ExidxFacts:
    """What one .ARM.exidx entry states about a whole function.

    ``saved`` maps a DWARF register number to its slot's offset from the
    entry stack pointer. ``saved_from_register`` maps one to a base
    register and an offset from that register's value in the body, for
    the programs that start with ``vsp = rN``. The two maps never share
    a register. ``frame_bytes`` is how far below the entry stack
    pointer the body's stack pointer sits, None when the program counts
    from a register instead.
    """

    start: int
    saved: dict[int, int] = field(default_factory=dict)
    saved_from_register: dict[int, tuple[int, int]] = field(default_factory=dict)
    frame_bytes: int | None = None


def read_uleb(data: bytes, pos: int, end: int | None = None) -> tuple[int, int]:
    """An unsigned LEB128 value and the position past it."""
    limit = len(data) if end is None else end
    result = 0
    shift = 0
    while True:
        if pos >= limit:
            raise CfiError("truncated uleb128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise CfiError("uleb128 too long")


def read_sleb(data: bytes, pos: int, end: int | None = None) -> tuple[int, int]:
    """A signed LEB128 value and the position past it."""
    limit = len(data) if end is None else end
    result = 0
    shift = 0
    while True:
        if pos >= limit:
            raise CfiError("truncated sleb128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
        if shift > 63:
            raise CfiError("sleb128 too long")
    if byte & 0x40:
        result -= 1 << shift
    return result, pos


def _read_length(data: bytes, pos: int, byteorder: str = "little") -> tuple[int, int, bool]:
    """A DWARF initial length: the value, the position past it, 64-bit or not.

    A leading ``0xffffffff`` switches to the 64-bit format, where the
    length itself is eight bytes wide. The values between it and
    ``0xfffffff0`` are reserved and raise.
    """
    if pos + 4 > len(data):
        raise CfiError("truncated record length")
    first = int.from_bytes(data[pos : pos + 4], byteorder)
    if first == 0xFFFFFFFF:
        if pos + 12 > len(data):
            raise CfiError("truncated 64-bit record length")
        return int.from_bytes(data[pos + 4 : pos + 12], byteorder), pos + 12, True
    if first >= 0xFFFFFFF0:
        raise CfiError(f"reserved record length {first:#x}")
    return first, pos + 4, False


class _Cursor:
    """A bounds-checked byte reader over one CFI record or program.

    Every read checks the record's own end, so a field that runs past
    it raises rather than reading the next record's bytes.
    """

    def __init__(self, data: bytes, pos: int, end: int | None = None, byteorder: str = "little") -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else min(end, len(data))
        self.byteorder = byteorder

    def take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > self.end:
            raise CfiError("record runs past its end")
        piece = self.data[self.pos : self.pos + count]
        self.pos += count
        return piece

    def uint(self, count: int) -> int:
        return int.from_bytes(self.take(count), self.byteorder)

    def sint(self, count: int) -> int:
        return int.from_bytes(self.take(count), self.byteorder, signed=True)

    def uleb(self) -> int:
        value, self.pos = read_uleb(self.data, self.pos, self.end)
        return value

    def sleb(self) -> int:
        value, self.pos = read_sleb(self.data, self.pos, self.end)
        return value


def _read_format(cursor: _Cursor, value_format: int, address_size: int | None) -> int:
    """One value in a DW_EH_PE format, the low nibble of an encoding.

    ``absptr`` is the target's address width, which the caller passes
    in; without it the value's width is unknown and the read raises.
    """
    if value_format == DW_EH_PE_absptr:
        if not address_size:
            raise CfiError("address width unknown")
        return cursor.uint(address_size)
    if value_format == DW_EH_PE_uleb128:
        return cursor.uleb()
    if value_format == DW_EH_PE_udata2:
        return cursor.uint(2)
    if value_format == DW_EH_PE_udata4:
        return cursor.uint(4)
    if value_format == DW_EH_PE_udata8:
        return cursor.uint(8)
    if value_format == DW_EH_PE_sleb128:
        return cursor.sleb()
    if value_format == DW_EH_PE_sdata2:
        return cursor.sint(2)
    if value_format == DW_EH_PE_sdata4:
        return cursor.sint(4)
    if value_format == DW_EH_PE_sdata8:
        return cursor.sint(8)
    raise CfiError(f"unknown value format {value_format:#x}")


def _address_mask(address_size: int | None) -> int:
    return (1 << (8 * (address_size or 8))) - 1


def _decode_eh_pointer(
    cursor: _Cursor,
    encoding: int,
    section_base: int,
    address_size: int | None,
    consume_only: bool = False,
) -> int:
    """One encoded pointer of an .eh_frame record.

    An absolute value stands as read, and a pc-relative one counts from
    the absolute address of the field itself. The text-, data- and
    function-relative applications count from base addresses this
    reader does not have, and an indirect pointer names a word in
    memory; both raise, and the record they sit in gives no facts.
    ``DW_EH_PE_aligned`` pads the cursor to the address width before
    reading one address-wide value. ``consume_only`` reads past the
    bytes the encoding names without computing the pointer, for the
    personality field, whose value never enters the frame facts.
    """
    if encoding == DW_EH_PE_omit:
        raise CfiError("omitted encoding")
    if encoding & 0x7F == DW_EH_PE_aligned:
        if not address_size:
            raise CfiError("address width unknown")
        cursor.take((-(section_base + cursor.pos)) % address_size)
        value = cursor.uint(address_size)
        if consume_only:
            return 0
        if encoding & DW_EH_PE_indirect:
            raise CfiError("indirect encoding")
        return value
    field_address = section_base + cursor.pos
    value = _read_format(cursor, encoding & 0x0F, address_size)
    if consume_only:
        return 0
    if encoding & DW_EH_PE_indirect:
        raise CfiError("indirect encoding")
    application = encoding & 0x70
    if application == DW_EH_PE_pcrel:
        value += field_address
    elif application != DW_EH_PE_absptr:
        raise CfiError(f"encoding {encoding:#x} needs a base address")
    return value & _address_mask(address_size)


def resolve_eh_pointer(
    pointer: EncodedPointer,
    address_size: int | None,
    read_word: Callable[[int], int | None],
    bases: Mapping[int, int] | None = None,
) -> int | None:
    """The address an encoded pointer names, None for a null pointer.

    A stored zero is null under every application, as the unwinder reads it.
    ``bases`` maps the text-, data- and function-relative applications to
    their base addresses, and ``read_word`` gives the address-wide word an
    indirect pointer goes through. A base or word that is not there raises
    ``CfiError``.
    """
    value = pointer.raw
    if not value:
        return None
    application = pointer.encoding & 0x70
    if application == DW_EH_PE_pcrel:
        value += pointer.field_address
    elif application not in (DW_EH_PE_absptr, DW_EH_PE_aligned):
        base = (bases or {}).get(application)
        if base is None:
            raise CfiError(f"encoding {pointer.encoding:#x} needs a base address")
        value += base
    value &= _address_mask(address_size)
    if pointer.encoding & DW_EH_PE_indirect:
        word = read_word(value)
        if word is None:
            raise CfiError("indirect pointer cannot be read")
        return word or None
    return value


def read_encoded_pointer(
    cursor: _Cursor, encoding: int, section_base: int, address_size: int | None
) -> EncodedPointer:
    """Read one pointer without computing the address it names."""
    if encoding & 0x7F == DW_EH_PE_aligned:
        if not address_size:
            raise CfiError("address width unknown")
        cursor.take((-(section_base + cursor.pos)) % address_size)
        return EncodedPointer(cursor.uint(address_size), encoding, section_base + cursor.pos)
    field_address = section_base + cursor.pos
    return EncodedPointer(
        _read_format(cursor, encoding & 0x0F, address_size), encoding, field_address
    )


@dataclass(frozen=True)
class _Cie:
    version: int
    code_alignment: int
    data_alignment: int
    ra_column: int
    fde_encoding: int
    address_size: int | None
    augmented: bool
    initial_instructions: bytes
    lsda_encoding: int = DW_EH_PE_omit


def _parse_cie(
    data: bytes,
    start: int,
    end: int,
    source: str,
    address_size: int | None,
    byteorder: str,
) -> _Cie:
    """One CIE: its facts and its initial instructions.

    The augmentation data of a ``z`` CIE carries one field per letter
    after the ``z``, in the order the letters name them: the
    personality of a ``P`` is an encoding byte plus its pointer, the
    LSDA of an ``L`` and the FDE encoding of an ``R`` are single
    encoding bytes, and ``S``, ``B`` and ``G`` carry no data. Past a
    letter this reader does not know, the data length still bounds the
    fields, so the CIE stands unless an ``R`` follows the unknown
    letter. A CIE without an ``R`` writes its FDE pointers absolute.
    """
    cursor = _Cursor(data, start, end, byteorder)
    version = cursor.uint(1)
    if version not in ((1, 3) if source == "eh_frame" else (1, 3, 4)):
        raise CfiError(f"CIE version {version}")
    terminator = data.find(b"\x00", cursor.pos, end)
    if terminator < 0:
        raise CfiError("unterminated augmentation")
    augmentation = data[cursor.pos : terminator].decode("ascii", errors="replace")
    cursor.pos = terminator + 1
    if version >= 4:
        address_size = cursor.uint(1)
        if address_size not in (2, 4, 8):
            raise CfiError(f"address size {address_size}")
        if cursor.uint(1):
            raise CfiError("segmented addresses")
    code_alignment = cursor.uleb()
    data_alignment = cursor.sleb()
    # Version 1 stores the return address column as one unsigned byte.
    ra_column = cursor.uint(1) if version == 1 else cursor.uleb()
    fde_encoding = DW_EH_PE_absptr
    lsda_encoding = DW_EH_PE_omit
    augmented = augmentation.startswith("z")
    if augmented:
        aug_length = cursor.uleb()
        aug_end = cursor.pos + aug_length
        if aug_end > end:
            raise CfiError("augmentation data runs past the CIE")
        data_cursor = _Cursor(data, cursor.pos, aug_end, byteorder)
        for index, letter in enumerate(augmentation[1:], start=1):
            if letter == "L":
                lsda_encoding = data_cursor.uint(1)
            elif letter == "P":
                encoding = data_cursor.uint(1)
                _decode_eh_pointer(data_cursor, encoding, 0, address_size, consume_only=True)
            elif letter == "R":
                fde_encoding = data_cursor.uint(1)
            elif letter in "SBG":
                continue
            else:
                if "R" in augmentation[index:]:
                    raise CfiError(f"augmentation {augmentation!r}")
                break
        cursor.pos = aug_end
    elif augmentation:
        raise CfiError(f"augmentation {augmentation!r}")
    return _Cie(
        version=version,
        code_alignment=code_alignment,
        data_alignment=data_alignment,
        ra_column=ra_column,
        fde_encoding=fde_encoding,
        address_size=address_size,
        augmented=augmented,
        initial_instructions=data[cursor.pos : end],
        lsda_encoding=lsda_encoding,
    )


def _parse_fde(
    data: bytes,
    start: int,
    end: int,
    cie: _Cie,
    section_base: int,
    source: str,
    machine: str,
    byteorder: str,
) -> Fde:
    """One FDE: its range and program, with its CIE's facts attached.

    ``.debug_frame`` stores the range as two address-wide values.
    ``.eh_frame`` encodes the start as the CIE's FDE encoding says and
    the length in the same value format, without its application: the
    length is a size, never a pointer.
    """
    cursor = _Cursor(data, start, end, byteorder)
    if source == "debug_frame":
        if not cie.address_size:
            raise CfiError("address width unknown")
        pc_begin = cursor.uint(cie.address_size)
        pc_range = cursor.uint(cie.address_size)
    else:
        pc_begin = _decode_eh_pointer(cursor, cie.fde_encoding, section_base, cie.address_size)
        pc_range = _read_format(cursor, cie.fde_encoding & 0x0F, cie.address_size)
        if pc_range < 0:
            raise CfiError("negative FDE range")
    lsda = None
    if cie.augmented:
        length = cursor.uleb()
        fields = _Cursor(data, cursor.pos, min(cursor.pos + length, end), byteorder)
        cursor.take(length)
        if length and cie.lsda_encoding != DW_EH_PE_omit:
            # A pointer that cannot be read costs the entry its exception
            # table and none of its frame facts.
            with contextlib.suppress(CfiError):
                found = read_encoded_pointer(
                    fields, cie.lsda_encoding, section_base, cie.address_size
                )
                lsda = found if found.raw else None
    return Fde(
        start=pc_begin,
        end=pc_begin + pc_range,
        source=source,
        cie_version=cie.version,
        code_alignment=cie.code_alignment,
        data_alignment=cie.data_alignment,
        ra_column=cie.ra_column,
        address_size=cie.address_size or 0,
        initial_instructions=cie.initial_instructions,
        instructions=data[cursor.pos : end],
        machine=machine,
        lsda=lsda,
    )


def _parse_cfi_section(
    data: bytes,
    section_base: int,
    source: str,
    address_size: int | None = None,
    machine: str = "",
    byteorder: str = "little",
) -> list[Fde]:
    """Every FDE of one CFI section, in record order.

    ``address_size`` is the ELF class's address width; the records that
    store an address in it (an absolute or aligned FDE pointer, and
    every ``.debug_frame`` CIE older than version 4) are skipped when it
    is not given. Records whose CIE or augmentation this module cannot
    read are skipped whole; the other functions of the section still
    come out. The CIE pointer of an ``.eh_frame`` FDE is the distance
    back from the pointer field to the CIE, and of a ``.debug_frame``
    FDE the CIE's offset in the section; no CIE at that position means
    no facts for the FDE. A length that cannot be read, or a record
    that runs past the section, ends the walk with the records before
    it.
    """
    records: list[tuple[int, int, int, bool]] = []
    pos = 0
    while pos < len(data):
        try:
            length, after_length, is_64bit = _read_length(data, pos, byteorder)
        except CfiError:
            break
        if length == 0:
            if source == "eh_frame":
                break
            pos = after_length
            continue
        record_end = after_length + length
        if record_end > len(data):
            break
        records.append((pos, after_length, record_end, is_64bit))
        pos = record_end

    by_position = {record[0]: record for record in records}
    cies: dict[int, _Cie | None] = {}

    def cie_at(position: int) -> _Cie | None:
        if position not in cies:
            cies[position] = None
            record = by_position.get(position)
            if record is not None:
                _pos, after_length, record_end, is_64bit = record
                id_size = 8 if is_64bit and source == "debug_frame" else 4
                try:
                    cie_id = int.from_bytes(data[after_length : after_length + id_size], byteorder)
                    if cie_id == _cie_marker(source, id_size):
                        cies[position] = _parse_cie(
                            data, after_length + id_size, record_end, source, address_size, byteorder
                        )
                except CfiError:
                    pass
        return cies[position]

    fdes: list[Fde] = []
    for pos, after_length, record_end, is_64bit in records:
        # The .eh_frame CIE pointer is four bytes wide even in a 64-bit
        # length record; .debug_frame's widens with the record format.
        id_size = 8 if is_64bit and source == "debug_frame" else 4
        if after_length + id_size > record_end:
            continue
        cie_id = int.from_bytes(data[after_length : after_length + id_size], byteorder)
        if cie_id == _cie_marker(source, id_size):
            continue
        cie_position = after_length - cie_id if source == "eh_frame" else cie_id
        cie = cie_at(cie_position)
        if cie is None:
            continue
        try:
            fdes.append(
                _parse_fde(
                    data, after_length + id_size, record_end, cie, section_base, source, machine, byteorder
                )
            )
        except CfiError:
            continue
    return fdes


def _cie_marker(source: str, id_size: int) -> int:
    """The CIE id value that marks a CIE: zero in .eh_frame, all ones in .debug_frame."""
    if source == "eh_frame":
        return 0
    return (1 << (8 * id_size)) - 1


# -- running a DWARF program -------------------------------------------------


@dataclass
class _FrameState:
    """The running state of one CFA program."""

    cfa: CfaRule
    saved: dict[int, int]
    unknown: set[int]

    def copy(self) -> _FrameState:
        return _FrameState(self.cfa, dict(self.saved), set(self.unknown))

    def load(self, other: _FrameState) -> None:
        self.cfa = other.cfa
        self.saved = dict(other.saved)
        self.unknown = set(other.unknown)

    def set_saved(self, reg: int, offset: int) -> None:
        self.unknown.discard(reg)
        self.saved[reg] = offset
        self._check_size()

    def set_unknown(self, reg: int) -> None:
        self.saved.pop(reg, None)
        self.unknown.add(reg)
        self._check_size()

    def set_unsaved(self, reg: int) -> None:
        self.saved.pop(reg, None)
        self.unknown.discard(reg)

    def restore(self, reg: int, initial: _FrameState) -> None:
        """The register's rule back to the one the CIE's instructions set."""
        if reg in initial.saved:
            self.set_saved(reg, initial.saved[reg])
        elif reg in initial.unknown:
            self.set_unknown(reg)
        else:
            self.set_unsaved(reg)

    def _check_size(self) -> None:
        if len(self.saved) + len(self.unknown) > MAX_REGISTERS:
            raise CfiError("too many registers")

    def row(self, address: int, ra_column: int) -> CfaRow:
        return CfaRow(
            address=address,
            cfa=self.cfa,
            saved=dict(self.saved),
            ra=self.saved.get(ra_column),
            unknown=frozenset(self.unknown),
        )


def _execute(ops: bytes, state: _FrameState, fde: Fde, initial: _FrameState | None) -> Iterator[int]:
    """Apply one program to ``state``, yielding at every advance.

    Each yield hands the caller the address delta of one advance_loc,
    with ``state`` holding the rules that stand before the advance.
    ``initial`` is the CIE's state, which a restore returns a register
    to; it is None while the CIE's own instructions run, where an
    advance or a restore has no meaning and raises. An opcode this
    module does not model, an operand that runs past the program, or a
    program past the size caps raises.
    """
    cursor = _Cursor(ops, 0)
    caf = fde.code_alignment
    daf = fde.data_alignment
    stack: list[_FrameState] = []
    while cursor.pos < cursor.end:
        opcode = cursor.uint(1)
        primary = opcode & 0xC0
        if primary == 0x40 or opcode in (DW_CFA_advance_loc1, DW_CFA_advance_loc2, DW_CFA_advance_loc4):
            if initial is None:
                raise CfiError("advance_loc in the CIE's initial instructions")
            if primary == 0x40:
                delta = opcode & 0x3F
            else:
                delta = cursor.uint({DW_CFA_advance_loc1: 1, DW_CFA_advance_loc2: 2, DW_CFA_advance_loc4: 4}[opcode])
            yield delta * caf
        elif primary == 0x80:
            state.set_saved(opcode & 0x3F, cursor.uleb() * daf)
        elif primary == 0xC0:
            if initial is None:
                raise CfiError("restore in the CIE's initial instructions")
            state.restore(opcode & 0x3F, initial)
        elif opcode in (DW_CFA_nop, DW_CFA_GNU_args_size):
            if opcode == DW_CFA_GNU_args_size:
                cursor.uleb()
        elif opcode == DW_CFA_offset_extended:
            reg = cursor.uleb()
            state.set_saved(reg, cursor.uleb() * daf)
        elif opcode == DW_CFA_offset_extended_sf:
            reg = cursor.uleb()
            state.set_saved(reg, cursor.sleb() * daf)
        elif opcode == DW_CFA_restore_extended:
            if initial is None:
                raise CfiError("restore in the CIE's initial instructions")
            state.restore(cursor.uleb(), initial)
        elif opcode in (DW_CFA_undefined, DW_CFA_same_value):
            state.set_unsaved(cursor.uleb())
        elif opcode == DW_CFA_register:
            reg = cursor.uleb()
            cursor.uleb()
            state.set_unknown(reg)
        elif opcode in (DW_CFA_expression, DW_CFA_val_expression):
            reg = cursor.uleb()
            cursor.take(cursor.uleb())
            state.set_unknown(reg)
        elif opcode == DW_CFA_val_offset:
            reg = cursor.uleb()
            cursor.uleb()
            state.set_unknown(reg)
        elif opcode == DW_CFA_val_offset_sf:
            reg = cursor.uleb()
            cursor.sleb()
            state.set_unknown(reg)
        elif opcode == DW_CFA_remember_state:
            if len(stack) >= MAX_REMEMBER_DEPTH:
                raise CfiError("remember_state too deep")
            stack.append(state.copy())
        elif opcode == DW_CFA_restore_state:
            if not stack:
                raise CfiError("restore_state without remember_state")
            state.load(stack.pop())
        elif opcode == DW_CFA_def_cfa:
            reg = cursor.uleb()
            state.cfa = CfaRule(register=reg, offset=cursor.uleb())
        elif opcode == DW_CFA_def_cfa_sf:
            reg = cursor.uleb()
            state.cfa = CfaRule(register=reg, offset=cursor.sleb() * daf)
        elif opcode == DW_CFA_def_cfa_register:
            reg = cursor.uleb()
            if state.cfa.expression:
                raise CfiError("def_cfa_register over an expression CFA")
            state.cfa = CfaRule(register=reg, offset=state.cfa.offset)
        elif opcode in (DW_CFA_def_cfa_offset, DW_CFA_def_cfa_offset_sf):
            offset = cursor.uleb() if opcode == DW_CFA_def_cfa_offset else cursor.sleb() * daf
            if state.cfa.expression or state.cfa.register is None:
                raise CfiError("def_cfa_offset without a register CFA")
            state.cfa = CfaRule(register=state.cfa.register, offset=offset)
        elif opcode == DW_CFA_def_cfa_expression:
            cursor.take(cursor.uleb())
            state.cfa = CfaRule(expression=True)
        elif opcode == DW_CFA_AARCH64_negate_ra_state and fde.machine == "AARCH64":
            # The return address's signing state flips; where it is
            # saved, and the CFA, stay as they are.
            continue
        else:
            raise CfiError(f"opcode {opcode:#x} is not modelled")


def _initial_state(fde: Fde) -> _FrameState:
    """The state the CIE's initial instructions name."""
    state = _FrameState(cfa=CfaRule(), saved={}, unknown=set())
    for _delta in _execute(fde.initial_instructions, state, fde, None):
        pass
    return state


def run_fde_bounded(fde: Fde) -> tuple[list[CfaRow], int]:
    """The rows of one FDE's program and the address they hold up to.

    Each row holds from its own address up to the next row's, and the
    last one up to the bound returned. A program that runs to its end
    is bounded by the FDE's end. One that stops early, at an opcode
    this module does not model, a truncated operand or a size cap,
    keeps the rows before the advance its failing batch follows, and
    the bound is that batch's address: the rules the batch was changing
    are not known from there on. An advance at or past the FDE's end
    ends the run, since rows there describe no instruction of the FDE.
    """
    try:
        initial = _initial_state(fde)
    except CfiError:
        return [], fde.start
    state = initial.copy()
    rows: list[CfaRow] = []
    address = fde.start

    def push() -> None:
        row = state.row(address, fde.ra_column)
        if rows and rows[-1].address == address:
            rows[-1] = row
            return
        if len(rows) >= MAX_ROWS:
            raise CfiError("too many rows")
        rows.append(row)

    try:
        for delta in _execute(fde.instructions, state, fde, initial):
            push()
            address += delta
            if address >= fde.end:
                return rows, fde.end
        push()
    except CfiError:
        while rows and rows[-1].address >= address:
            rows.pop()
        return rows, address
    return rows, fde.end


def run_fde(fde: Fde) -> list[CfaRow]:
    """The frame state at every address the FDE's program changes it.

    The first row carries the state the CIE's initial instructions
    name, with whatever the FDE states before its first advance applied
    over it: one row per address, the rules stated last winning. A
    ``remember_state``/``restore_state`` pair restores the CFA rule and
    every register rule the ``remember_state`` saw. A run that stops
    early keeps only the rows whose rules are fully known;
    :func:`run_fde_bounded` also gives the address they hold up to.
    """
    return run_fde_bounded(fde)[0]


# -- the ARM compact programs ------------------------------------------------


def _run_exidx_ops(ops: bytes, start: int) -> ExidxFacts:
    """One compact program, run from the function body to its caller.

    The opcode table is the ARM EHABI's (ARM IHI 0038, section 10.3).
    The virtual stack pointer starts at the body's stack pointer and
    each op moves it the way the unwinder does: a pop reads the
    register at the virtual stack pointer and steps past the slot, so
    the program ends with the virtual stack pointer at the entry value.
    The slots it names are first counted from the body's stack pointer
    and turned entry-relative by that final value, which is also the
    frame's size. A ``vsp = rN`` op counts the slots after it from
    ``rN``'s value in the body instead, and the caller resolves that
    register; a pop before such an op is not placed relative to either,
    so the program gives no facts. A pop of the stack pointer, a spare
    or reserved opcode, and the WMMX pops raise.
    """
    vsp = 0
    base: int | None = None
    body_slots: dict[int, int] = {}
    saved_from_register: dict[int, tuple[int, int]] = {}
    pos = 0

    def operand() -> int:
        nonlocal pos
        if pos >= len(ops):
            raise CfiError("truncated ARM opcode")
        pos += 1
        return ops[pos - 1]

    def pop(registers) -> None:
        nonlocal vsp
        for reg in registers:
            if reg == 13:
                raise CfiError("pop of the stack pointer")
            if base is None:
                body_slots[reg] = vsp
            else:
                saved_from_register[reg] = (base, vsp)
            vsp += 4

    while pos < len(ops):
        opcode = operand()
        if opcode < 0x40:
            vsp += ((opcode & 0x3F) << 2) + 4
        elif opcode < 0x80:
            vsp -= ((opcode & 0x3F) << 2) + 4
        elif opcode < 0x90:
            mask = ((opcode & 0x0F) << 8) | operand()
            if mask == 0:
                raise CfiError("refuse-to-unwind mask")
            pop(4 + bit for bit in range(12) if mask & (1 << bit))
        elif opcode < 0xA0:
            if opcode in (0x9D, 0x9F):
                raise CfiError(f"reserved ARM opcode {opcode:#x}")
            if body_slots:
                raise CfiError("pop before vsp = rN")
            base = opcode & 0x0F
            vsp = 0
        elif opcode < 0xA8:
            pop(range(4, 5 + (opcode & 0x07)))
        elif opcode < 0xB0:
            pop([*range(4, 5 + (opcode & 0x07)), 14])
        elif opcode == 0xB0:
            break
        elif opcode == 0xB1:
            mask = operand()
            if mask == 0 or mask & 0xF0:
                raise CfiError("spare 0xb1 mask")
            pop(bit for bit in range(4) if mask & (1 << bit))
        elif opcode == 0xB2:
            value, pos = read_uleb(ops, pos)
            vsp += 0x204 + (value << 2)
        elif opcode == 0xB3:
            # VFP doubles saved by FSTMFDX: one word of format padding.
            vsp += 8 * ((operand() & 0x0F) + 1) + 4
        elif 0xB8 <= opcode <= 0xBF:
            vsp += 8 * ((opcode & 0x07) + 1) + 4
        elif opcode in (0xC8, 0xC9):
            # VFP doubles saved by VPUSH, d16 up or d0 up.
            vsp += 8 * ((operand() & 0x0F) + 1)
        elif 0xD0 <= opcode <= 0xD7:
            vsp += 8 * ((opcode & 0x07) + 1)
        else:
            raise CfiError(f"unsupported ARM opcode {opcode:#x}")
    if base is not None:
        return ExidxFacts(start=start, saved_from_register=saved_from_register)
    if vsp < 0:
        raise CfiError("program ends below the body's stack pointer")
    saved = {reg: offset - vsp for reg, offset in body_slots.items()}
    return ExidxFacts(start=start, saved=saved, frame_bytes=vsp)


def _decode_prel31(word: int, position: int) -> int:
    """A prel31 pointer: the low 31 bits, sign-extended, from ``position``."""
    value = word & 0x7FFFFFFF
    if value & 0x40000000:
        value -= 1 << 31
    return (position + value) & 0xFFFFFFFF


def _compact_ops(words: list[int]) -> bytes | None:
    """The opcode bytes of one compact-model entry, None for no facts.

    The first word's bits 24-27 give the personality index. Index 0
    holds three opcode bytes in that word. Indexes 1 and 2 hold two,
    with the word's bits 16-23 counting the words that follow, each
    holding four more; ``words`` carries those that are present, and an
    entry whose count runs past them gives no facts. Opcode bytes run
    from the most significant byte of each word down. Other indexes
    are reserved.
    """
    first = words[0]
    index = (first >> 24) & 0x0F
    if index == 0:
        return (first & 0x00FFFFFF).to_bytes(3, "big")
    if index in (1, 2):
        count = (first >> 16) & 0xFF
        if len(words) < 1 + count:
            return None
        return (first & 0xFFFF).to_bytes(2, "big") + b"".join(
            word.to_bytes(4, "big") for word in words[1 : 1 + count]
        )
    return None


def read_arm_exidx(parsed_obj: Any) -> list[ExidxFacts]:
    """The whole-function facts every .ARM.exidx entry states.

    The index row's first word names the function through a prel31
    offset. Its second word either holds a compact program inline, or
    points into .ARM.extab, which holds either another compact program
    or a generic personality routine's own data, which this module
    leaves unread. An entry marked as unable to unwind contributes
    nothing.
    """
    index_data = _section_bytes(parsed_obj, ".ARM.exidx")
    if not index_data or len(index_data) % 8:
        return []
    byteorder = _byteorder(parsed_obj)
    index_base = _section_address(parsed_obj, ".ARM.exidx")
    extab_data = _section_bytes(parsed_obj, ".ARM.extab") or b""
    extab_base = _section_address(parsed_obj, ".ARM.extab")
    facts: list[ExidxFacts] = []
    for position in range(0, len(index_data), 8):
        word0 = int.from_bytes(index_data[position : position + 4], byteorder)
        word1 = int.from_bytes(index_data[position + 4 : position + 8], byteorder)
        if word0 & 0x80000000 or word1 == _EXIDX_CANTUNWIND:
            continue
        row_address = index_base + position
        start = _decode_prel31(word0, row_address)
        ops: bytes | None = None
        if word1 & _EXIDX_COMPACT:
            # Only index 0 fits inline: the others need words after it.
            if (word1 >> 24) & 0x0F == 0:
                ops = _compact_ops([word1])
        elif extab_data:
            offset = _decode_prel31(word1, row_address + 4) - extab_base
            if 0 <= offset <= len(extab_data) - 4:
                available = (len(extab_data) - offset) // 4
                first = int.from_bytes(extab_data[offset : offset + 4], byteorder)
                if first & _EXIDX_COMPACT:
                    count = min((first >> 16) & 0xFF, available - 1)
                    words = [
                        int.from_bytes(extab_data[offset + 4 * i : offset + 4 * i + 4], byteorder)
                        for i in range(1 + count)
                    ]
                    ops = _compact_ops(words)
        if not ops:
            continue
        try:
            facts.append(_run_exidx_ops(ops, start))
        except CfiError:
            continue
    return facts


# -- the whole binary --------------------------------------------------------


class CallFrameInfo:
    """The call-frame facts of one ELF, by function.

    Build it once per binary: the FDE programs run on first use and
    their rows are kept for the next function that asks.
    """

    def __init__(self, fdes: list[Fde], exidx: list[ExidxFacts]) -> None:
        self.fdes = sorted(fdes, key=lambda f: (f.start, f.end))
        self._starts = [fde.start for fde in self.fdes]
        self._max_end: list[int] = []
        running = 0
        for fde in self.fdes:
            running = max(running, fde.end)
            self._max_end.append(running)
        self.exidx = sorted(exidx, key=lambda e: e.start)
        self._exidx_by_start: dict[int, ExidxFacts] = {}
        for entry in self.exidx:
            self._exidx_by_start.setdefault(entry.start & ~1, entry)
        self._runs: dict[int, tuple[list[CfaRow], int]] = {}

    def fde_covering(self, address: int) -> Fde | None:
        """The FDE whose range holds ``address``.

        An FDE that starts at the address wins, the shortest of them
        first. Otherwise the containing FDE that starts latest wins:
        a range nested inside another describes the inner code, and the
        outer one's rows there would be the wrong function's.
        """
        first = bisect.bisect_left(self._starts, address)
        last = bisect.bisect_right(self._starts, address)
        for fde in self.fdes[first:last]:
            if fde.end > address:
                return fde
        for index in range(first - 1, -1, -1):
            if self._max_end[index] <= address:
                break
            fde = self.fdes[index]
            if fde.end > address:
                return fde
        return None

    def fdes_of_function(self, ranges: list[tuple[int, int]]) -> list[Fde]:
        """The FDEs covering the function's own ranges, in the order given.

        For each range the FDE that spans it exactly comes first, then
        the FDEs nested inside it by start address; an FDE is listed
        once. A fragment the linker placed away has an FDE of its own;
        the caller passes the function's ranges with its hot body first.
        """
        found: list[Fde] = []
        seen: set[int] = set()
        for low, high in ranges:
            first = bisect.bisect_left(self._starts, low)
            last = bisect.bisect_left(self._starts, high)
            inside = [fde for fde in self.fdes[first:last] if fde.end <= high]
            exact = [fde for fde in inside if fde.start == low and fde.end == high]
            for fde in exact + inside:
                if id(fde) not in seen:
                    seen.add(id(fde))
                    found.append(fde)
        return found

    def _run(self, fde: Fde) -> tuple[list[CfaRow], int]:
        if fde.rows:
            return list(fde.rows), fde.rows_end if fde.rows_end is not None else fde.end
        key = id(fde)
        if key not in self._runs:
            self._runs[key] = run_fde_bounded(fde)
        return self._runs[key]

    def rows(self, fde: Fde) -> list[CfaRow]:
        """The program's rows, run once and remembered.

        An FDE whose program could not run at all yields no rows, and
        one that stopped early yields the rows before the stop: each
        row holds at its own address. :meth:`rows_end` gives the
        address the last row holds up to.
        """
        return self._run(fde)[0]

    def rows_end(self, fde: Fde) -> int:
        """The address the program's last row holds up to, exclusive."""
        return self._run(fde)[1]

    def row_at(self, fde: Fde, address: int) -> CfaRow | None:
        """The row in force at ``address``, None where the rows say nothing."""
        rows, end = self._run(fde)
        if address >= end:
            return None
        found = None
        for row in rows:
            if row.address > address:
                break
            found = row
        return found

    def exidx_entry(self, start: int) -> ExidxFacts | None:
        """The .ARM.exidx facts of the function starting at ``start``."""
        return self._exidx_by_start.get(start & ~1)


def read_call_frame_info(parsed_obj: Any) -> CallFrameInfo:
    """Every CFI fact of one parsed ELF, PE or Mach-O.

    An .eh_frame wins over .debug_frame: it is the section producers
    write for asynchronous unwinding, and where both exist they
    describe the same frames. The .ARM.exidx facts of an ARM32 binary
    ride beside them, for the functions the DWARF tables do not cover.
    The ELF class gives the address width and the ELF data encoding the
    byte order every field is read in. A Windows x64 PE carries its
    unwind data in .pdata/.xdata instead: the unwind opcodes there
    describe the function's stack allocation and saved registers, which
    becomes one row for the body preceded by a row at the function
    entry.
    """
    import lief

    if isinstance(parsed_obj, lief.PE.Binary):
        return CallFrameInfo(_pe_unwind_fdes(parsed_obj), [])
    address_size = _address_size(parsed_obj)
    machine = _machine(parsed_obj)
    byteorder = _byteorder(parsed_obj)
    fdes: list[Fde] = []
    for name, source in ((".eh_frame", "eh_frame"), (".debug_frame", "debug_frame")):
        data = _section_bytes(parsed_obj, name)
        if not data:
            continue
        base = _section_address(parsed_obj, name)
        parsed = _parse_cfi_section(data, base, source, address_size, machine, byteorder)
        if not fdes:
            fdes = parsed
            continue
        # A Go binary that links C through cgo carries both: .eh_frame for
        # the C code and .debug_frame for the Go functions, which have no
        # .eh_frame rows. A .debug_frame entry joins only where no
        # .eh_frame entry already covers its range.
        covered = sorted((fde.start, fde.end) for fde in fdes)
        starts = [start for start, _end in covered]
        extra = []
        for fde in parsed:
            position = bisect.bisect_right(starts, fde.start) - 1
            overlaps = position >= 0 and covered[position][1] > fde.start
            following = position + 1
            if following < len(covered) and covered[following][0] < fde.end:
                overlaps = True
            if not overlaps:
                extra.append(fde)
        if extra:
            fdes = sorted([*fdes, *extra], key=lambda item: (item.start, item.end))
    exidx = read_arm_exidx(parsed_obj) if machine == "ARM" else []
    return CallFrameInfo(fdes, exidx)


# Windows x64 UNWIND_REG register numbers as DWARF register numbers
# (the x86-64 psABI DWARF register assignment: rax 0, rdx 1, rcx 2,
# rbx 3, rsi 4, rdi 5, rbp 6, rsp 7, r8-r15 8-15, xmm0-xmm15 17-32).
_PE_X64_REGNUM = {
    "RAX": 0, "RDX": 1, "RCX": 2, "RBX": 3, "RSI": 4, "RDI": 5, "RBP": 6, "RSP": 7,
    "R8": 8, "R9": 9, "R10": 10, "R11": 11, "R12": 12, "R13": 13, "R14": 14, "R15": 15,
    **{f"XMM{i}": 17 + i for i in range(16)},
}
_PE_X64_DWARF_RSP = 7


def _pe_x64_rows(exc: Any, imagebase: int) -> Fde | None:
    """The CfaRows one x64 RUNTIME_FUNCTION's UNWIND_INFO describes.

    The unwind codes are the prologue operations in reverse order; sorted
    by their code offset they describe the frame after the prologue: the
    stack allocation and each pushed or saved register's slot. The rows
    hold the entry state until the prologue ends and the settled state
    from there on. The epilogue is not a code: the frame tracker skips
    instructions whose stack delta is not the body's. ``SET_FPREG`` is
    ignored because the CFA stays expressed through rsp, which the codes
    also move. A machine-frame push or a chained entry names no frame this
    reader can place and is skipped.
    """
    import lief

    if not isinstance(exc, lief.PE.RuntimeFunctionX64):
        return None
    ui = getattr(exc, "unwind_info", None)
    if ui is None:
        return None
    if getattr(ui, "chained", None):
        return None
    opcodes = [op for op in (getattr(ui, "opcodes", None) or []) if op is not None]
    for op in opcodes:
        if op.opcode.name in ("PUSH_MACHFRAME", "SPARE"):
            return None
    start = imagebase + int(exc.rva_start)
    end = imagebase + int(exc.rva_end)
    sp_delta = 0
    saved: dict[int, int] = {}
    rows: list[CfaRow] = []

    def snapshot(address: int) -> CfaRow:
        # CFA is the caller's stack pointer, entry rsp + 8: its offset
        # from the current rsp is 8 - sp_delta. Saved slots are recorded
        # from the CFA, as CfaRow and the DWARF programs do.
        return CfaRow(
            address=address,
            cfa=CfaRule(register=_PE_X64_DWARF_RSP, offset=8 - sp_delta),
            saved=dict(saved),
        )

    rows.append(snapshot(start))
    for op in sorted(opcodes, key=lambda item: item.position):
        name = op.opcode.name
        if name == "PUSH_NONVOL":
            reg = _PE_X64_REGNUM.get(str(op.reg.name).upper() if op.reg is not None else "")
            sp_delta -= 8
            if reg is not None:
                saved[reg] = sp_delta - 8
        elif name in ("ALLOC_SMALL", "ALLOC_LARGE"):
            sp_delta -= int(getattr(op, "size", 0) or 0)
        elif name in (
            "SAVE_NONVOL",
            "SAVE_NONVOL_FAR",
            "SAVE_XMM128",
            "SAVE_XMM128_FAR",
        ):
            reg = _PE_X64_REGNUM.get(str(op.reg.name).upper() if op.reg is not None else "")
            if reg is not None:
                saved[reg] = sp_delta + int(getattr(op, "offset", 0) or 0) - 8
        elif name == "SET_FPREG":
            continue
    body_address = start + int(getattr(ui, "sizeof_prologue", 0) or 0)
    if body_address > start:
        rows.append(snapshot(body_address))
    return Fde(
        start=start,
        end=end,
        source="pe_unwind",
        cie_version=1,
        code_alignment=1,
        data_alignment=1,
        ra_column=16,
        address_size=8,
        initial_instructions=b"",
        instructions=b"",
        machine="X86_64",
        rows=tuple(rows),
        rows_end=end,
    )


def _pe_unwind_fdes(parsed_obj: Any) -> list[Fde]:
    """The .pdata/.xdata frames of a Windows x64 image."""
    import lief

    try:
        machine = parsed_obj.header.machine
        if machine != lief.PE.Header.MACHINE_TYPES.AMD64:
            return []
        imagebase = int(parsed_obj.optional_header.imagebase)
        exceptions = list(parsed_obj.exceptions)
    except Exception:
        return []
    fdes: list[Fde] = []
    for exc in exceptions:
        try:
            fde = _pe_x64_rows(exc, imagebase)
        except Exception:
            fde = None
        if fde is not None:
            fdes.append(fde)
    fdes.sort(key=lambda item: (item.start, item.end))
    return fdes


def _section_bytes(parsed_obj: Any, name: str) -> bytes | None:
    """The raw bytes of one section, decompressed, None when absent.

    A section with the ELF ``SHF_COMPRESSED`` flag carries a compression
    header and a zlib or zstd stream, the same shape the DWARF reader
    undoes for the debug sections; a stream that cannot be undone leaves
    the section unread rather than half-read.
    """
    try:
        section = parsed_obj.get_section(name)
    except Exception:
        return None
    if section is None:
        return None
    content = bytes(section.content) if section.content else b""
    if not content:
        return None
    if int(getattr(section, "flags", 0)) & _SHF_COMPRESSED:
        identity = str(getattr(parsed_obj.header, "identity_class", "ELF64"))
        name, content, error = decompress_section(name, content, compressed=True, elf64="ELF64" in identity)
        if error:
            return None
    return content


def _section_address(parsed_obj: Any, name: str) -> int:
    """The virtual address of one section, 0 when it cannot be read."""
    try:
        section = parsed_obj.get_section(name)
        return int(section.virtual_address)
    except Exception:
        return 0


def _address_size(parsed_obj: Any) -> int | None:
    """The ELF class's address width in bytes, None when unknown."""
    identity = str(getattr(getattr(parsed_obj, "header", None), "identity_class", ""))
    if "ELF64" in identity:
        return 8
    if "ELF32" in identity:
        return 4
    return None


def _byteorder(parsed_obj: Any) -> str:
    """The byte order of the ELF's data, little-endian unless it says MSB."""
    identity = str(getattr(getattr(parsed_obj, "header", None), "identity_data", ""))
    return "big" if "MSB" in identity else "little"


def _machine(parsed_obj: Any) -> str:
    """The ELF machine name, as LIEF spells it."""
    machine = getattr(getattr(parsed_obj, "header", None), "machine_type", None)
    return str(getattr(machine, "name", machine or ""))


def _is_arm32(parsed_obj: Any) -> bool:
    """Whether this ELF is a 32-bit ARM one."""
    return _machine(parsed_obj) == "ARM"

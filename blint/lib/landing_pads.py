"""C++ landing pads: the code only the exception unwinder enters.

A function compiled for the Itanium C++ ABI names a language-specific data
area (LSDA, in ``.gcc_except_table``) through its ``.eh_frame`` entry. The
table there lists ranges of the function's code and, for each, the landing pad
the unwinder continues at when a call in the range throws: a catch handler, or
the cleanup that runs destructors. No instruction branches to a pad, so the
block graph alone shows it as unreachable code.

:func:`read_landing_pads` reads the tables of one ELF file, and
:func:`add_landing_pads` writes what they say about one listing into its
graph, in fields of their own:

``landing_pads``
    One entry per pad in the listing, sorted by address: ``address``, the
    ``block`` that holds it, its ``kind`` and the ``calls`` that can enter it.
    ``kind`` is ``catch``, ``filter`` (an exception specification) or
    ``cleanup``.
    ``starts_block`` is there, and false, when the pad is inside a block. That
    happens behind a call that never returns but is not known as such.
    ``unlisted_entry`` is there, and true, when something other than the
    listed calls may enter the pad: a call in another part of a split
    function, or an instruction that is not a call.
``exception_edges``
    ``{"src", "dst", "kind": "exception"}`` from each block with such a call
    to the pad's block, for the pads that start a block.
``landing_pad_count``, ``exception_only_block_count``, ``unplaced_landing_pad_count``
    The number of pads, of blocks that only an exception reaches, and of pads
    the table names for this code that are not in the listing or not on an
    instruction start.

Each field is absent when it would be empty or zero. ``edges``, ``blocks``
and every number derived from them stay as they are, because an exception
edge is not a branch: it leaves from a call in the middle of a block, with
the state of that call, and only the registers the ABI preserves and the
stack pointer keep their values over it. An analysis has to provide for that,
so it reads these fields by choice and never by reading ``edges``. The
graph's hash and its complexity keep their meaning for the same reason.

The tables of x86-64, i386 and AArch64 ELF files are read. Not read are ARM32
(its EHABI tables have another format), other ELF architectures, relocatable
objects, whose tables are empty until they are linked, and PE and Mach-O
files. The format of the table belongs to the personality routine the frame
entry names. Every routine GCC and LLVM ship for this ABI (C, C++, Rust, D,
Objective-C, Ada) shares it, and the routine's name is not checked.

The file is not trusted: every read is bounded, the rows of one file are
capped, a table is read up to the first row that is out of order or outside
its function, and a pad counts only when it is an instruction start.
"""

from __future__ import annotations

import bisect
from collections.abc import Callable
from typing import Any, NamedTuple

from blint.lib.memsafe.cfa import (
    CfiError,
    DW_EH_PE_datarel,
    DW_EH_PE_funcrel,
    DW_EH_PE_omit,
    Fde,
    _address_size,
    _byteorder,
    _Cursor,
    _machine,
    _read_format,
    _section_address,
    _section_bytes,
    read_call_frame_info,
    read_encoded_pointer,
    resolve_eh_pointer,
)
from blint.lib.memsafe.isa.model import Instruction, InstructionKind
from blint.logger import LOG

EXCEPT_TABLE_SECTION = ".gcc_except_table"
_MACHINES = frozenset({"X86_64", "I386", "AARCH64"})

# Rows read from the tables of one file. libstdc++ has about 5,000.
MAX_CALL_SITES = 1 << 20
# Records followed in one action chain, which a hostile table can close to a
# ring. A chain is only followed past cleanups and exception specifications.
MAX_ACTIONS = 16

KIND_CATCH = "catch"
KIND_FILTER = "filter"
KIND_CLEANUP = "cleanup"
# When several ranges enter one pad, the first of these it has is reported.
_KIND_ORDER = (KIND_CATCH, KIND_FILTER, KIND_CLEANUP)

_CALL_KINDS = frozenset({InstructionKind.CALL, InstructionKind.INDIRECT_CALL})


class PadRange(NamedTuple):
    """A range of code and the pad that a throw from inside it enters."""

    begin: int
    end: int  # exclusive
    pad: int
    kind: str


def _action_kind(cursor: _Cursor, table: int, action: int) -> str:
    """What the action chain of one row does with an exception.

    A record is a type filter and the distance from the second field to the
    next record, both SLEB128. A positive filter names a caught type, a
    negative one an exception specification and zero a cleanup. A chain that
    leaves the table or does not end raises ``CfiError``.
    """
    kind = KIND_CLEANUP
    if not action:
        return kind
    position = table + action - 1
    for _step in range(MAX_ACTIONS):
        if position < table:
            raise CfiError("action record in front of its table")
        cursor.pos = position
        type_filter = cursor.sleb()
        if type_filter > 0:
            return KIND_CATCH
        if type_filter < 0:
            kind = KIND_FILTER
        link = cursor.pos
        distance = cursor.sleb()
        if not distance:
            return kind
        position = link + distance
    raise CfiError("action chain does not end")


def parse_lsda(
    data: bytes,
    base: int,
    address: int,
    start: int,
    end: int,
    address_size: int | None,
    read_word: Callable[[int], int | None],
    byteorder: str = "little",
    limit: int = MAX_CALL_SITES,
) -> tuple[list[PadRange], int, bool]:
    """The rows with a pad of the LSDA at ``address``, for the code ``start`` to ``end``.

    ``data`` holds the section that starts at ``base``. Returns the rows, how
    many were read, and whether the table was read to its end. A fault keeps
    the rows in front of it. The ABI sorts the rows by address, so one that
    starts before the end of another, or that leaves the function, is a fault.
    This happens in intact files as well: with a section for each basic block,
    clang writes table lengths that run into the tables that follow.
    """
    ranges: list[PadRange] = []
    count = 0
    if not base <= address < base + len(data):
        return ranges, count, False
    try:
        cursor = _Cursor(data, address - base, byteorder=byteorder)
        pad_base = start
        encoding = cursor.uint(1)
        if encoding != DW_EH_PE_omit:
            pointer = read_encoded_pointer(cursor, encoding, base, address_size)
            pad_base = (
                resolve_eh_pointer(pointer, address_size, read_word, {DW_EH_PE_funcrel: start}) or 0
            )
        if cursor.uint(1) != DW_EH_PE_omit:
            cursor.uleb()  # the distance to the type table
        encoding = cursor.uint(1)
        if encoding & 0xF0:
            raise CfiError(f"call-site encoding {encoding:#x}")
        length = cursor.uleb()
        actions = cursor.pos + length
        if actions > len(data):
            raise CfiError("call-site table runs past the section")
        rows = _Cursor(data, cursor.pos, actions, byteorder)
        kinds: dict[int, str] = {}
        covered = 0
        while rows.pos < actions:
            if count >= limit:
                return ranges, count, False
            row_start = _read_format(rows, encoding, address_size)
            row_length = _read_format(rows, encoding, address_size)
            pad = _read_format(rows, encoding, address_size)
            action = rows.uleb()
            count += 1
            if row_length < 0 or not covered <= row_start <= end - start - row_length:
                raise CfiError("call-site range out of order or outside the function")
            covered = row_start + row_length
            if not pad or not row_length:
                continue
            if action not in kinds:
                kinds[action] = _action_kind(cursor, actions, action)
            ranges.append(
                PadRange(start + row_start, start + covered, pad_base + pad, kinds[action])
            )
    except CfiError:
        return ranges, count, False
    return ranges, count, True


class LandingPads:
    """The ranges and pads of one file, in address order.

    Ranges never overlap. Where two frame entries claim the same code, the
    one whose range starts first keeps it.
    """

    def __init__(self, ranges: list[PadRange], tables: int = 0, unread: int = 0) -> None:
        self.tables = tables
        self.unread = unread
        self.ranges: list[PadRange] = []
        for item in sorted(ranges):
            if self.ranges and item.begin < self.ranges[-1].end:
                continue
            self.ranges.append(item)
        self._begins = [item.begin for item in self.ranges]
        self._by_pad = sorted((item.pad, index) for index, item in enumerate(self.ranges))

    def ranges_in(self, low: int, high: int) -> list[PadRange]:
        """The ranges that share code with ``low`` to ``high``."""
        first = bisect.bisect_right(self._begins, low)
        if first and self.ranges[first - 1].end > low:
            first -= 1
        return self.ranges[first : bisect.bisect_left(self._begins, high)]

    def ranges_entering(self, low: int, high: int) -> list[PadRange]:
        """The ranges whose pad lies in ``low`` to ``high``."""
        first = bisect.bisect_left(self._by_pad, (low, -1))
        last = bisect.bisect_left(self._by_pad, (high, -1))
        return [self.ranges[index] for _pad, index in self._by_pad[first:last]]

    def summary(self) -> dict:
        """The counts the metadata carries for the file."""
        found = {
            "table_count": self.tables,
            "landing_pad_count": len({item.pad for item in self.ranges}),
        }
        if self.unread:
            found["unread_table_count"] = self.unread
        return found


def _data_base(parsed_obj: Any) -> int | None:
    """The base of a data-relative pointer: the global offset table on i386."""
    try:
        for entry in parsed_obj.dynamic_entries:
            if getattr(entry.tag, "name", "") == "PLTGOT":
                return int(entry.value)
    except Exception:
        return None
    return None


def read_landing_pads(parsed_obj: Any) -> LandingPads | None:
    """Every landing pad one ELF file names, None when it has no tables to read."""
    try:
        return _read_landing_pads(parsed_obj)
    except Exception as exc:
        LOG.debug("Exception tables could not be read: %s", exc)
        return None


def _read_landing_pads(parsed_obj: Any) -> LandingPads | None:
    machine = _machine(parsed_obj)
    if machine not in _MACHINES:
        return None
    if getattr(getattr(parsed_obj.header, "file_type", None), "name", "") == "REL":
        return None
    data = _section_bytes(parsed_obj, EXCEPT_TABLE_SECTION)
    if not data:
        return None
    base = _section_address(parsed_obj, EXCEPT_TABLE_SECTION)
    address_size = _address_size(parsed_obj)
    byteorder = _byteorder(parsed_obj)
    data_base = _data_base(parsed_obj) if machine == "I386" else None
    bases = {} if data_base is None else {DW_EH_PE_datarel: data_base}

    def read_word(address: int) -> int | None:
        try:
            word = bytes(parsed_obj.get_content_from_virtual_address(address, address_size))
        except Exception:
            return None
        return int.from_bytes(word, byteorder) if len(word) == address_size else None

    ranges: list[PadRange] = []
    tables = unread = 0
    budget = MAX_CALL_SITES
    fdes: list[Fde] = [fde for fde in read_call_frame_info(parsed_obj).fdes if fde.lsda]
    for fde in fdes:
        tables += 1
        if budget <= 0:
            unread += 1
            continue
        try:
            address = resolve_eh_pointer(fde.lsda, address_size, read_word, bases)
        except CfiError:
            address = None
        if address is None:
            unread += 1
            continue
        found, count, whole = parse_lsda(
            data, base, address, fde.start, fde.end, address_size, read_word, byteorder, budget
        )
        budget -= count
        unread += not whole
        ranges.extend(found)
    return LandingPads(ranges, tables, unread) if tables else None


class _Pad:
    """What the tables say about one pad of a listing."""

    def __init__(self) -> None:
        self.kinds: set[str] = set()
        self.calls: set[int] = set()  # record indexes
        self.unlisted = False


def _pads_of_listing(
    records: list[Instruction], table: LandingPads
) -> tuple[dict[int, _Pad], set[int]]:
    """The pads by record index, and the addresses of those with no place here."""
    low = records[0].address
    high = records[-1].address + max(records[-1].size, 1)
    here = table.ranges_in(low, high)
    entering = table.ranges_entering(low, high)
    pads: dict[int, _Pad] = {}
    unplaced: set[int] = set()
    if not here and not entering:
        return pads, unplaced
    ends = [record.address + max(record.size, 1) for record in records]
    index_of = {record.address: index for index, record in enumerate(records)}

    def pad_at(item: PadRange) -> _Pad | None:
        index = index_of.get(item.pad)
        if index is None:
            unplaced.add(item.pad)
            return None
        pad = pads.setdefault(index, _Pad())
        pad.kinds.add(item.kind)
        return pad

    # The unwinder looks up the address of the byte in front of the return
    # address, so a call belongs to the range that holds its last byte.
    any_instruction_throws = False
    for item in here:
        first = bisect.bisect_right(ends, item.begin)
        last = bisect.bisect_right(ends, item.end)
        calls = [index for index in range(first, last) if records[index].kind in _CALL_KINDS]
        known = all(records[index].parsed for index in range(first, last))
        inside = low <= item.begin and item.end <= high
        if inside and known and not calls:
            # Only code built with -fnon-call-exceptions has such a range.
            any_instruction_throws = True
        if (pad := pad_at(item)) is not None:
            pad.calls.update(calls)
            pad.unlisted = pad.unlisted or not (inside and known and calls)
    for item in entering:
        if item.end <= low or item.begin >= high:
            if (pad := pad_at(item)) is not None:
                pad.unlisted = True
    if any_instruction_throws:
        for pad in pads.values():
            pad.unlisted = True
    return pads, unplaced


def _reached(successors: list[list[int]], starts: list[int]) -> set[int]:
    seen = set(starts)
    pending = list(seen)
    while pending:
        for child in successors[pending.pop()]:
            if child not in seen:
                seen.add(child)
                pending.append(child)
    return seen


def add_landing_pads(cfg: dict, records: list[Instruction], table: LandingPads | None) -> None:
    """Add the pads of one listing to its finished graph (see the module docstring).

    ``records`` are the operand-model records the graph was built from. A
    function without pads keeps its graph unchanged.
    """
    blocks = cfg.get("blocks")
    if table is None or not records or not blocks:
        return
    pads, unplaced = _pads_of_listing(records, table)
    if unplaced:
        cfg["unplaced_landing_pad_count"] = len(unplaced)
    if not pads:
        return
    begins: list[int] = []
    total = 0
    for block in blocks:
        begins.append(total)
        total += block["instructions"]

    def block_of(index: int) -> int:
        return bisect.bisect_right(begins, index) - 1

    listed = []
    edges: set[tuple[int, int]] = set()
    unlisted_blocks = []
    for index in sorted(pads):
        pad = pads[index]
        block = block_of(index)
        entry: dict[str, Any] = {
            "address": hex(records[index].address),
            "block": block,
            "kind": next(kind for kind in _KIND_ORDER if kind in pad.kinds),
            "calls": [hex(records[call].address) for call in sorted(pad.calls)],
        }
        if pad.unlisted:
            entry["unlisted_entry"] = True
        if begins[block] == index:
            edges.update((block_of(call), block) for call in pad.calls)
            if pad.unlisted:
                unlisted_blocks.append(block)
        else:
            entry["starts_block"] = False
        listed.append(entry)
    cfg["landing_pad_count"] = len(listed)
    cfg["landing_pads"] = listed
    if edges:
        cfg["exception_edges"] = [
            {"src": src, "dst": dst, "kind": "exception"} for src, dst in sorted(edges)
        ]
    successors: list[list[int]] = [[] for _ in blocks]
    for edge in cfg["edges"]:
        successors[edge["src"]].append(edge["dst"])
    plain = _reached(successors, [0])
    for src, dst in sorted(edges):
        successors[src].append(dst)
    extra = len(_reached(successors, [0, *unlisted_blocks])) - len(plain)
    if extra:
        cfg["exception_only_block_count"] = extra

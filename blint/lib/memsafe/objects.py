"""Gives the memory-safety engine an unlinked COFF object it can read.

The engine reads a binary through its LIEF object and through addresses, and
an object file has neither a loaded image nor addresses. ``load_object`` lays
the object out again, exactly as the disassembler did when the metadata was
made (``blint.lib.coff_image``), and returns the image together with a view of
the metadata in which every function has its address in that layout. The
detectors and the API summaries then see an ordinary x86-64 or ARM64 PE.

What the layout invents must not leave the analysis as a fact. ``place_report``
puts the section and the offset on every record of the finished report, and
replaces the layout's addresses in instruction texts and messages.

An address of the layout works as a pointer in the analysis and is no number: a
program that uses the address of a symbol as a length, as code does with a
symbol whose value the linker sets, gets a value that this module cannot know.
``ObjectMemory`` therefore looks at the relocations inside each instruction and
marks the operands they filled in (``resolve_operands``). The module
``objects_arm64`` does so for ARM64, where two instructions make up an address.
A constant with no relocation stays the number it is, also when the layout has
an address of the same value.

An undefined symbol has a slot in the image's import table, and a common block
has room in its ``.bss``. Both are writable memory there, which the engine
never reads as known data. More things are kept unknown:

- a slot that code reads or writes names no function, because the symbol is a
  variable (``CoffImage`` leaves the name out of the import table);
- what lies past the end of a symbol's room is some other symbol in the layout
  only, so an operand that reaches there is an unknown address;
- a weak external symbol has neither the contents nor the summary of its
  default definition, which another object may replace;
- read-only data that holds a relocated field is not constant, and a function
  that holds a field whose relocation could not be applied is not analysed;
- no function counts as exported, because an object exports nothing.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any

from blint.lib.coff_image import MACHINE_ARM64, CoffImage, RelocatedField
from blint.lib.debuginfo import DebugInfo, read_debug_info
from blint.lib.debuginfo.sections import ExtractedSections
from blint.lib.disassembler import _CfgMemoryView
from blint.lib.memsafe.isa.model import (
    Instruction,
    InstructionKind,
    LayoutAddress,
    MemoryAccess,
    RegisterUse,
)
from blint.lib.memsafe.model import (
    CoverageRecord,
    Finding,
    FunctionRef,
    MemorySafetyReport,
    NotAssessed,
    NotAssessedReason,
    SectionPlace,
    is_identity_name,
)
from blint.lib.memsafe.objects_arm64 import resolve as resolve_arm64
from blint.lib.memsafe.objects_arm64 import rewrite as rewrite_arm64
from blint.lib.memsafe.source import attach_source_positions

# The machines whose objects the rules can be run on.
OBJECT_ARCHITECTURES = ("x86_64", "aarch64")

# Metadata lists whose entries hold offsets into sections, not addresses.
_SYMBOL_LISTS = ("symtab_symbols", "dynamic_symbols")
_POINTER_SIZE = 8

# An address in the detail of a not-assessed entry. The engine writes nothing
# but addresses in this form there.
_ADDRESS_RE = re.compile(r"\b0x[0-9a-f]+\b")
# A direct branch, or an operand relative to the next instruction.
_RELATIVE_RE = re.compile(
    r"^(?P<mnemonic>call|j[a-z]+) (?P<branch>-?(?:0x[0-9a-f]+|\d+))$"
    r"|\[rip(?P<operand> [+-] (?:0x[0-9a-f]+|\d+))?\]"
)
# A number of an instruction's text, with the sign a memory operand gives it.
_NUMBER_RE = re.compile(r"(?P<sign>[+-] )?(?<![\w.])(?P<number>-?\d+)(?![\w.])")

# Stands for a number that is not known, in the place of a register that
# nothing ever writes.
_UNKNOWN_FAMILY = "relocated"
_BRANCHES = (InstructionKind.CALL, InstructionKind.JUMP, InstructionKind.COND_BRANCH)


def _is_value_of(number: int, value: int, size: int) -> bool:
    """Whether a printed number has the bits of a relocated field."""
    return (number ^ value) & ((1 << 8 * size) - 1) == 0


class ObjectMemory(_CfgMemoryView):
    """The image's memory, and what its relocated fields mean to the engine."""

    def __init__(self, image: CoffImage) -> None:
        super().__init__(image.binary)
        self._image = image
        ends = {site: site + _POINTER_SIZE for site in image.skipped_sites}
        ends |= {s: s + field.size for s, field in image.fields.items() if not field.constant}
        self._unknown_starts = sorted(ends)
        self._unknown_ends = ends
        # The decoded form of every instruction that was changed.
        self._listed: dict[int, Instruction] = {}

    def in_layout(self, address: int) -> bool:
        return self._image.in_layout(address)

    def holds_unknown(self, address: int, size: int) -> bool:
        """Whether a range holds a byte that a relocation provides."""
        end = address + max(size, 1)
        first = bisect.bisect_right(self._unknown_starts, address - _POINTER_SIZE)
        last = bisect.bisect_left(self._unknown_starts, end)
        return any(
            self._unknown_ends[start] > address for start in self._unknown_starts[first:last]
        )

    def immutable_bytes(self, address: int, size: int) -> bytes | None:
        if self.holds_unknown(address, size):
            return None
        return super().immutable_bytes(address, size)

    def as_listed(self, instructions: list[Instruction]) -> list[Instruction]:
        """The instructions with the numbers that the listing prints."""
        return [
            replace(listed, noreturn=ins.noreturn)
            if (listed := self._listed.get(ins.address))
            else ins
            for ins in instructions
        ]

    def resolve_operands(self, instructions: list[Instruction]) -> list[Instruction]:
        """The instructions with every address of the layout marked as one."""
        resolved = []
        for ins in instructions:
            changed = self._resolved(ins) if ins.parsed else ins
            if changed is not ins:
                self._listed[ins.address] = ins
            resolved.append(changed)
        return resolved

    def _resolved(self, ins: Instruction) -> Instruction:
        fields = self._image.operand_fields(ins.address, ins.address + ins.size)
        if ins.arch == "aarch64":
            return resolve_arm64(ins, fields[0][1] if fields else None, self._image)
        relative = next((found for _, found in fields if found.is_relative), None)
        ins = self._with_marked_target(ins, relative)
        for site, found in fields:
            if (found.is_address and found.constant) or (
                found.is_relative and (ins.kind in _BRANCHES or _reads_rip(ins))
            ):
                continue
            value = self._value_at(site, found)
            immediate, displacement = _operands_with(ins, site, found, value)
            if immediate:
                ins = _without_immediate(ins, found, value)
            if displacement:
                ins = _without_displacement(ins, found, value)
        return ins

    def _value_at(self, site: int, field: RelocatedField) -> int | None:
        """The field's bytes as a number, None when the image does not map them."""
        data = self.read_memory(site, field.size)
        return None if data is None else int.from_bytes(data, "little")

    def _with_marked_target(self, ins: Instruction, field: RelocatedField | None) -> Instruction:
        """The instruction with the target of a RIP-relative operand marked."""
        if field is not None and field.constant:
            return ins
        known = field is None or field.inside

        def mark(mem: MemoryAccess) -> MemoryAccess:
            if mem.pc_relative_address is None:
                return mem
            if known:
                return replace(mem, pc_relative_address=LayoutAddress(mem.pc_relative_address))
            return replace(mem, pc_relative_address=None, address_unknown=True)

        return _map_memory(ins, mark) if _reads_rip(ins) else ins


def _memory_of(ins: Instruction) -> Iterable[MemoryAccess]:
    return (*ins.memory, ins.address_operand) if ins.address_operand else ins.memory


def _map_memory(ins: Instruction, change: Callable[[MemoryAccess], MemoryAccess]) -> Instruction:
    operand = ins.address_operand
    return replace(
        ins,
        memory=tuple(change(mem) for mem in ins.memory),
        address_operand=change(operand) if operand is not None else None,
    )


def _reads_rip(ins: Instruction) -> bool:
    return any(mem.pc_relative_address is not None for mem in _memory_of(ins))


def _operands_with(
    ins: Instruction, site: int, field: RelocatedField, value: int | None
) -> tuple[bool, bool]:
    """Whether a relocated field is the immediate or the displacement.

    An immediate is the last field of an instruction. When neither operand has
    the value of the field, the relocation covers something else, and both
    operands count as filled in.
    """
    displacements = [mem for mem in _memory_of(ins) if not (mem.base and mem.base.implicit)]
    if value is not None:
        immediate = any(_is_value_of(i.value, value, field.size) for i in ins.immediates)
        displacement = any(_is_value_of(m.displacement, value, field.size) for m in displacements)
        if immediate and displacement:
            immediate = site + field.size == ins.address + ins.size
            return immediate, not immediate
        if immediate or displacement:
            return immediate, displacement
    return bool(ins.immediates), bool(displacements)


def _unknown_register(width: int) -> RegisterUse:
    return RegisterUse(name=_UNKNOWN_FAMILY, family=_UNKNOWN_FAMILY, width=width)


def _without_immediate(ins: Instruction, field: RelocatedField, value: int | None) -> Instruction:
    """The instruction with an address, or an unknown number, as its immediate."""
    destinations = [reg for reg in ins.regs_written if reg.width]
    if (
        field.is_address
        and field.inside
        and value is not None
        and ins.mnemonic in ("mov", "movabs")
        and not ins.memory
        and destinations[0].width >= 32
    ):
        # A move of 32 bits clears the upper half, so the whole register has
        # the address.
        whole = replace(destinations[0], width=8 * _POINTER_SIZE)
        operand = MemoryAccess(pc_relative_address=LayoutAddress(value))
        return replace(ins, regs_written=(whole,), immediates=(), address_operand=operand)
    width = destinations[0].width if destinations else 8 * _POINTER_SIZE
    return replace(
        ins,
        immediates=(),
        regs_read=(*ins.regs_read, _unknown_register(width)),
    )


def _without_displacement(
    ins: Instruction, field: RelocatedField, value: int | None
) -> Instruction:
    """The instruction with an address, or an unknown one, in its memory operand."""
    unknown = _unknown_register(8 * _POINTER_SIZE)
    is_lea = ins.address_operand is not None

    def change(mem: MemoryAccess) -> MemoryAccess:
        if mem.base is not None and mem.base.implicit:
            return mem
        if field.is_address and field.inside and value is not None and mem.base is None:
            if mem.index is None:
                return replace(mem, displacement=0, pc_relative_address=LayoutAddress(value))
            if not is_lea:
                # An element of a table at the address.
                return mem
        return replace(mem, displacement=0, index=mem.index or unknown, address_unknown=True)

    return replace(_map_memory(ins, change), regs_read=(*ins.regs_read, unknown))


@dataclass
class ObjectUnit:
    """One laid-out object, and the metadata view the runner analyses."""

    path: str
    image: CoffImage
    metadata: dict[str, Any]
    # Functions of the symbol table that have no address in the layout.
    unplaced: list[NotAssessed] = field(default_factory=list)
    # Where each disassembled instruction ends, by its address.
    _ends: dict[int, int] = field(default_factory=dict)
    # The names made up for functions that no symbol names, with the address.
    _made_up: dict[str, int] = field(default_factory=dict)

    @property
    def parsed_obj(self) -> Any:
        return self.image.binary

    @property
    def is_arm64(self) -> bool:
        return self.metadata.get("machine_type_value") == MACHINE_ARM64

    @cached_property
    def memory(self) -> ObjectMemory:
        return ObjectMemory(self.image)

    @cached_property
    def debug_info(self) -> DebugInfo:
        """The object's DWARF information, in the addresses of the layout."""
        extracted = ExtractedSections()
        extracted.format = "coff"
        extracted.arch = "ARM64" if self.is_arm64 else "AMD64"
        for name, data in self.image.debug_sections().items():
            extracted.add(name, data)
        return read_debug_info(self.path, extracted=extracted)

    # Places

    def place(self, address: int | None) -> SectionPlace | None:
        found = self.image.place(address) if address is not None else None
        if found is None:
            return None
        index, offset = found
        return SectionPlace(self.image.section_name(index), index, offset)

    def _detail(self, text: str) -> str:
        """The detail of a not-assessed entry with places in place of addresses."""
        return _ADDRESS_RE.sub(
            lambda match: self.image.describe_address(int(match[0], 16)) or match[0], text
        )

    def rewrite_instruction(self, text: str, address: int) -> str:
        """Disassembly text with places for what the layout put into it.

        A branch or a RIP-relative operand prints the distance to its target,
        which follows from the layout. Any other number is the program's own,
        unless a relocated field of the instruction has it. The text is empty
        when the extent of the instruction is not known.
        """
        end = self._ends.get(address)
        if end is None:
            return ""
        fields = self.image.operand_fields(address, end)
        if self.is_arm64:
            return rewrite_arm64(text, address, fields[0][1] if fields else None, self.image)
        relative = next((found for _, found in fields if found.is_relative), None)

        def target(match: re.Match[str]) -> str:
            distance = match["branch"] or match["operand"] or "0"
            place = (
                self.image.describe_field(relative)
                if relative is not None
                else self.image.describe_address(end + int(distance.replace(" ", ""), 0))
            )
            if place is None:
                return match[0]
            return f"{match['mnemonic']} {place}" if match["branch"] else f"[{place}]"

        text, relative_operands = _RELATIVE_RE.subn(target, text)
        for site, found in fields:
            if not (found.is_relative and relative_operands):
                text = self._with_named_field(text, site, found, end)
        return text

    def _with_named_field(self, text: str, site: int, field: RelocatedField, end: int) -> str:
        """The text with the number of one relocated field named.

        The number of a symbol that is a number itself stays as it is.
        """
        if field.constant and field.is_address:
            return text
        data = self.memory.read_memory(site, field.size)
        if data is None:
            return text
        value = int.from_bytes(data, "little")
        found = [
            match
            for match in _NUMBER_RE.finditer(text)
            if _is_value_of(
                int(match["number"]) * (-1 if match["sign"] == "- " else 1), value, field.size
            )
        ]
        if not found:
            return text
        # The immediate is the last field of the bytes and is printed outside
        # the brackets of a memory operand.
        is_last = site + field.size == end
        bracket = text.rfind("]")
        match = next((m for m in reversed(found) if (m.start() > bracket) == is_last), found[-1])
        sign = "+ " if match["sign"] else ""
        return (
            f"{text[: match.start()]}{sign}{self.image.describe_field(field)}{text[match.end() :]}"
        )

    def _real_name(self, name: str | None) -> str | None:
        """The name unless it was made up from an address of the layout."""
        return name if is_identity_name(name) and name not in self._made_up else None

    def _shown_name(self, name: str) -> str:
        """The name, or the place of a function that has a made-up one."""
        address = self._made_up.get(name)
        return name if address is None else str(self.place(address))

    def _mitigations(self, coverage: dict[str, Any] | None) -> dict[str, Any] | None:
        """The mitigation ratios with places for the functions without a name."""
        if not coverage or not coverage.get("ratios"):
            return coverage
        ratios = {
            name: ratio | {"unprotected": [self._shown_name(f) for f in ratio["unprotected"]]}
            for name, ratio in coverage["ratios"].items()
        }
        return coverage | {"ratios": ratios}

    def _function(self, function: FunctionRef) -> FunctionRef:
        return replace(
            function, name=self._real_name(function.name), place=self.place(function.start)
        )

    def _finding(self, finding: Finding) -> Finding:
        return replace(
            finding,
            function=self._function(finding.function),
            place=self.place(finding.address),
            trace=tuple(
                replace(
                    step,
                    instruction=self.rewrite_instruction(step.instruction, step.address),
                    function_name=self._real_name(step.function_name),
                    place=self.place(step.address),
                    function_place=self.place(step.function_start),
                )
                for step in finding.trace
            ),
        )

    def _coverage(self, record: CoverageRecord) -> CoverageRecord:
        entries = [
            replace(
                item,
                name=self._real_name(item.name) if item.scope == "function" else item.name,
                detail=self._detail(item.detail) if item.detail else item.detail,
                place=self.place(item.address),
            )
            for item in record.not_assessed
        ]
        return replace(
            record,
            functions_known=record.functions_known + len(self.unplaced),
            not_assessed=(*entries, *self.unplaced),
            mitigation_coverage=self._mitigations(record.mitigation_coverage),
        )

    def place_report(self, report: MemorySafetyReport) -> MemorySafetyReport:
        """The report with source positions, and places instead of addresses."""
        report = attach_source_positions(
            report, self.path, reader=lambda *_args, **_options: self.debug_info
        )
        return replace(
            report,
            findings=tuple(self._finding(finding) for finding in report.findings),
            coverage=tuple(self._coverage(record) for record in report.coverage),
            suppressed=tuple(
                replace(
                    item,
                    function_name=self._shown_name(item.function_name),
                    place=self.place(item.address),
                )
                for item in report.suppressed
            ),
        )


def _without_values(entries: Any) -> list[dict[str, Any]]:
    return [
        {key: value for key, value in entry.items() if key not in ("value", "address")}
        for entry in entries or []
        if isinstance(entry, dict)
    ]


def load_object(file_path: str, metadata: Mapping[str, Any]) -> ObjectUnit:
    """Lay out the object ``metadata`` was read from.

    The layout depends on the file alone, so its addresses are those of the
    metadata's ``disassembled_functions``. Raises ``ValueError`` or ``OSError``
    when the file can no longer be laid out.
    """
    image = CoffImage(file_path, dict(metadata), for_analysis=True)
    functions: list[dict[str, Any]] = []
    extents: list[tuple[int, int]] = []
    unplaced: dict[tuple[int, int], NotAssessed] = {}
    sizes = {
        image.start + int(entry["address"], 16): entry["size"]
        for entry in image.function_entries()
        if "discovered" not in entry
    }
    for function in metadata.get("functions") or []:
        index, offset = function["section_index"], function["section_offset"]
        address = image.address_of(index, offset)
        if address is None or address not in sizes:
            unplaced.setdefault(
                (index, offset),
                NotAssessed(
                    scope="function",
                    reason=NotAssessedReason.NOT_DISASSEMBLED,
                    name=function["name"],
                    detail="the object holds no code at this place",
                    place=SectionPlace(str(function.get("section") or ""), index, offset),
                ),
            )
            continue
        functions.append(function | {"address": hex(address), "size": sizes[address]})
        extents.append((address, address + sizes[address]))
    records = dict(metadata.get("disassembled_functions") or {})
    for record in records.values():
        start = int(str(record["address"]), 16)
        if start not in sizes:
            lengths = record.get("instruction_lengths") or []
            extents.append((start, start + sum(lengths)))
    skipped = _functions_with_unknown_operands(image, extents)
    view = {
        **metadata,
        "functions": functions,
        **{key: _without_values(metadata.get(key)) for key in _SYMBOL_LISTS if key in metadata},
        # A function that is not analysed also gives its callers no summary.
        "disassembled_functions": {
            key: record
            for key, record in records.items()
            if int(str(record["address"]), 16) not in skipped
        },
        "disassembly_skipped_functions": [
            {
                "address": hex(start),
                "reason": NotAssessedReason.UNSUPPORTED_INSTRUCTION.value,
                "detail": f"the relocation at {image.describe_address(site)} was not applied, "
                "so an operand is unknown",
            }
            for start, site in skipped.items()
        ],
    }
    # The entries of the metadata name a section and an offset, and their
    # functions are in the disassembly records as well, except for those that
    # were taken out above.
    named = {int(entry["address"], 16) for entry in functions}
    view["discovered_functions"] = [
        {"address": hex(start)} for start in skipped if start not in named
    ]
    ends, made_up = {}, {}
    for record in records.values():
        address = int(str(record["address"]), 16)
        if address not in named:
            made_up[str(record.get("name") or hex(address))] = address
        for length in record.get("instruction_lengths") or []:
            ends[address] = address + length
            address += length
    return ObjectUnit(file_path, image, view, list(unplaced.values()), ends, made_up)


def _functions_with_unknown_operands(
    image: CoffImage, extents: list[tuple[int, int]]
) -> dict[int, int]:
    """The functions that hold an unapplied relocation, with the first such field."""
    ordered = sorted(set(extents))
    starts = [start for start, _ in ordered]
    found: dict[int, int] = {}
    for site in sorted(image.skipped_sites):
        position = bisect.bisect_right(starts, site) - 1
        if position >= 0 and site < ordered[position][1]:
            found.setdefault(starts[position], site)
    return found

# SPDX-License-Identifier: Apache-2.0
"""COFF object file parsing and Beacon Object File recognition.

A COFF object (``.obj``, ``.o`` or a member of a static ``.lib``) is compiler
output that no linker has processed. It has sections, relocations and a symbol
table, but no optional header, no import table and no addresses. Two rules
follow from that, and the whole module keeps to them:

- A symbol value is an offset into the symbol's own section. It is exported
  under ``section`` and ``section_offset``, never as ``address``, because every
  consumer of ``functions`` reads ``address`` as a place in a loaded image.
- Properties that a linker or loader decides (NX, PIE, signing and so on) are
  not answered here at all.

A Beacon Object File (BOF) is an ordinary COFF object written for an in-memory
loader instead of a linker. It names the Windows APIs it needs as
``MODULE$Function`` symbols, a convention called Dynamic Function Resolution,
and calls the loader's own API by fixed names such as ``BeaconPrintf``.
"""

import base64
import binascii
import contextlib
import os
import re
import struct
import warnings
from collections.abc import Iterator
from functools import cached_property
from typing import Any, NamedTuple

import lief

from blint.lib.binary_common import format_symbol_section_index
from blint.lib.utils import (
    decode_lief_name,
    demangle_symbolic_name,
    demangle_symbolic_names,
    enum_to_str,
)
from blint.logger import LOG

COFF_BINARY_TYPE = "COFF"
COFF_EXE_TYPE = "coffobject"
# The value of ``security_properties_scope`` for an unlinked object, whose
# ``security_properties`` block is empty because no property applies.
COFF_SECURITY_SCOPE = "relocatable_object"
COFF_DISASSEMBLY_SKIPPED = "coff_disassembly_not_supported"

# Listing bounds. Large generated objects stay well below both; a table that
# exceeds one is cut there and named in analysis_coverage.degradations.
MAX_COFF_SECTIONS = 262_144
MAX_COFF_SYMBOLS = 1_000_000
# Many records can point at one long string, or at every byte of it, so a small
# file can name gigabytes. A longer name is cut, and once the long names handed
# out add up to several times the string table, the remaining ones read as
# empty. Compilers share strings too, but a name is used a few times only.
MAX_COFF_NAME_BYTES = 64 * 1024
_MAX_NAME_FACTOR = 8
_NAME_SLACK = 4 * 1024 * 1024

# On-disk record sizes from the PE/COFF specification.
_HEADER_SIZE = 20
_BIGOBJ_HEADER_SIZE = 56
_SECTION_HEADER_SIZE = 40
_RELOCATION_SIZE = 10
_BIGOBJ_CLASS_ID = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")
_SCN_UNINITIALIZED_DATA = 0x00000080
_SYM_ABSOLUTE = -1
_CLASS_WEAK_EXTERNAL = 105
# A weak external can name another one as its default.
_MAX_WEAK_HOPS = 8
_SCN_NRELOC_OVFL = 0x01000000
# Section data and relocations of a real object do not overlap, so together
# they claim no more bytes than the file has. A file whose headers claim
# several times its size points many sections at the same bytes, which costs
# LIEF memory out of all proportion to the input.
_MAX_CLAIMED_FACTOR = 4
_CLAIMED_SLACK = 1024 * 1024

# Machine types that need no RuntimeWarning-prone enum lookup when LIEF could
# not parse the file. Spelled the way the PE reader spells ``machine_type``.
_MACHINE_NAMES = {
    0x014C: "I386",
    0x8664: "AMD64",
    0x01C0: "ARM",
    0x01C4: "ARMNT",
    0xAA64: "ARM64",
    0xA641: "ARM64EC",
    0xA64E: "ARM64X",
}

# The complete function list of Cobalt Strike's public ``beacon.h``.
# ``toWideChar`` belongs to it too and is kept apart, because its name is
# generic enough for unrelated code to use.
BEACON_API_NAMES = frozenset(
    {
        "BeaconAddValue",
        "BeaconCleanupProcess",
        "BeaconCloseHandle",
        "BeaconDataExtract",
        "BeaconDataInt",
        "BeaconDataLength",
        "BeaconDataParse",
        "BeaconDataPtr",
        "BeaconDataShort",
        "BeaconDataStoreGetItem",
        "BeaconDataStoreMaxEntries",
        "BeaconDataStoreProtectItem",
        "BeaconDataStoreUnprotectItem",
        "BeaconDisableBeaconGate",
        "BeaconDisableBeaconGateMasking",
        "BeaconDownload",
        "BeaconDuplicateHandle",
        "BeaconEnableBeaconGate",
        "BeaconEnableBeaconGateMasking",
        "BeaconFormatAlloc",
        "BeaconFormatAppend",
        "BeaconFormatFree",
        "BeaconFormatInt",
        "BeaconFormatPrintf",
        "BeaconFormatReset",
        "BeaconFormatToString",
        "BeaconGetCustomUserData",
        "BeaconGetSpawnTo",
        "BeaconGetSyscallInformation",
        "BeaconGetThreadContext",
        "BeaconGetValue",
        "BeaconInformation",
        "BeaconInjectProcess",
        "BeaconInjectTemporaryProcess",
        "BeaconIsAdmin",
        "BeaconOpenProcess",
        "BeaconOpenThread",
        "BeaconOutput",
        "BeaconPrintf",
        "BeaconReadProcessMemory",
        "BeaconRemoveValue",
        "BeaconResumeThread",
        "BeaconRevertToken",
        "BeaconSetThreadContext",
        "BeaconSpawnTemporaryProcess",
        "BeaconUnmapViewOfFile",
        "BeaconUseToken",
        "BeaconVirtualAlloc",
        "BeaconVirtualAllocEx",
        "BeaconVirtualFree",
        "BeaconVirtualProtect",
        "BeaconVirtualProtectEx",
        "BeaconVirtualQuery",
        "BeaconWriteProcessMemory",
    }
)
# The two functions AdaptixC2 documents beyond beacon.h.
ADAPTIX_API_NAMES = frozenset({"AxAddScreenshot", "AxDownloadMemory"})
LOADER_API_NAMES = BEACON_API_NAMES | ADAPTIX_API_NAMES
# Reported beside other evidence, never evidence on their own.
GENERIC_LOADER_API_NAMES = frozenset({"toWideChar"})

IMPORT_PREFIX = "__imp_"
# MODULE$Function. The module starts with a letter or digit, which leaves out
# compiler labels ($LN3), grouped section names (.text$mn), MSVC exception
# tables (__ehhandler$_main) and Itanium or Rust manglings (_ZN..$LT$..). The
# function is a plain C identifier, which leaves out MSVC C++ names, numbered
# locals (state$1) and names with more than one dollar sign.
_DFR_NAME_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9_.\-]*)\$([A-Za-z_][A-Za-z0-9_]*)")
# The Objective-C runtime spells its symbols in the same shape:
# OBJC_CLASS_$_NSObject.
_OBJC_PREFIXES = frozenset({"OBJC_CLASS_", "OBJC_METACLASS_", "OBJC_IVAR_", "OBJC_EHTYPE_"})
_MODULE_EXTENSION_RE = re.compile(r"\.[A-Za-z][A-Za-z0-9]{1,3}$")
_I386_FASTCALL_RE = re.compile(r"@([^@]+)@\d+")
_I386_ARGUMENT_BYTES_RE = re.compile(r"@{1,2}\d+$")


class _CoffHeader(NamedTuple):
    """The header fields read without LIEF."""

    machine: int
    num_sections: int
    num_symbols: int
    section_table: int
    symbol_table: int
    is_bigobj: bool
    # The machine field alone is two bytes, so unrelated data can carry it.
    # The specification keeps the optional header size of an object at zero,
    # and an object without sections holds nothing.
    is_credible: bool


def _read_header(handle) -> _CoffHeader | None:
    handle.seek(0)
    data = handle.read(_BIGOBJ_HEADER_SIZE)
    if len(data) < _HEADER_SIZE:
        return None
    if data[:4] == b"\x00\x00\xff\xff":
        if len(data) < _BIGOBJ_HEADER_SIZE or data[12:28] != _BIGOBJ_CLASS_ID:
            return None
        machine = struct.unpack_from("<H", data, 6)[0]
        num_sections, symbol_table, num_symbols = struct.unpack_from("<III", data, 44)
        return _CoffHeader(
            machine,
            num_sections,
            num_symbols,
            _BIGOBJ_HEADER_SIZE,
            symbol_table,
            True,
            num_sections > 0,
        )
    machine, num_sections, _, symbol_table, num_symbols, optional_size, _ = struct.unpack_from(
        "<HHIIIHH", data
    )
    return _CoffHeader(
        machine,
        num_sections,
        num_symbols,
        _HEADER_SIZE + optional_size,
        symbol_table,
        False,
        optional_size == 0 and num_sections > 0,
    )


def read_coff_header(exe_file: str) -> _CoffHeader | None:
    """The header of a COFF object, or None when the file does not hold one."""
    try:
        if not lief.is_coff(exe_file):
            return None
        with open(exe_file, "rb") as handle:
            header = _read_header(handle)
    except (OSError, TypeError, ValueError, struct.error):
        return None
    return header if header and header.is_credible else None


class SectionHeader(NamedTuple):
    """One section header, with what the file really holds of its claims."""

    index: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    # The bytes of section data that lie in the file.
    available_size: int
    # The first relocation of the section itself, and the number declared.
    relocation_offset: int
    relocation_count: int
    # The whole relocation records that lie in the file.
    available_relocations: int
    flags: int


def read_section_headers(exe_file: str) -> Iterator[SectionHeader]:
    """Yield the section headers of an object, in order.

    Every size a caller may read is cut at the end of the file. A section with
    more than 65534 relocations keeps their count in a leading record, which
    is resolved here and left out of the offset and the count.
    """
    size = os.path.getsize(exe_file)
    with open(exe_file, "rb") as handle:
        header = _read_header(handle)
        if header is None:
            return
        handle.seek(header.section_table)
        length = min(
            header.num_sections * _SECTION_HEADER_SIZE, max(size - header.section_table, 0)
        )
        table = handle.read(length)
        for index in range(len(table) // _SECTION_HEADER_SIZE):
            (
                virtual_address,
                raw_size,
                raw_offset,
                relocation_offset,
                _,
                relocation_count,
                _,
                flags,
            ) = struct.unpack_from("<IIIIIHHI", table, index * _SECTION_HEADER_SIZE + 12)
            if flags & _SCN_NRELOC_OVFL and relocation_count == 0xFFFF:
                handle.seek(relocation_offset)
                first = handle.read(4)
                relocation_count = max(int.from_bytes(first, "little") - 1, 0)
                relocation_offset += _RELOCATION_SIZE
            has_data = raw_offset and not flags & _SCN_UNINITIALIZED_DATA
            yield SectionHeader(
                index + 1,
                virtual_address,
                raw_size,
                raw_offset,
                min(raw_size, max(size - raw_offset, 0)) if has_data else 0,
                relocation_offset,
                relocation_count,
                min(relocation_count, max(size - relocation_offset, 0) // _RELOCATION_SIZE),
                flags,
            )


class CoffSymbol(NamedTuple):
    """One symbol table record. ``SymbolTableReader.name`` decodes its name."""

    raw_name: bytes
    value: int
    section_index: int
    storage_class: int
    auxiliary_count: int


class SymbolTableReader:
    """Reads the symbol table and the string table behind it from the file.

    LIEF finds a long name only when its offset is the start of a string table
    entry, and returns an empty name otherwise. LLVM lets a name share the
    tail of a longer one, so that ``BeaconPrintf`` can point into
    ``__imp_BeaconPrintf``. Relocations name their symbol by its index in the
    table, auxiliary records included, which is how records are read here.
    """

    def __init__(self, exe_file: str, header: _CoffHeader):
        self._exe_file = exe_file
        self._layout = struct.Struct("<8sIiHBB" if header.is_bigobj else "<8sIhHBB")
        self._symbol_table = header.symbol_table
        self._count = header.num_symbols
        self._strings_start = header.num_symbols * self._layout.size
        self._strings: dict[int, str] = {}
        self._name_bytes = 0
        # Whether a name was cut or left out because of the bounds above.
        self.names_truncated = False

    @cached_property
    def _tables(self) -> bytes:
        """The symbol table and the string table that follows it."""
        if self._symbol_table:
            with contextlib.suppress(OSError), open(self._exe_file, "rb") as handle:
                handle.seek(self._symbol_table)
                return handle.read()
        return b""

    def string(self, offset: int) -> str:
        """The string table entry, or part of one, at an offset.

        Callers of the same offset share one string. Each call still counts
        towards the total, because a caller lists the name again.
        """
        if offset < 4:
            return ""
        table_size = max(len(self._tables) - self._strings_start, 0)
        budget = table_size * _MAX_NAME_FACTOR + _NAME_SLACK - self._name_bytes
        if (name := self._strings.get(offset)) is None:
            start = self._strings_start + offset
            limit = min(start + MAX_COFF_NAME_BYTES, len(self._tables))
            end = self._tables.find(b"\0", start, limit + 1)
            if end < 0:
                self.names_truncated |= limit < len(self._tables)
                end = limit
            if end - start > budget:
                self.names_truncated = True
                return ""
            name = self._tables[start:end].decode("utf-8", errors="backslashreplace")
            self._strings[offset] = name
        if len(name) > budget:
            self.names_truncated = True
            return ""
        self._name_bytes += len(name)
        return name

    def section_name(self, name: str) -> str:
        """A section's name, with a string table reference resolved.

        The reference is ``/`` and a decimal offset, or ``//`` and the offset
        in six base64 digits when it needs more than seven decimal ones.
        """
        offset = 0
        if name.startswith("//"):
            with contextlib.suppress(binascii.Error, ValueError):
                digits = base64.b64decode(name[2:].rjust(8, "A"), validate=True)
                offset = int.from_bytes(digits, "big")
        elif name.startswith("/") and name[1:].isdecimal():
            offset = int(name[1:])
        return self.string(offset) or name

    def symbol(self, index: int) -> CoffSymbol | None:
        """The record at an index, or None when the table does not reach it."""
        start = index * self._layout.size
        if not 0 <= index < self._count or start + self._layout.size > len(self._tables):
            return None
        raw_name, value, section_index, _, storage_class, auxiliary_count = (
            self._layout.unpack_from(self._tables, start)
        )
        return CoffSymbol(raw_name, value, section_index, storage_class, auxiliary_count)

    def name(self, symbol: CoffSymbol) -> str:
        """The symbol's name, empty when it lies outside the string table."""
        if symbol.raw_name[:4] == b"\0\0\0\0":
            return self.string(struct.unpack_from("<I", symbol.raw_name, 4)[0])
        return symbol.raw_name.rstrip(b"\0").decode("utf-8", errors="backslashreplace")

    def weak_definition(self, index: int) -> int | None:
        """The index of the default definition of a weak external, or None.

        The auxiliary record of a weak external names the symbol to use when
        no other object defines it. An object that defines a weak function
        points at its own code. For a weak reference, compilers point at an
        absolute symbol of value zero, which is a null address and defines
        nothing.
        """
        for _ in range(_MAX_WEAK_HOPS):
            symbol = self.symbol(index)
            if symbol is None:
                return None
            if symbol.storage_class != _CLASS_WEAK_EXTERNAL or symbol.section_index:
                is_constant = symbol.section_index == _SYM_ABSOLUTE and symbol.value
                return index if symbol.section_index > 0 or is_constant else None
            start = (index + 1) * self._layout.size
            if not symbol.auxiliary_count or start + 4 > len(self._tables):
                return None
            index = struct.unpack_from("<I", self._tables, start)[0]
        return None


def coff_claims_exceed_file(exe_file: str) -> bool:
    """Whether the section headers claim far more bytes than the file has.

    LIEF allocates one object per relocation and per section, so a small file
    whose sections all point at one shared relocation run expands to gigabytes.
    Each claim is first cut at the end of the file, so a truncated but
    otherwise ordinary object is not mistaken for such a file.
    """
    try:
        limit = os.path.getsize(exe_file) * _MAX_CLAIMED_FACTOR + _CLAIMED_SLACK
        claimed = 0
        for section in read_section_headers(exe_file):
            claimed += section.available_size + section.available_relocations * _RELOCATION_SIZE
            if claimed > limit:
                return True
    except (OSError, struct.error):
        return False
    return False


def _set_identity(metadata: dict, exe_file: str, machine_type: str, machine_value: int) -> None:
    metadata["binary_type"] = COFF_BINARY_TYPE
    metadata["exe_type"] = COFF_EXE_TYPE
    metadata["name"] = exe_file
    metadata["machine_type"] = machine_type
    metadata["machine_type_value"] = machine_value
    # An ARM64EC or ARM64X object states the hybrid instruction set directly
    # in its machine field, unlike the images linked from it.
    if machine_type == "ARM64EC":
        metadata["is_arm64ec"] = True
    elif machine_type == "ARM64X":
        metadata["is_arm64x"] = True


def add_unparsed_coff_metadata(exe_file: str, metadata: dict) -> bool:
    """Record a COFF object LIEF could not parse from its header alone.

    Returns False, leaving the metadata untouched, when the file is not
    credibly a COFF object.
    """
    header = read_coff_header(exe_file)
    if header is None:
        return False
    _set_identity(
        metadata,
        exe_file,
        _MACHINE_NAMES.get(header.machine, f"UNKNOWN({header.machine})"),
        header.machine,
    )
    metadata["is_bigobj"] = header.is_bigobj
    metadata["num_sections"] = header.num_sections
    metadata["num_symbols"] = header.num_symbols
    for key in ("sections", "symtab_symbols", "functions", "imports"):
        metadata[key] = []
    metadata["coff_table_status"] = {"sections": "unreadable", "symbols": "unreadable"}
    return True


def add_coff_metadata(exe_file: str, metadata: dict, parsed_obj: lief.COFF.Binary) -> dict:
    """Extract the metadata of a COFF object.

    ``coff_table_status`` names each table that was read only in part
    (``partial``), not at all (``unreadable``) or up to a listing bound
    (``truncated``). It is absent when every table was read whole.

    Args:
        exe_file: The path of the object file.
        metadata: The dictionary to store the metadata in.
        parsed_obj: The parsed COFF object.

    Returns:
        The updated metadata dictionary. It is returned unchanged when the
        file only resembles a COFF object.
    """
    raw_header = read_coff_header(exe_file)
    if raw_header is None:
        return metadata
    reader = SymbolTableReader(exe_file, raw_header)
    status: dict[str, str] = {}
    # Machine types and storage classes that LIEF's enums lack warn once per
    # access and come back as integers, which enum_to_str renders.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", category=RuntimeWarning)
        header = parsed_obj.header
        machine = header.machine
        _set_identity(
            metadata, exe_file, enum_to_str(machine), int(getattr(machine, "value", machine))
        )
        metadata["is_bigobj"] = isinstance(header, lief.COFF.BigObjHeader)
        metadata["num_sections"] = header.nb_sections
        metadata["num_symbols"] = header.nb_symbols
        metadata["time_date_stamps"] = header.timedatestamp
        for key in ("sections", "symtab_symbols", "functions", "imports"):
            metadata[key] = []
        try:
            section_names, code_sections = _add_sections(metadata, parsed_obj, reader, status)
        except (AttributeError, IndexError, RuntimeError, TypeError, ValueError) as e:
            LOG.debug(f"Caught {type(e)}: {e} while reading the sections of {exe_file}.")
            section_names, code_sections = {}, set()
            status["sections"] = "partial" if metadata["sections"] else "unreadable"
        try:
            _add_symbols(metadata, parsed_obj, reader, section_names, code_sections, status)
        except (AttributeError, IndexError, RuntimeError, TypeError, ValueError) as e:
            LOG.debug(f"Caught {type(e)}: {e} while reading the symbols of {exe_file}.")
            status["symbols"] = "partial" if metadata["symtab_symbols"] else "unreadable"
    if status:
        metadata["coff_table_status"] = status
    if bof := recognise_bof(metadata):
        metadata["bof"] = bof
    return metadata


def _add_sections(
    metadata: dict, parsed_obj: lief.COFF.Binary, reader: SymbolTableReader, status: dict[str, str]
) -> tuple[dict[int, str], set[int]]:
    """Add the section list. Returns the names and the code sections by index."""
    names: dict[int, str] = {}
    code_sections: set[int] = set()
    headers = {header.index: header for header in read_section_headers(metadata["name"])}
    parsed_count = len(parsed_obj.sections)
    declared = metadata["num_sections"]
    if parsed_count < declared:
        status["sections"] = "partial" if parsed_count else "unreadable"
    elif parsed_count > MAX_COFF_SECTIONS:
        status["sections"] = "truncated"
    for index, section in enumerate(parsed_obj.sections, start=1):
        if index > MAX_COFF_SECTIONS:
            break
        names[index] = reader.section_name(decode_lief_name(section.name) or "")
        # LIEF lists the alignment field as separate flags, but it is a
        # four-bit number holding the logarithm of the alignment plus one.
        flags = [
            name
            for name in (enum_to_str(c) for c in section.characteristics_lists)
            if not name.startswith("ALIGN_")
        ]
        if "CNT_CODE" in flags or "MEM_EXECUTE" in flags:
            code_sections.add(index)
        entry = {
            "name": names[index],
            "entropy": section.entropy,
            "virtual_size": section.virtual_size,
            "raw_size": section.sizeof_raw_data,
            "characteristics": flags,
        }
        if alignment := (int(section.characteristics) >> 20) & 0xF:
            entry["alignment"] = 1 << (alignment - 1)
        relocation_count = len(section.relocations)
        if section.has_extended_relocations:
            # LIEF lists the leading record, which holds the count itself.
            entry["relocation_count"] = max(relocation_count - 1, 0)
        else:
            entry["relocation_count"] = section.numberof_relocations
        header = headers.get(index)
        if header and header.available_relocations < header.relocation_count:
            status["relocations"] = "partial"
        metadata["sections"].append(entry)
    if reader.names_truncated:
        status.setdefault("sections", "truncated")
        reader.names_truncated = False
    return names, code_sections


def _add_symbols(
    metadata: dict,
    parsed_obj: lief.COFF.Binary,
    reader: SymbolTableReader,
    section_names: dict[int, str],
    code_sections: set[int],
    status: dict[str, str],
) -> None:
    """Add the symbol table, the defined functions and the undefined externals."""
    i386 = metadata["machine_type"] == "I386"
    # Auxiliary records occupy slots of the same table, so the declared count
    # covers both kinds.
    records = 0
    unnamed = False
    rows: list[tuple[int, str, Any]] = []
    for symbol in parsed_obj.symbols:
        if len(rows) >= MAX_COFF_SYMBOLS:
            status["symbols"] = "truncated"
            break
        index = records
        records += 1 + len(symbol.auxiliary_symbols)
        # LIEF's name is not asked for, because it has no length bound.
        record = reader.symbol(index)
        if record and (name := reader.name(record)):
            rows.append((index, name, symbol))
        else:
            # A name that points outside the string table reads as empty.
            unnamed = True
    if reader.names_truncated:
        status["symbols"] = "truncated"
    if "symbols" not in status:
        if metadata["num_symbols"] and not rows:
            status["symbols"] = "unreadable"
        elif records != metadata["num_symbols"] or unnamed:
            status["symbols"] = "partial"
    weak_definitions = {
        index: definition
        for index, _, symbol in rows
        if int(symbol.section_idx) == 0
        and enum_to_str(symbol.storage_class) == "WEAK_EXTERNAL"
        and (definition := reader.weak_definition(index)) is not None
    }
    defaults = set(weak_definitions.values())
    demangled = demangle_symbolic_names(name for _, name, _ in rows)
    for index, raw_name, symbol in rows:
        section_index = int(symbol.section_idx)
        value = int(symbol.value)
        storage_class = enum_to_str(symbol.storage_class)
        complex_type = enum_to_str(symbol.complex_type)
        # A weak external has no section either. It is defined here when its
        # default is, and an import otherwise. An external without a section
        # but with a value is a common block, which this object does define.
        is_weak = storage_class == "WEAK_EXTERNAL"
        definition = reader.symbol(weak_definitions.get(index, -1))
        is_import = section_index == 0 and (
            (is_weak and definition is None) or (storage_class == "EXTERNAL" and not value)
        )
        entry = {
            "name": demangled.get(raw_name, raw_name),
            "value": value,
            "size": int(symbol.size),
            "id": section_names.get(section_index) or format_symbol_section_index(symbol),
            "base_type": enum_to_str(symbol.base_type),
            "complex_type": complex_type,
            "storage_class": storage_class,
            "is_imported": is_import,
        }
        if entry["name"] != raw_name:
            entry["raw_name"] = raw_name
        metadata["symtab_symbols"].append(entry)
        if is_import:
            imported = import_entry(raw_name, i386)
            if is_weak:
                imported["weak"] = True
            metadata["imports"].append(imported)
            continue
        # The compiler's name for the default of a weak function
        # (.weak.name.default.other) would list the function a second time.
        if index in defaults and raw_name.startswith(".weak."):
            continue
        if definition:
            section_index, value = definition.section_index, definition.value
        # Compilers type their functions. Assemblers often do not, so an
        # external symbol in a code section counts as well.
        if section_index > 0 and (
            complex_type == "FUNCTION"
            or (storage_class in ("EXTERNAL", "WEAK_EXTERNAL") and section_index in code_sections)
        ):
            function = {
                "index": len(metadata["functions"]),
                "name": entry["name"],
                "section": section_names.get(section_index, entry["id"]),
                "section_index": section_index,
                "section_offset": value,
            }
            if "raw_name" in entry:
                function["raw_name"] = raw_name
            if entry["size"]:
                function["size"] = entry["size"]
            metadata["functions"].append(function)


def _undecorate_i386(name: str) -> str:
    """Remove the 32-bit x86 calling convention decoration of a C name.

    cdecl is ``_name``, stdcall ``_name@8``, fastcall ``@name@8`` and
    vectorcall ``name@@8``. A C++ name starts with ``?`` and has none.
    """
    if name.startswith("?"):
        return name
    if fastcall := _I386_FASTCALL_RE.fullmatch(name):
        return fastcall.group(1)
    return _I386_ARGUMENT_BYTES_RE.sub("", name.removeprefix("_"))


def split_dynamic_resolution_name(name: str) -> tuple[str, str] | None:
    """Split an undecorated ``MODULE$Function`` name into module and function.

    The module gains ``.dll`` unless it already has an extension, which is
    what a loader passes to LoadLibrary. Returns None for any other name.
    """
    match = _DFR_NAME_RE.fullmatch(name)
    if not match or match[1] in _OBJC_PREFIXES:
        return None
    module, function = match.groups()
    if not _MODULE_EXTENSION_RE.search(module):
        module += ".dll"
    return module, function


def import_entry(raw_name: str, i386: bool) -> dict:
    """The ``imports`` entry of one undefined external symbol.

    An object names no library for an ordinary external, so its entry carries
    the bare function name. Only a Dynamic Function Resolution name states the
    module, and it is rendered ``module::function`` as the PE reader renders an
    import. ``name`` keeps the linkage spelling of a C++ name, so ``::`` in it
    always separates a module; ``short_name`` has the demangled form.
    """
    name = raw_name.removeprefix(IMPORT_PREFIX)
    if i386:
        name = _undecorate_i386(name)
    if resolved := split_dynamic_resolution_name(name):
        module, function = resolved
        return {
            "name": f"{module}::{function}",
            "short_name": function,
            "raw_name": raw_name,
            "module": module,
            "dynamic_function_resolution": True,
        }
    return {
        "name": name,
        "short_name": demangle_symbolic_name(name),
        "raw_name": raw_name,
    }


def recognise_bof(metadata: dict) -> dict | None:
    """The evidence that an object was written for a BOF loader, or None.

    Only undefined symbols are evidence, since a loader's own source defines
    the same names. One of these is required:

    - an exact name from the published loader headers, or
    - an ``__imp_MODULE$Function`` symbol. No import library provides such a
      name, so an ordinary link of the object would fail, or
    - a ``MODULE$Function`` symbol without the import prefix in an object that
      also defines the entry point ``go``. Without the entry point this could
      be an ordinary external of a language that allows ``$`` in names.

    An entry point called ``go`` is reported but proves nothing on its own.
    """
    modules: dict[str, str] = {}
    loader_api: set[str] = set()
    generic_api: set[str] = set()
    resolved_count = 0
    prefixed = False
    for entry in metadata.get("imports") or []:
        if entry.get("dynamic_function_resolution"):
            resolved_count += 1
            modules.setdefault(entry["module"].lower(), entry["module"])
            prefixed = prefixed or entry["raw_name"].startswith(IMPORT_PREFIX)
        elif entry["name"] in LOADER_API_NAMES:
            loader_api.add(entry["name"])
        elif entry["name"] in GENERIC_LOADER_API_NAMES:
            generic_api.add(entry["name"])
    entry_name = "_go" if metadata.get("machine_type") == "I386" else "go"
    entry_function = next(
        (f["name"] for f in metadata.get("functions") or [] if f["name"] == entry_name), None
    )
    basis = []
    if loader_api:
        basis.append("loader_api")
    if prefixed or (resolved_count and (entry_function or loader_api)):
        basis.append("dynamic_function_resolution")
    if not basis:
        return None
    bof: dict[str, Any] = {
        "basis": basis,
        "loader_api": sorted(loader_api | generic_api),
        "resolved_modules": [modules[key] for key in sorted(modules)],
        "resolved_function_count": resolved_count,
    }
    if entry_function:
        bof["entry_function"] = entry_function
    return bof

"""Debug section extraction for every container format blint reads.

The DWARF reader (reader.py) needs the bytes of the .debug_* sections and
nothing else from the container. lief already parsed the binary and holds
those bytes, so this module only maps each format's naming scheme onto the
DWARF names pyelftools expects and undoes the compression the linkers
apply: zlib in the ELF style (SHF_COMPRESSED with an Elf(32|64)_Chdr) and
in the legacy .zdebug_* style. WebAssembly has no lief parser, so its
custom sections are read straight from the module headers.
"""

from __future__ import annotations

import io
import os
import struct
import zlib
from pathlib import Path
from typing import Any

import lief

from blint.lib.pe_debug import _entry_payload, parse_codeview_payload
from blint.logger import LOG

try:  # zstd-compressed sections stay optional: report them undecoded
    import zstandard
except ImportError:  # pragma: no cover - depends on the environment
    zstandard = None

# ELF section flags and compression header types.
SHF_COMPRESSED = 0x800
ELFCOMPRESS_ZLIB = 1
ELFCOMPRESS_ZSTD = 2

MAGIC_ELF = b"\x7fELF"
MAGIC_WASM = b"\x00asm"
MAGIC_PE = b"MZ"

# Mach-O section names are 16 characters, so dwarf names are clipped and
# prefixed with "__": ".debug_str_offsets" ships as "__debug_str_offs".
MACHO_SECTION_NAMES = {
    "__debug_str_offs": ".debug_str_offsets",
}

DEBUG_SECTION_PREFIXES = (".debug_", ".zdebug_")


def _max_section_bytes() -> int:
    """The most bytes one debug section may decompress to.

    The compression headers state the decompressed size, but a hostile file
    can state anything, so the size is also capped. 0 means no cap beyond the
    header's own size.
    """
    try:
        value = int(os.getenv("BLINT_MAX_DEBUG_SECTION_BYTES", ""))
    except ValueError:
        return 1 << 30
    return value if value >= 0 else 1 << 30


def _inflate(name: str, body: bytes, declared: int, method: str) -> tuple[bytes, dict | None]:
    """Decompress at most the declared size, within the section cap.

    A stream that would produce more than the header says, or more than the
    cap, is refused instead of being decompressed into memory.
    """
    cap = _max_section_bytes()
    limit = min(declared, cap) if cap else declared
    if declared > limit:
        return b"", {"section": name, "error": f"declared size {declared} exceeds the {cap}-byte section cap"}
    try:
        if method == "zlib":
            inflater = zlib.decompressobj()
            data = inflater.decompress(body, limit + 1)
        else:
            with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(body)) as reader:
                data = reader.read(limit + 1)
    except zlib.error as e:
        return b"", {"section": name, "error": f"zlib: {e}"}
    except Exception as e:  # zstandard.ZstdError, when the module is present
        return b"", {"section": name, "error": f"{method}: {e}"}
    if len(data) > declared:
        return b"", {"section": name, "error": f"{method}: stream is larger than its declared size {declared}"}
    return data, None


def detect_format(path: str) -> str:
    """The container format from the file's magic, without parsing it."""
    try:
        with open(path, "rb") as handle:
            magic = handle.read(16)
    except OSError:
        return "unknown"
    if magic[:4] == MAGIC_ELF:
        return "elf"
    if magic[:4] == MAGIC_WASM:
        return "wasm"
    if magic[:2] == MAGIC_PE:
        return "pe"
    if len(magic) >= 4:
        mh_magic = struct.unpack("<I", magic[:4])[0]
        if mh_magic in (0xFEEDFACE, 0xFEEDFACF, 0xCAFEBABE, 0xBEBAFECA):
            return "macho"
    return "unknown"


def decompress_section(
    name: str,
    data: bytes,
    compressed: bool | None = None,
    elf64: bool = True,
    little_endian: bool = True,
) -> tuple[str, bytes, dict | None]:
    """Return (dwarf_name, decompressed_bytes, error) for one section.

    compressed is the SHF_COMPRESSED flag for ELF sections, or None for
    formats that do not compress their debug sections. elf64 and
    little_endian select the layout of the ELF compression header, whose
    fields follow the file's byte order. error is None unless the
    compression could not be undone; the caller records it and keeps
    reading the other sections.
    """
    if name.startswith(".zdebug_"):
        # Legacy zlib-gnu style: "ZLIB", then the uncompressed size, big
        # endian, then the zlib stream.
        if len(data) >= 12 and data[:4] == b"ZLIB":
            declared = struct.unpack_from(">Q", data, 4)[0]
            inflated, error = _inflate(name, data[12:], declared, "zlib")
            if error:
                return name, b"", error
            return ".debug_" + name[len(".zdebug_"):], inflated, None
        return name, b"", {"section": name, "error": "zdebug magic missing"}
    if not compressed:
        return name, data, None
    header_size = 24 if elf64 else 12
    if len(data) < header_size:
        return name, b"", {"section": name, "error": "compression header unreadable"}
    order = "<" if little_endian else ">"
    ch_type = struct.unpack_from(order + "I", data, 0)[0]
    # Elf64_Chdr: type, reserved, size, alignment; Elf32_Chdr: type, size, alignment.
    declared = struct.unpack_from(order + ("Q" if elf64 else "I"), data, 8 if elf64 else 4)[0]
    body = data[header_size:]
    if ch_type == ELFCOMPRESS_ZLIB:
        inflated, error = _inflate(name, body, declared, "zlib")
        return (name, b"", error) if error else (name, inflated, None)
    # ELFCOMPRESS_ZSTD. The zstandard module is optional: a zstd section in
    # a binary the user scans is reported as not decoded instead of adding
    # a dependency to every install.
    if ch_type != ELFCOMPRESS_ZSTD:
        return name, b"", {"section": name, "error": f"unknown compression type {ch_type}"}
    if zstandard is None:
        return name, b"", {"section": name, "error": "zstd section not decoded (zstandard module not installed)"}
    inflated, error = _inflate(name, body, declared, "zstd")
    return (name, b"", error) if error else (name, inflated, None)


class ExtractedSections:
    """What one container yielded for the DWARF reader."""

    def __init__(self) -> None:
        self.sections: dict[str, bytes] = {}
        self.format: str = "unknown"
        self.arch: str = ""
        self.little_endian: bool = True
        self.address_size: int = 8
        self.build_id: str | None = None
        self.gnu_debuglink: tuple[str, int] | None = None
        self.uuid: bytes | None = None
        self.codeview: dict | None = None
        self.errors: list[dict] = []
        # The file the sections came from: the binary itself, or the
        # separate debug file / dSYM image a lookup found.
        self.source_file: str | None = None

    def add(self, name: str, data: bytes, compressed: bool | None = None) -> None:
        name, data, error = decompress_section(
            name,
            data,
            compressed,
            elf64=self.address_size == 8,
            little_endian=self.little_endian,
        )
        if error:
            self.errors.append(error)
            LOG.debug(f"Debug section {name} not read: {error['error']}")
        if data:
            self.sections[name] = data


def _elf_container(path: str, lief_obj: Any) -> lief.ELF.Binary:
    if isinstance(lief_obj, lief.ELF.Binary):
        return lief_obj
    return lief.parse(path)


def extract_elf(path: str, lief_obj: Any = None, want_links: bool = False) -> ExtractedSections:
    """The debug sections of an ELF file, decompressed.

    want_links also collects the .gnu_debuglink contents and the
    .note.gnu.build-id description, which the separate-debug-file lookup
    needs; a plain read skips them.
    """
    out = ExtractedSections()
    out.format = "elf"
    parsed_obj = _elf_container(path, lief_obj)
    if not parsed_obj or isinstance(parsed_obj, lief.lief_errors):
        out.errors.append({"section": ".debug_info", "error": "lief parse failed"})
        return out
    header = parsed_obj.header
    try:
        relocatable = header.file_type == lief.ELF.Header.FILE_TYPE.REL
    except AttributeError:
        relocatable = False
    if relocatable:
        # The debug sections of an object file still need their relocations
        # applied; read without them, every string and address would be wrong.
        out.errors.append(
            {"section": ".debug_info", "error": "relocatable object: relocations are not applied, so it is not read"}
        )
        return out
    try:
        identity = bytes(header.identity)
        out.address_size = 8 if identity[4] == 2 else 4
        out.little_endian = identity[5] == 1
        out.arch = str(header.machine_type).rsplit(".", maxsplit=1)[-1]
    except (AttributeError, TypeError, ValueError, IndexError):
        pass
    for section in parsed_obj.sections:
        name = section.name or ""
        if not name.startswith(DEBUG_SECTION_PREFIXES):
            if want_links and name == ".gnu_debuglink":
                try:
                    out.gnu_debuglink = _parse_gnu_debuglink(bytes(section.content), out.little_endian)
                except (AttributeError, TypeError, ValueError):
                    pass
            continue
        try:
            content = bytes(section.content)
        except (AttributeError, TypeError, ValueError) as e:
            out.errors.append({"section": name, "error": f"lief content: {e}"})
            continue
        out.add(name, content, compressed=bool(int(section.flags) & SHF_COMPRESSED))
    if want_links:
        out.build_id = elf_build_id(parsed_obj)
    return out


def elf_build_id(parsed_obj: lief.ELF.Binary) -> str | None:
    """The GNU build id, as lowercase hex.

    The .note.gnu.build-id section is read first, from its own bytes: lief
    misplaces a note that sits outside a PT_NOTE segment (one a
    post-processing step added). The parsed notes answer when the section
    is missing, as in a file whose section headers were stripped.
    """
    try:
        little_endian = bytes(parsed_obj.header.identity)[5] == 1
        for section in parsed_obj.sections:
            if (section.name or "") == ".note.gnu.build-id":
                found = _parse_build_id_note(bytes(section.content), little_endian)
                if found:
                    return found
    except (AttributeError, TypeError, ValueError, IndexError):
        pass
    try:
        notes = parsed_obj.notes
        if not isinstance(notes, lief.lief_errors):
            for note in notes:
                if note.type == lief.ELF.Note.TYPE.GNU_BUILD_ID:
                    description = bytes(note.description)
                    if description:
                        return description.hex()
    except (AttributeError, TypeError, ValueError):
        pass
    return None


def _parse_build_id_note(data: bytes, little_endian: bool = True) -> str | None:
    """The description of a GNU build-id note, given the raw section.

    A note is three words (name size, description size, type), the name
    padded to four bytes, then the description; the words follow the
    file's byte order. The GNU build id is note type 3 under the name
    "GNU".
    """
    if len(data) < 16:
        return None
    order = "<" if little_endian else ">"
    name_size, desc_size, note_type = struct.unpack_from(order + "III", data, 0)
    if note_type != 3 or name_size != 4 or data[12:16] != b"GNU\x00":
        return None
    offset = 12 + ((name_size + 3) & ~3)
    if offset + desc_size > len(data):
        return None
    return data[offset : offset + desc_size].hex()


def _parse_gnu_debuglink(data: bytes, little_endian: bool = True) -> tuple[str, int] | None:
    """The (name, crc32) pair a .gnu_debuglink section carries.

    The name is NUL-terminated and padded to a four-byte boundary; the CRC
    follows in the file's byte order, the way the linker wrote it.
    """
    end = data.find(b"\x00")
    if end <= 0:
        return None
    name = data[:end].decode("utf-8", errors="replace")
    crc_offset = (end + 4) & ~3
    if len(data) < crc_offset + 4:
        return None
    order = "<" if little_endian else ">"
    crc = struct.unpack_from(order + "I", data, crc_offset)[0]
    return name, crc


MACHO_DWARF_SEGMENT = "__DWARF"


def extract_macho_slice(slice_obj: lief.MachO.Binary) -> ExtractedSections:
    """The debug sections of one Mach-O slice's __DWARF segment."""
    out = ExtractedSections()
    out.format = "macho"
    out.address_size = 8 if _cpu_is_64(slice_obj) else 4
    try:
        if slice_obj.uuid and getattr(slice_obj.uuid, "uuid", None):
            out.uuid = bytes(slice_obj.uuid.uuid)
    except (AttributeError, TypeError, ValueError):
        pass
    try:
        for section in slice_obj.sections:
            name = section.name or ""
            if not name.startswith("__debug_"):
                continue
            try:
                segment = section.segment_name or ""
            except (AttributeError, TypeError, ValueError):
                segment = MACHO_DWARF_SEGMENT
            if segment and segment != MACHO_DWARF_SEGMENT:
                continue
            content = bytes(section.content)
            if not content:
                continue
            out.add(MACHO_SECTION_NAMES.get(name, ".debug_" + name[len("__debug_"):]), content)
    except (AttributeError, TypeError, ValueError) as e:
        out.errors.append({"section": "__DWARF", "error": f"lief content: {e}"})
    return out


def _cpu_is_64(slice_obj: lief.MachO.Binary) -> bool:
    """True for the 64-bit Mach-O cpu types (x86_64 and the arm64 family)."""
    try:
        cpu_type = int(slice_obj.header.cpu_type)
    except (AttributeError, TypeError, ValueError):
        return True
    return cpu_type in (0x01000007, 0x0100000C, 0x0100000B, 0x0200000C)


def extract_pe(path: str, lief_obj: Any = None) -> ExtractedSections:
    """The DWARF sections of a PE built with debug information.

    PE section names longer than eight characters live in the COFF string
    table and lief reports them as "/<offset>", so the table is read here
    to recover names such as ".debug_line_str". The CodeView record of the
    debug directory (path, GUID, age) is returned as well; PDB contents are
    a separate reader.
    """
    out = ExtractedSections()
    out.format = "pe"
    parsed_obj = lief_obj if isinstance(lief_obj, lief.PE.Binary) else lief.PE.parse(path)
    if not parsed_obj or isinstance(parsed_obj, lief.lief_errors):
        out.errors.append({"section": ".debug_info", "error": "lief parse failed"})
        return out
    try:
        machine = int(parsed_obj.header.machine)
        out.address_size = 8 if machine in (0x8664, 0xAA64) else 4
        out.arch = {0x14C: "I386", 0x8664: "AMD64", 0xAA64: "ARM64", 0x1C0: "ARMNT"}.get(machine, str(machine))
    except (AttributeError, TypeError, ValueError):
        pass
    resolve_name = _pe_long_name_resolver(parsed_obj, path)
    for section in parsed_obj.sections:
        name = section.name or ""
        if name.startswith("/") and name[1:].isdigit():
            name = resolve_name(name)
        if not name.startswith(".debug_"):
            continue
        try:
            content = bytes(section.content)
        except (AttributeError, TypeError, ValueError) as e:
            out.errors.append({"section": name, "error": f"lief content: {e}"})
            continue
        if content:
            out.add(name, content)
    out.codeview = _pe_codeview(parsed_obj, path)
    return out


def _pe_long_name_resolver(parsed_obj: lief.PE.Binary, path: str):
    """Resolve "/<offset>" section names against the COFF string table.

    The string table follows the COFF symbol table, whose file offset the
    COFF header carries (the linker writes it even for images with no
    symbols). When that pointer is absent the table sits right after the
    section headers. An unresolvable name is returned unchanged, so a
    damaged table costs nothing but the long section names.
    """
    table = b""
    try:
        data = Path(path).read_bytes()
        pe_off = int(parsed_obj.dos_header.addressof_new_exeheader)
        _machine, nsec, _ts, symptr, nsyms, opt_size, _chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
        table_off = symptr + nsyms * 18 if symptr else pe_off + 24 + opt_size + nsec * 40
        if table_off + 4 <= len(data):
            size = struct.unpack_from("<I", data, table_off)[0]
            size = min(size, len(data) - table_off)
            table = data[table_off : table_off + size] if size >= 4 else b""
    except (OSError, AttributeError, TypeError, ValueError, struct.error):
        table = b""

    def resolve(name: str) -> str:
        if not table:
            return name
        try:
            offset = int(name[1:])
        except ValueError:
            return name
        end = table.find(b"\x00", offset)
        if end < 0:
            return name
        return table[offset:end].decode("utf-8", errors="replace") or name

    return resolve


def _pe_codeview(parsed_obj: lief.PE.Binary, path: str) -> dict | None:
    """The first CodeView record of the debug directory, decoded."""
    try:
        if not parsed_obj.has_debug:
            return None
        entries = list(parsed_obj.debug)
    except (AttributeError, TypeError, ValueError):
        return None
    for entry in entries:
        try:
            if int(entry.type.value) != 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
                continue
        except (AttributeError, TypeError, ValueError):
            continue
        codeview = parse_codeview_payload(_entry_payload(entry, path))
        if codeview.get("pdb_path"):
            return codeview
    return None


def extract_wasm(path: str) -> ExtractedSections:
    """The .debug_* custom sections of a WebAssembly module.

    The module headers are read directly: custom sections are a type byte,
    a LEB128 payload size, a LEB128 name length and the name. The DWARF of
    a wasm module addresses code by its offset, which is also what the
    line table rows carry, so no address translation applies.
    """
    out = ExtractedSections()
    out.format = "wasm"
    out.arch = "wasm32"
    out.address_size = 4
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        out.errors.append({"section": ".debug_info", "error": f"read: {e}"})
        return out
    pos = 8  # the module header (\0asm + version)
    limit = len(data)
    while pos < limit:
        section_id = data[pos]
        pos += 1
        try:
            size, body_pos = _leb128_unsigned(data, pos)
        except (ValueError, IndexError):
            out.errors.append({"section": ".debug_info", "error": "wasm section size truncated"})
            return out
        body_end = body_pos + size
        if body_end > limit:
            out.errors.append({"section": ".debug_info", "error": "wasm section extends past end of file"})
            return out
        if section_id == 0:
            try:
                name_len, name_pos = _leb128_unsigned(data, body_pos)
                name_end = name_pos + name_len
                if name_end <= body_end:
                    name = data[name_pos:name_end].decode("utf-8", errors="replace")
                    if name.startswith(".debug_"):
                        out.add(name, data[name_end:body_end])
            except (ValueError, IndexError):
                out.errors.append({"section": ".debug_info", "error": "wasm custom section name truncated"})
                return out
        pos = body_end
    return out


def _leb128_unsigned(data: bytes, pos: int) -> tuple[int, int]:
    """One unsigned LEB128 value and the position past it."""
    result = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("LEB128 too long")

"""ELF parsing: headers, segments, dynamic entries and layout anomalies.

Split out of ``binary.py``; imports only ``binary_common`` (and, for the
rdata symbol reader the ELF path reuses, ``binary_pe``), never the
orchestrator that imports it.
"""

# pylint: disable=too-many-lines,consider-using-f-string
import contextlib
import os
import re
import struct
import warnings
from collections.abc import Iterable, Mapping

import lief

from blint.lib.absint import _IMM, _parse_immediate
from blint.lib.binary_common import (
    ADDRESS_FMT,
    ELF_STACK_CHK_SYMBOLS,
    ENTRY_POINT_SECTIONS,
    LINK_CLOSURE_ROOT,
    LINK_CLOSURE_SEARCH_PATHS,
    RESOLVE_LINK_CLOSURE,
    SHF_EXECINSTR,
    _rwx_permissions_str,
    attach_bundle_deps_json,
    consolidate_dlopen_dependencies,
    detect_exe_type,
    parse_functions,
    parse_go_buildinfo,
    parse_graalvm_sbom,
    parse_notes,
    parse_overlay,
    parse_relro,
    parse_rust_buildinfo,
    parse_strings,
    parse_symbols,
)
from blint.lib.binary_macho import (  # noqa: F401
    _macho_address_to_virtual,
    _macho_arch_name,
    _macho_code_signature_block,
    _macho_content_segment_ranges,
    _macho_count,
    _macho_has_pac,
    _macho_imagebase_or_zero,
    _macho_is_signed,
    _macho_security_properties,
    _macho_signature_blob,
    _macho_signature_data_offset,
    _macho_signature_file_offset,
    _macho_slice_signature,
    _macho_slice_summary,
    _macho_symbol_signals,
    _macho_symtab_has_canary,
    _macho_symtab_has_names,
    _normalize_macho_function_list,
    _parse_macho,
    add_mach0_build_metadata,
    add_mach0_commands,
    add_mach0_functions,
    add_mach0_header_data,
    add_mach0_libraries,
    add_mach0_metadata,
    add_mach0_signature,
    add_mach0_versions,
    merge_macho_function_starts,
    merge_macho_objc_functions,
    parse_mach0_wx_segments,
    parse_macho_symbols,
)
from blint.lib.binary_pe import (  # noqa: F401
    _get_unwind_reg_name,
    _parse_unwind_flags,
    _parse_x64_opcode,
    _parse_x64_unwind_info,
    _pe_data_section_bytes,
    _pe_has_canary,
    _pe_section_bytes,
    _pointer_string_resolver,
    add_pe_header_data,
    add_pe_metadata,
    add_pe_optional_headers,
    add_rdata_symbols,
    parse_pe_authenticode,
    parse_pe_data,
    parse_pe_exceptions,
    parse_pe_exports,
    parse_pe_imports,
    parse_pe_load_config,
    parse_pe_symbols,
    parse_pe_wx_sections,
    process_pe_resources,
    process_pe_signature,
)
from blint.lib.binary_wasm import (  # noqa: F401
    build_wasm_callgraph,
    is_wasm_file,
    parse_wasm_metadata,
    trim_wasm_instruction_streams,
)
from blint.lib.elf_abi import analyze_elf_abi
from blint.lib.elf_dlopen import recover_runtime_dependencies, summarize_runtime_loading
from blint.lib.elf_linkmap import elf_dynamic_symbols, resolve_link_closure
from blint.lib.framework_ident import attach_frameworks
from blint.lib.jni import parse_static_jni_surface
from blint.lib.pe_dotnet_shape import read_native_bundle_deps
from blint.lib.utils import (
    demangle_symbolic_name,
    enum_to_str,
)
from blint.logger import LOG

# Bionic ELF facts (02/A). Every constant is confirmed at a named tag, not
# copied: the DT_ANDROID_* tags from bionic's elf.h (NDK r28.2 sysroot
# usr/include/elf.h lines 235-253, identical in AOSP bionic
# libc/include/elf.h), the memtag note bits and the AArch64 GNU-property
# bits from LLVM llvm/include/llvm/BinaryFormat/ELF.h lines 1826-1873,
# which is what lld encodes from and llvm-readelf decodes with.
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_AARCH64_FEATURE_1_BTI = 1 << 0
GNU_PROPERTY_AARCH64_FEATURE_1_PAC = 1 << 1
GNU_PROPERTY_AARCH64_FEATURE_1_GCS = 1 << 2
NT_MEMTAG_LEVEL_NONE = 0
NT_MEMTAG_LEVEL_ASYNC = 1
NT_MEMTAG_LEVEL_SYNC = 2
NT_MEMTAG_LEVEL_MASK = 3
NT_MEMTAG_HEAP = 4
NT_MEMTAG_STACK = 8

# Branch-protection and CFI markings for every ELF of an architecture that
# defines them. Each constant comes from the ABI document that defines it:
# - PAuth ABI Extension to ELF for the Arm 64-bit Architecture
#   (pauthabielf64, ARM-software/abi-aa), section "ELF Marking > Default
#   Marking Schema": GNU_PROPERTY_AARCH64_FEATURE_PAUTH is 0xc0000001 and its
#   pr_data is two 64-bit words, the platform identifier then the version.
# - MemTag ABI Extension to ELF for the Arm 64-bit Architecture
#   (memtagabielf64, ARM-software/abi-aa), section "Dynamic Section":
#   DT_AARCH64_MEMTAG_MODE (0x70000009; 0 means synchronous, 1 asynchronous;
#   honoured on the main executable only), DT_AARCH64_MEMTAG_HEAP
#   (0x7000000b) and DT_AARCH64_MEMTAG_STACK (0x7000000c), whose value is 1
#   when the feature is requested and 0 when not (lld writes both whenever a
#   mode is set, and llvm-readelf prints them as Enabled or Disabled), and
#   DT_AARCH64_MEMTAG_GLOBALS (0x7000000d), which points at the
#   tagged-globals table.
# - RISC-V ELF psABI (riscv-non-isa/riscv-elf-psabi-doc), section
#   "GNU_PROPERTY_RISCV_FEATURE_1_AND": pr_type 0xc0000000 with a 32-bit
#   value, bit 0 CFI_LP_UNLABELED (Zicfilp landing pads with all labels 0),
#   bit 1 CFI_SS (Zicfiss shadow stack) and bit 2 CFI_LP_FUNC_SIG (Zicfilp
#   landing pads labelled with the function signature). The linker ANDs the
#   value over every input, like the AArch64 one.
GNU_PROPERTY_AARCH64_FEATURE_PAUTH = 0xC0000001
GNU_PROPERTY_RISCV_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED = 1 << 0
GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS = 1 << 1
GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG = 1 << 2
DT_AARCH64_MEMTAG_MODE = "AARCH64_MEMTAG_MODE"
DT_AARCH64_MEMTAG_HEAP = "AARCH64_MEMTAG_HEAP"
DT_AARCH64_MEMTAG_STACK = "AARCH64_MEMTAG_STACK"
DT_AARCH64_MEMTAG_GLOBALS = "AARCH64_MEMTAG_GLOBALS"
DF_TEXTREL = 0x4
PAGE_16K = 16384

# Sanitizer runtime evidence (02/A): the NDK links the sanitizer runtime
# statically into the shipped .so, so the markers appear both as imports
# (__hwasan_init) and defined exports (__asan_report_*); matching the
# dynamic symbol table either way is the fact. __cfi_check is the CFI
# instrumentation entry point a -fsanitize-cfi build defines.
SANITIZER_PREFIXES = {
    "hwasan": "__hwasan_",
    "asan": "__asan_",
    "ubsan": "__ubsan_",
    "tsan": "__tsan_",
    "msan": "__msan_",
}
CFI_SYMBOL = "__cfi_check"

# Clang's single-DSO CFI names its jump-table thunks ``<function>.cfi``;
# ``__cfi_check`` (the cross-DSO entry point the NDK emits) does not exist
# in a plain ``clang -fsanitize=cfi`` build, so the suffix is the other
# half of the CFI evidence.
CFI_JUMP_TABLE_SUFFIX = ".cfi"

# x86 CET evidence lives in the same .note.gnu.property the AArch64 reader
# decodes: GNU_PROPERTY_X86_FEATURE_1_AND (0xc0000002 in LLVM's ELF.h) with
# IBT at bit 0 and SHSTK at bit 1. lief decodes the note into
# NoteGnuProperty.X86Features features, so the bits are read through lief
# rather than re-parsed from the description bytes.
_X86_MACHINE_TYPES = {"X86_64", "I386", "AMD64"}

# kCFI leaves no note; its evidence is the check before each indirect call
# (LLVM's KCFI lowering): x86-64 and AArch64 are the targets the LLVM
# ControlFlowIntegrity documentation names for -fsanitize=kcfi, RISC-V the
# one the AOSP kernel-CFI page names. The 32-bit x86 target is not supported.
_KCFI_MACHINE_TYPES = {"X86_64", "AARCH64", "RISCV"}

# glibc's stdio entry points that a C build at _FORTIFY_SOURCE=2 or higher
# routes through their ``__*_chk`` wrapper unconditionally (the wrapper
# takes a flag, not an object size). The size-checked calls (strcpy,
# snprintf, memcpy...) are not used: the compiler keeps the plain call
# whenever the destination size is unknown, so importing them says nothing
# about the build.
GLIBC_ALWAYS_FORTIFIED_IMPORTS = {
    "printf",
    "fprintf",
    "vprintf",
    "vfprintf",
    "dprintf",
    "vdprintf",
}

# The names compiler_rt gives sanitizer interception bodies and their
# trampolines: the INTERCEPTOR macro's `__interceptor_<name>` (three
# underscores when the name itself starts with two, as in
# `__interceptor___fprintf_chk`) and the `__interception::real_<name>`
# pointers. A statically linked runtime re-points libc's own wrappers at
# them, so a call whose target carries one is runtime plumbing.
SANITIZER_RUNTIME_PREFIXES = ("__interceptor_", "___interceptor", "__interception::")

_AARCH64_FEATURE_NAMES = {
    GNU_PROPERTY_AARCH64_FEATURE_1_BTI: "BTI",
    GNU_PROPERTY_AARCH64_FEATURE_1_PAC: "PAC",
    GNU_PROPERTY_AARCH64_FEATURE_1_GCS: "GCS",
}


_RISCV_CFI_FEATURE_NAMES = {
    GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED: "landing_pad_unlabeled",
    GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS: "shadow_stack",
    GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG: "landing_pad_func_sig",
}


def parse_elf_wx_segments(parsed_obj: lief.ELF.Binary) -> list[dict]:
    """Collects the loadable ELF segments mapped both writable and executable.

    The GNU stack is deliberately excluded: an executable ``PT_GNU_STACK`` is
    already reported as a missing-NX finding, so covering it here would report
    the same defect twice.

    Args:
        parsed_obj: The parsed ELF binary.

    Returns:
        A list of segment descriptors with a name, normalized permissions and
        the load address, usable as evidence for the W^X check.
    """
    wx_segments: list[dict] = []
    segments = getattr(parsed_obj, "segments", None)
    if not segments or isinstance(segments, lief.lief_errors):
        return wx_segments
    with contextlib.suppress(AttributeError, TypeError):
        for index, segment in enumerate(segments):
            if segment.type != lief.ELF.Segment.TYPE.LOAD:
                continue
            writable = segment.has(lief.ELF.Segment.FLAGS.W)
            executable = segment.has(lief.ELF.Segment.FLAGS.X)
            if writable and executable:
                wx_segments.append(
                    {
                        "name": f"PT_LOAD[{index}]",
                        "permissions": _rwx_permissions_str(
                            segment.has(lief.ELF.Segment.FLAGS.R), writable, executable
                        ),
                        "virtual_address": ADDRESS_FMT.format(segment.virtual_address).strip(),
                    }
                )
    return wx_segments


def _elf_section_flags(section) -> int:
    """Return a section's raw ``sh_flags``, or 0 when lief cannot supply it."""
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        return int(section.flags)
    return 0


def parse_elf_entry_point_section(parsed_obj: lief.ELF.Binary) -> str:
    """Return the name of the section containing ``e_entry``.

    PE metadata has carried ``entry_point_section`` for some time; this is the
    ELF counterpart, and the raw material for the entry-point coherence
    review. An empty string means the entry address falls in no section at
    all — which is itself the strongest form of the anomaly, so callers must
    distinguish "no section" from "not computed".
    """
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        entrypoint = int(parsed_obj.header.entrypoint)
        if not entrypoint:
            return ""
        for section in parsed_obj.sections:
            start = int(section.virtual_address)
            size = int(section.size)
            if start and size and start <= entrypoint < start + size:
                return section.name
    return ""


def parse_elf_segments_summary(parsed_obj: lief.ELF.Binary) -> list[dict]:
    """Summarize every ELF program header, in program-header-table order.

    ELF metadata previously recorded only ``numberof_segments``, which is
    exactly the field an implant leaves untouched when it retypes a spare
    header in place. Exporting the table itself makes the change visible to a
    consumer diffing two builds of the same binary, and gives the layout
    reviews their evidence.
    """
    summary: list[dict] = []
    segments = getattr(parsed_obj, "segments", None)
    if not segments or isinstance(segments, lief.lief_errors):
        return summary
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        for index, segment in enumerate(segments):
            summary.append(
                {
                    "index": index,
                    "type": enum_to_str(segment.type),
                    "permissions": _rwx_permissions_str(
                        segment.has(lief.ELF.Segment.FLAGS.R),
                        segment.has(lief.ELF.Segment.FLAGS.W),
                        segment.has(lief.ELF.Segment.FLAGS.X),
                    ),
                    "file_offset": int(segment.file_offset),
                    "file_size": int(segment.physical_size),
                    "virtual_address": ADDRESS_FMT.format(segment.virtual_address).strip(),
                    "virtual_size": int(segment.virtual_size),
                }
            )
    return summary


def _elf_notes_without_note_segment(parsed_obj: lief.ELF.Binary) -> list[dict]:
    """Allocated ``.note.*`` sections in a file that has no ``PT_NOTE`` at all.

    The loader reaches notes through ``PT_NOTE``; the section headers are for
    tools. Retyping the file's only ``PT_NOTE`` header into a ``PT_LOAD``
    therefore costs the attacker nothing at run time while leaving the note
    sections themselves in place, mapped, and unreachable as notes. A
    toolchain does not produce that state: it emits the segment and the
    sections together.

    The condition is deliberately "no ``PT_NOTE`` whatsoever", not "this
    section is uncovered". The Go linker legitimately emits a ``PT_NOTE``
    spanning only ``.note.go.buildid`` and leaves the adjacent
    ``.note.gnu.build-id`` outside it, so per-section coverage fires on every
    Go binary. The cost of the narrower rule is that a file with two
    ``PT_NOTE`` headers, one of them repurposed, is missed — worth paying,
    since the alternative is a rule nobody can leave enabled.

    Only ``SHF_ALLOC`` note sections count. Non-allocated notes are
    legitimately outside the load image and were never covered by a segment.
    """
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        if any(segment.type == lief.ELF.Segment.TYPE.NOTE for segment in parsed_obj.segments):
            return []
        return [
            {
                "section": section.name,
                "file_offset": int(section.offset),
                "size": int(section.size),
            }
            for section in parsed_obj.sections
            if section.name.startswith(".note") and int(section.virtual_address)
        ]
    return []


def parse_elf_layout_anomalies(exe_file: str, parsed_obj: lief.ELF.Binary) -> list[dict]:
    """Collect structural contradictions in an ELF's layout.

    Each entry names the contradiction in ``kind`` and carries the addresses
    and names a reviewer needs to check it by hand. Emptiness is the normal
    result; nothing here is a verdict on its own.
    """
    anomalies: list[dict] = []
    header = getattr(parsed_obj, "header", None)
    if header is None:
        return anomalies
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        entrypoint = int(header.entrypoint)
        # Relocatable objects and shared libraries without a start symbol
        # carry no meaningful entry point; there is nothing to be incoherent.
        if entrypoint and parsed_obj.header.file_type != lief.ELF.Header.FILE_TYPE.REL:
            anomalies += _elf_entry_point_anomalies(parsed_obj, entrypoint)
    for orphan in _elf_notes_without_note_segment(parsed_obj):
        anomalies.append(
            {
                "kind": "note_section_without_note_segment",
                **orphan,
                "detail": (
                    f"{orphan['section']} is part of the load image, but the file has no "
                    "PT_NOTE segment at all. A toolchain emits note sections and the PT_NOTE "
                    "that covers them together; sections outliving the segment is what "
                    "retyping that program header into something else leaves behind."
                ),
            }
        )
    anomalies += _elf_eof_executable_mapping(exe_file, parsed_obj)
    return anomalies


def _elf_entry_point_anomalies(parsed_obj: lief.ELF.Binary, entrypoint: int) -> list[dict]:
    """Entry-point coherence: where execution starts vs. where code lives."""
    containing = None
    for section in parsed_obj.sections:
        start = int(section.virtual_address)
        size = int(section.size)
        if start and size and start <= entrypoint < start + size:
            containing = section
            break
    address = ADDRESS_FMT.format(entrypoint).strip()
    if containing is None:
        return [
            {
                "kind": "entry_point_outside_any_section",
                "entrypoint": address,
                "detail": (
                    f"Execution starts at {address}, which no section header covers. Every "
                    "toolchain-produced entry point lies inside a section; an address outside "
                    "the section table is reachable through the program headers alone, which "
                    "is how code appended after the fact is mapped."
                ),
            }
        ]
    name = containing.name
    if not _elf_section_flags(containing) & SHF_EXECINSTR:
        return [
            {
                "kind": "entry_point_in_non_executable_section",
                "entrypoint": address,
                "section": name,
                "detail": (
                    f"Execution starts at {address}, inside section {name or '(unnamed)'}, "
                    "which is not marked SHF_EXECINSTR. The section table says this is not "
                    "code, and the entry point says it is; one of the two was edited."
                ),
            }
        ]
    if name not in ENTRY_POINT_SECTIONS:
        return [
            {
                "kind": "entry_point_in_unexpected_section",
                "entrypoint": address,
                "section": name,
                "detail": (
                    f"Execution starts at {address}, inside executable section {name}, which "
                    "is not one of the sections a toolchain starts a program in "
                    f"({', '.join(sorted(ENTRY_POINT_SECTIONS))}). Custom linker scripts do "
                    "reach this state legitimately, so read the section before concluding — "
                    "but relocating the entry point into a section of its own is also exactly "
                    "what an appended implant does."
                ),
            }
        ]
    return []


def _elf_eof_executable_mapping(exe_file: str, parsed_obj: lief.ELF.Binary) -> list[dict]:
    """Executable ``PT_LOAD`` segments whose file range ends at end-of-file.

    A linker lays the executable segment out before the read-only data,
    symbol table and section-header string table, so an executable mapping is
    followed by *something*. One that runs to the last byte of the file is the
    shape of code appended to a finished binary.

    The section header table sitting last is normal and deliberately not
    considered: the check is about the mapped, executable bytes.
    """
    findings: list[dict] = []
    with contextlib.suppress(AttributeError, TypeError, ValueError, OSError):
        file_size = os.path.getsize(exe_file)
        if not file_size:
            return findings
        for index, segment in enumerate(parsed_obj.segments):
            if segment.type != lief.ELF.Segment.TYPE.LOAD:
                continue
            if not segment.has(lief.ELF.Segment.FLAGS.X):
                continue
            end = int(segment.file_offset) + int(segment.physical_size)
            if end != file_size:
                continue
            findings.append(
                {
                    "kind": "executable_mapping_at_eof",
                    "segment": f"PT_LOAD[{index}]",
                    "file_offset": int(segment.file_offset),
                    "file_size": int(segment.physical_size),
                    "virtual_address": ADDRESS_FMT.format(segment.virtual_address).strip(),
                    "detail": (
                        f"PT_LOAD[{index}] is executable and its file range ends at byte "
                        f"{end}, the last byte of the file. A linker places read-only data "
                        "and the symbol tables after the code, so an executable mapping that "
                        "reaches end-of-file is code that arrived after the link."
                    ),
                }
            )
    return findings


def _elf_has_canary(parsed_obj: lief.ELF.Binary) -> bool | None:
    """Explicit canary verdict for an ELF, or None when there is no evidence.

    An ELF built with the stack protector references the runtime by name, so
    the symbol tables are the evidence. A binary stripped of every symbol
    leaves nothing to read and gets no verdict: unknown is reported as
    absent, not as clean. Symbols are read rather than
    ``get_symbol`` lookups so that "there were names to search" is itself
    observable — the verdict for a binary with symbols and no marker is
    ``False``, which is what makes CHECK_CANARY able to fire at all.
    """
    seen_named_symbol = False
    try:
        for symbol in parsed_obj.symbols:
            name = symbol.name
            if not isinstance(name, str) or not (name := name.strip()):
                continue
            seen_named_symbol = True
            if name in ELF_STACK_CHK_SYMBOLS:
                return True
    except (AttributeError, TypeError):
        return None
    return False if seen_named_symbol else None


def _is_aarch64(metadata: dict) -> bool:
    """Whether this ELF is arm64 — the only ABI with MTE and BTI/PAC.

    Arm64-only facts are emitted only for arm64 (ground rule 35): a rule
    or fact that cannot apply to an ABI must not be present for it, because
    a reader cannot tell "absent" from "not applicable" otherwise.
    """
    return str(metadata.get("machine_type") or "").upper() == "AARCH64"


def _decode_android_ident(note: dict) -> dict:
    sdk_version = note.get("sdk_version")
    with contextlib.suppress(TypeError, ValueError):
        sdk_version = int(sdk_version)
    return {
        "min_api": sdk_version,
        "ndk_version": note.get("ndk_version") or None,
        "ndk_build_number": note.get("ndk_build_number") or None,
    }


def _decode_memtag_note(note) -> dict:
    """Level and target bits of the ``.note.android.memtag`` payload.

    The note description is one u32 word: the low ``NT_MEMTAG_LEVEL_MASK``
    bits are the tag-check mode, ``NT_MEMTAG_HEAP``/``NT_MEMTAG_STACK``
    say which memory the loader must prepare for MTE (LLVM ELF.h,
    lld's ``--android-memtag-mode/heap/stack`` encoding).
    """
    description = bytes(note.description)
    value = int.from_bytes(description[:4], "little") if len(description) >= 4 else 0
    level = {
        NT_MEMTAG_LEVEL_ASYNC: "async",
        NT_MEMTAG_LEVEL_SYNC: "sync",
    }.get(value & NT_MEMTAG_LEVEL_MASK, "none")
    return {
        "level": level,
        "heap": bool(value & NT_MEMTAG_HEAP),
        "stack": bool(value & NT_MEMTAG_STACK),
    }


def _gnu_property_feature_bits(note, property_type: int, align: int = 8) -> int | None:
    """The 32-bit value of one program property in a GNU property note.

    The note payload is a sequence of property entries ``(u32 type, u32
    datasz, data, padding)``, padded to 8 bytes on ELFCLASS64 and to 4 on
    ELFCLASS32 (the System V gABI note alignment; pass ``align``). lief
    returns the description as little-endian words whatever the file's
    byte order, so the words are always read little-endian here; reading a
    big-endian file's description as big-endian would swap it twice.
    Returns ``None`` when the note does not carry the property, or carries
    it with fewer than four data bytes.
    """
    data = bytes(note.description)
    offset = 0
    with contextlib.suppress(struct.error):
        while offset + 8 <= len(data):
            prop_type, data_size = struct.unpack_from("<II", data, offset)
            offset += 8
            if prop_type == property_type:
                if data_size < 4 or offset + 4 > len(data):
                    return None
                return int.from_bytes(data[offset : offset + 4], "little")
            offset += data_size + (align - (data_size % align)) % align
    return None


def _decode_aarch64_property_note(note, align: int = 8) -> list[str]:
    """BTI/PAC/GCS names from a ``.note.gnu.property`` description.

    Only ``GNU_PROPERTY_AARCH64_FEATURE_1_AND`` is decoded, and only the
    bits LLVM names (BTI, PAC, GCS). Other properties in the note (stack
    size, no-copy-on-protected) are skipped.
    """
    value = _gnu_property_feature_bits(note, GNU_PROPERTY_AARCH64_FEATURE_1_AND, align)
    if not value:
        return []
    return [name for bit, name in _AARCH64_FEATURE_NAMES.items() if value & bit]


def _decode_riscv_cfi_note(note, align: int = 8) -> dict:
    """Zicfilp/Zicfiss bits of one ``.note.gnu.property`` description.

    lief decodes only the x86 and AArch64 property types, so the RISC-V
    property (GNU_PROPERTY_RISCV_FEATURE_1_AND, RISC-V ELF psABI) is read
    from the description bytes.
    """
    value = _gnu_property_feature_bits(note, GNU_PROPERTY_RISCV_FEATURE_1_AND, align) or 0
    return {name: bool(value & bit) for bit, name in _RISCV_CFI_FEATURE_NAMES.items()}


def parse_android_sanitizers(symbol_names: set[str]) -> dict | None:
    """Sanitizer runtime markers in the dynamic symbol table (02/A)."""
    found = sorted(
        kind
        for kind, prefix in SANITIZER_PREFIXES.items()
        if any(name.startswith(prefix) for name in symbol_names)
    )
    result = {"sanitizers": found, "cfi": CFI_SYMBOL in symbol_names}
    return result if (found or result["cfi"]) else None


def parse_android_fortify(symbol_names: set[str]) -> dict | None:
    """bionic ``__*_chk`` imports (02/A).

    The FORTIFY annotation (FORTIFIED_LIBC_IN_USE) reviews the same
    evidence; the fact records the names. ``__stack_chk_*`` is the canary,
    deliberately excluded here as there.
    """
    fortified = _fortify_chk_names(symbol_names)
    return {"symbols": fortified} if fortified else None


def _elf_symbol_names(metadata: dict) -> set[str]:
    """Names from both metadata symbol buckets.

    The sanitizer, CFI and FORTIFY facts read symbol names, and a static
    build carries its evidence in ``.symtab`` while a dynamic one carries it
    in the dynamic table (as imports or, for a statically linked runtime,
    defined symbols), so the neutral facts read both buckets.
    """
    names: set[str] = set()
    for key in ("dynamic_symbols", "symtab_symbols"):
        for entry in metadata.get(key) or []:
            if isinstance(entry, dict) and entry.get("name"):
                names.add(str(entry["name"]))
    return names


def _fortify_chk_names(symbol_names: set[str]) -> list[str]:
    """The ``__*_chk`` fortify wrapper names, the Android list reused."""
    return sorted(
        name
        for name in symbol_names
        if name.startswith("__") and name.endswith("_chk") and not name.startswith("__stack_chk")
    )


def parse_elf_fortify(
    symbol_names: set[str],
    imported_names: set[str],
    libc: str,
    called_names: set[str] | None = None,
    calls_visible: bool = False,
    statically_linked: bool = False,
) -> dict:
    """FORTIFY state from the wrapper symbols, for every ELF.

    A wrapper counts when the program imports it. A wrapper the image
    defines itself counts only in a statically linked build, only under
    ``--disassemble`` (when a call is named for it), and only when the
    static libc is not itself a caller of such wrappers:

    - a dynamically linked program reaches its libc's wrappers through
      imports, so a locally defined one came with a statically linked
      runtime (a sanitizer, zig's TSan interceptors) and says nothing about
      the program's build;
    - a static glibc calls its own wrappers from inside libc.a
      (``__fprintf_chk``, ``__memcpy_chk``), so a named call cannot be told
      from the program's and the answer is ``not determined``;
    - musl ships no ``__*_chk`` functions, so in a static musl build a
      called wrapper is one the build supplied.

    Calls into sanitizer interception bodies are runtime plumbing and never
    count. ``symbols`` lists the wrappers the evidence names.

    ``fortified`` means an imported or counted wrapper exists.
    ``unfortified`` is claimed only for glibc builds: the binary imports a
    stdio call that glibc's headers route through its wrapper whenever
    ``_FORTIFY_SOURCE`` is 2 or higher (``printf`` and relatives), and no
    wrapper is imported. ``not determined`` covers everything else, with
    the reason: musl's fortify-headers (Alpine) and bionic both check
    inline or only for known sizes, so a build without wrappers may still
    be fortified; a static build's wrapper calls are unnamed until
    ``--disassemble``; and a glibc build may import nothing fortifiable.

    Levels 2 and 3 are not told apart. Both call the same wrappers: level
    3 only changes how the object-size argument is computed, and a level
    2 build already imports ``__memcpy_chk`` and ``__memset_chk`` whenever
    the destination size is known and the length is not.
    """
    imported_chk = set(_fortify_chk_names(imported_names))
    if imported_chk:
        return {"status": "fortified", "reason": None, "symbols": sorted(imported_chk)}
    called_chk = {
        name
        for name in _fortify_chk_names(called_names or set())
        if not name.startswith(SANITIZER_RUNTIME_PREFIXES)
    }
    if statically_linked and called_chk:
        if libc == "musl":
            return {"status": "fortified", "reason": None, "symbols": sorted(called_chk)}
        if libc == "glibc":
            return {
                "status": "not determined",
                "reason": "static_libc_calls_its_own_wrappers",
                "symbols": [],
            }
    if libc == "musl":
        if statically_linked and not calls_visible:
            return {"status": "not determined", "reason": "static_calls_not_visible", "symbols": []}
        return {"status": "not determined", "reason": "musl_fortify_is_inline", "symbols": []}
    if libc == "bionic":
        return {
            "status": "not determined",
            "reason": "bionic_wrappers_need_known_sizes",
            "symbols": [],
        }
    if statically_linked and not calls_visible:
        return {"status": "not determined", "reason": "static_calls_not_visible", "symbols": []}
    if imported_names & GLIBC_ALWAYS_FORTIFIED_IMPORTS:
        return {"status": "unfortified", "reason": None, "symbols": []}
    return {"status": "not determined", "reason": "no_fortifiable_imports", "symbols": []}


def _decode_x86_cet(parsed_obj: lief.ELF.Binary) -> dict:
    """IBT and SHSTK bits from the x86 GNU property note, via lief.

    ``-fcf-protection=full`` makes the linker record
    GNU_PROPERTY_X86_FEATURE_1_AND with both bits; ``=none`` leaves the
    note without them or drops it entirely. Both leave the binary unmarked,
    so "note absent" and "bits absent" both report false rather than
    unknown.

    A bit is a statement of compatibility and enables nothing by itself.
    Linux supports user-space shadow stacks for 64-bit programs only (6.6
    and later, Documentation/arch/x86/shstk.rst), and the C library has to
    ask for them: glibc does so for a marked program when the
    ``glibc.cpu.hwcaps=SHSTK`` tunable is set. Neither the mainline kernel
    nor glibc enables IBT for user-space code, and neither enables anything
    for i386 code.
    """
    ibt = False
    shstk = False
    with contextlib.suppress(AttributeError, TypeError):
        for note in parsed_obj.notes:
            if "GNU_PROPERTY" not in str(getattr(note, "type", "")):
                continue
            for prop in note.properties:
                if "X86_FEATURE" not in str(getattr(prop, "type", "")):
                    continue
                for _flag, feature in prop.features:
                    token = str(feature).rsplit(".", 1)[-1].strip().upper()
                    if token == "IBT":
                        ibt = True
                    elif token == "SHSTK":
                        shstk = True
    return {"ibt": ibt, "shstk": shstk}


def _elf_libc(parsed_obj: lief.ELF.Binary, metadata: dict, symbol_names: set[str]) -> str:
    """Which C library this ELF was built for: bionic, musl or glibc.

    The dynamic markers come first (the Android note and the interpreter),
    then musl's own static-start helper ``__init_libc`` (musl's
    src/env/__libc_start_main.c defines it; glibc and bionic define no
    such symbol), which names the libc of a statically linked musl build
    that has no interpreter to name it, unless glibc's own start-file
    marker ``_IO_stdin_used`` is there too. A build none of these marks is
    reported as glibc, the default these probes were built against.
    """
    if metadata.get("is_targeting_android") or isinstance(metadata.get("android"), dict):
        return "bionic"
    # glibc's crt1 defines _IO_stdin_used in every program it starts, so a
    # program that happens to define its own __init_libc stays glibc.
    if metadata.get("is_musl") or (
        "__init_libc" in symbol_names and "_IO_stdin_used" not in symbol_names
    ):
        return "musl"
    with contextlib.suppress(AttributeError, TypeError):
        if any("musl" in str(lib) for lib in parsed_obj.libraries):
            return "musl"
    return "glibc"


def _elf_imported_names(metadata: dict) -> set[str]:
    """The names the dynamic symbol table marks as imported."""
    return {
        str(entry["name"])
        for entry in metadata.get("dynamic_symbols") or []
        if isinstance(entry, dict) and entry.get("name") and entry.get("is_imported")
    }


def called_function_names(metadata: dict) -> set[str]:
    """The callee names of every direct call the disassembly resolved.

    Reads the ``direct_call_targets`` the disassembler produced (#300's
    call naming): both the import a call lands on and the locally defined
    function the call reaches, so a wrapper linked statically into the
    image is named when the program calls it and only then.
    """
    names: set[str] = set()
    for func in (metadata.get("disassembled_functions") or {}).values():
        if not isinstance(func, dict):
            continue
        for target in func.get("direct_call_targets") or []:
            if not isinstance(target, dict):
                continue
            name = target.get("target_name")
            if isinstance(name, str) and name:
                names.add(name)
    return names


def refresh_elf_fortify_with_calls(metadata: dict, parsed_obj: lief.ELF.Binary) -> None:
    """Fold the call evidence of a finished disassembly into the FORTIFY fact.

    The fact was computed before disassembly ran, from the symbol tables
    alone. A wrapper the program calls but only defines locally (a static
    build) upgrades ``not determined`` to ``fortified`` once its calls are
    named; the recomputation is deterministic, so facts the calls do not
    touch stay byte-identical. The ``security_properties`` mirror is
    refreshed with the fact, since it was built before disassembly ran.
    """
    memory_safety = metadata.get("memory_safety")
    if not isinstance(memory_safety, dict):
        return
    called_names = called_function_names(metadata)
    if not called_names:
        return
    symbol_names = _elf_symbol_names(metadata)
    imported_names = _elf_imported_names(metadata)
    memory_safety["fortify"] = parse_elf_fortify(
        symbol_names,
        imported_names,
        _elf_libc(parsed_obj, metadata, symbol_names),
        called_names=called_names,
        calls_visible=True,
        statically_linked=_elf_statically_linked(metadata, imported_names),
    )
    fortify = memory_safety.get("fortify") or {}
    properties = metadata.setdefault("security_properties", {})
    if fortify.get("status") in ("fortified", "unfortified"):
        properties["fortified"] = fortify["status"] == "fortified"
    else:
        properties.pop("fortified", None)


def _elf_statically_linked(metadata: dict, imported_names: set[str]) -> bool:
    """No interpreter and nothing imported: every call stays in the image."""
    return not metadata.get("has_interpreter") and not imported_names


def _decode_aarch64_pauth_property(parsed_obj: lief.ELF.Binary) -> dict | None:
    """The PAuth ABI core information (platform, version), via lief.

    GNU_PROPERTY_AARCH64_FEATURE_PAUTH marks an ELF whose pointers were
    signed compatibly with one signing schema; lief decodes the property
    into the two 64-bit words the PAuth ABI ELF document defines. No
    property means the file carries no PAuth ABI marking, so the fact is
    ``None`` rather than zeros: (0, 0) is the reserved "incompatible"
    pair, which only the note itself can assert.
    """
    with contextlib.suppress(AttributeError, TypeError):
        for note in parsed_obj.notes:
            if "GNU_PROPERTY" not in str(getattr(note, "type", "")):
                continue
            for prop in note.properties:
                if "AARCH64_PAUTH" not in str(getattr(prop, "type", "")):
                    continue
                return {
                    "platform": int(getattr(prop, "platform", 0) or 0),
                    "version": int(getattr(prop, "version", 0) or 0),
                }
    return None


def _decode_memtag_dynamic_tags(parsed_obj: lief.ELF.Binary) -> dict:
    """Generic MTE request from the Arm MemTag ABI dynamic tags, via lief.

    The Android memtag note (``android.memtag``) and these tags are two
    independent markings: the NDK emits both, a glibc MTE build emits only
    the tags. ``mode`` is ``None`` when DT_AARCH64_MEMTAG_MODE is absent,
    so "no mode request" never reads as "synchronous".
    """
    mode = None
    heap = stack = globals_tagged = False
    with contextlib.suppress(AttributeError, TypeError):
        dynamic_entries = parsed_obj.dynamic_entries
        if dynamic_entries and not isinstance(dynamic_entries, lief.lief_errors):
            for entry in dynamic_entries:
                tag = str(entry.tag).removeprefix("TAG.")
                if tag == DT_AARCH64_MEMTAG_MODE:
                    mode = {0: "sync", 1: "async"}.get(int(entry.value))
                elif tag == DT_AARCH64_MEMTAG_HEAP:
                    heap = int(entry.value) == 1
                elif tag == DT_AARCH64_MEMTAG_STACK:
                    stack = int(entry.value) == 1
                elif tag == DT_AARCH64_MEMTAG_GLOBALS:
                    globals_tagged = True
    return {"mode": mode, "heap": heap, "stack": stack, "globals": globals_tagged}


def parse_memory_safety(parsed_obj: lief.ELF.Binary, metadata: dict) -> dict:
    """Format-neutral memory-safety facts for every ELF.

    The Android facts keep their own sanitizer and fortify keys for
    compatibility; this block is the one every ELF carries, whatever libc
    or linkage it was built for. Sanitizer absence means "no runtime
    evidence", not "not instrumented": trap-mode UBSan and minimal runtimes
    link no marker symbols, so their absence cannot be told apart from
    their absence of evidence. The stack-clash fact joins this block only
    under ``--disassemble`` (see ``parse_stack_clash_protection``).

    The CET, branch-protection, RISC-V CFI and kCFI facts report their note
    and their instruction evidence separately, because one can exist
    without the other: an executable whose C library start files carry no
    property note still runs guarded instructions, and a forced note says
    nothing about the code. Without ``--disassemble`` the instruction
    half reads "not determined" (``attach_cfi_instruction_evidence``
    fills it in after disassembly).
    """
    symbol_names = _elf_symbol_names(metadata)
    imported_names = _elf_imported_names(metadata)
    libc = _elf_libc(parsed_obj, metadata, symbol_names)
    facts: dict = {
        "sanitizers": sorted(
            kind
            for kind, prefix in SANITIZER_PREFIXES.items()
            if any(name.startswith(prefix) for name in symbol_names)
        ),
        "cfi": CFI_SYMBOL in symbol_names
        or any(name.endswith(CFI_JUMP_TABLE_SUFFIX) for name in symbol_names),
        # A dynamically linked build imports everything it calls, so its
        # import table is the whole wrapper surface and the fortify answer
        # needs no disassembly; a static one keeps the call evidence
        # unnamed until --disassemble names it. The gate is the interpreter
        # or a real import: a static build can still carry a stray dynamic
        # symbol entry (a linker-defined name), which imports nothing.
        "fortify": parse_elf_fortify(
            symbol_names,
            imported_names,
            libc,
            calls_visible=bool(metadata.get("has_interpreter") or imported_names),
            statically_linked=_elf_statically_linked(metadata, imported_names),
        ),
    }
    machine = str(metadata.get("machine_type") or "").upper()
    if machine in _X86_MACHINE_TYPES:
        facts["cet"] = {
            **_decode_x86_cet(parsed_obj),
            "instructions": _undetermined_x86_cet_instructions(),
        }
    # GNU property entries are padded to the ELF class's word size.
    note_align = 4 if metadata.get("class") == "ELF32" else 8
    # Branch-protection note facts for every ELF of the architecture that
    # defines them, not only Android ones: the Android block keeps its own
    # aarch64_features and memtag keys, and these carry the same answer for
    # any libc. The instruction half of each fact is filled in by
    # attach_cfi_instruction_evidence after --disassemble; before that it
    # reads "not determined", never false.
    if machine == "AARCH64":
        note = {"bti": False, "pac": False, "gcs": False}
        with contextlib.suppress(AttributeError, TypeError):
            for note_obj in parsed_obj.notes:
                if "GNU_PROPERTY" not in str(getattr(note_obj, "type", "")):
                    continue
                features = _decode_aarch64_property_note(note_obj, note_align)
                if features:
                    note = {
                        "bti": "BTI" in features,
                        "pac": "PAC" in features,
                        "gcs": "GCS" in features,
                    }
                    break
        facts["branch_protection"] = {
            "note": note,
            "instructions": _undetermined_branch_protection_instructions(),
        }
        if pauth := _decode_aarch64_pauth_property(parsed_obj):
            facts["pauth_abi"] = pauth
        facts["memtag"] = _decode_memtag_dynamic_tags(parsed_obj)
    elif machine == "RISCV":
        note = {name: False for name in _RISCV_CFI_FEATURE_NAMES.values()}
        with contextlib.suppress(AttributeError, TypeError):
            for note_obj in parsed_obj.notes:
                if "GNU_PROPERTY" not in str(getattr(note_obj, "type", "")):
                    continue
                decoded = _decode_riscv_cfi_note(note_obj, note_align)
                if any(decoded.values()):
                    note = decoded
                    break
        facts["riscv_cfi"] = {
            "note": note,
            "instructions": _undetermined_riscv_cfi_instructions(),
        }
    if machine in _KCFI_MACHINE_TYPES:
        facts["kcfi"] = {"status": "not determined", "check_count": None}
    return facts


def parse_android_unwind(parsed_obj: lief.ELF.Binary) -> dict | None:
    """Unwind-table presence (02/A): .eh_frame / .ARM.exidx / .gnu_debugdata.

    ``.eh_frame`` on every ABI, ``.ARM.exidx`` on arm32; ``.gnu_debugdata``
    is the mini-debuginfo a release build ships alongside a stripped
    symbol table. Only present sections are named.
    """
    with contextlib.suppress(AttributeError, TypeError):
        names = {section.name for section in parsed_obj.sections}
        result = {
            "eh_frame": ".eh_frame" in names,
            "arm_exidx": ".ARM.exidx" in names,
            "gnu_debugdata": ".gnu_debugdata" in names,
        }
        if any(result.values()):
            return result
    return None


def parse_shadow_call_stack(metadata: dict) -> dict | None:
    """arm64 shadow-call-stack prologue/epilogue evidence (02/A), text-based.

    A ``-fsanitize=shadow-call-stack`` function keeps its return address on
    a separate stack held in x18, so the disassembly shows a store through
    ``[x18`` in the prologue and a load through ``[x18`` before the return
    (measured on an NDK r28 build: ``str x30, [x18], #0x8`` /
    ``ldr x30, [x18, #-0x8]!``). Nyxstone provides no register metadata
    (AGENTS.md), so this is a match on the assembly text of each
    disassembled function, and it only runs when ``--disassemble`` did.
    """
    disassembled = metadata.get("disassembled_functions")
    if not isinstance(disassembled, dict) or not disassembled:
        return None
    functions = []
    for func_key, func_data in disassembled.items():
        assembly = func_data.get("assembly") if isinstance(func_data, dict) else None
        if not assembly:
            continue
        has_store = False
        has_load = False
        for line in str(assembly).splitlines():
            parts = line.split(maxsplit=1)
            if len(parts) != 2 or "[x18" not in parts[1]:
                continue
            mnemonic = parts[0].strip()
            if not parts[1].startswith("x30"):
                continue
            if mnemonic in ("str", "stur"):
                has_store = True
            elif mnemonic in ("ldr", "ldur"):
                has_load = True
        if has_store and has_load:
            functions.append(func_data.get("name") or func_key)
    if not functions:
        return None
    return {"functions": sorted(functions)[:64], "function_count": len(functions)}


# Stack-clash probing works in page-sized steps (GCC and Clang probe every
# 4 KiB on x86 and AArch64 alike), so a function whose frame grows by less
# than a page needs no probe and says nothing about the flag.
STACK_PROBE_PAGE = 4096
# A probe is the store that touches the new stack page after the stack
# pointer moves and before control leaves the straight-line code: next to
# the adjustment in the x86 loops, two instructions later in Clang's
# AArch64 loop (``sub sp, sp, #1, lsl #12``; ``cmp sp, x9``;
# ``str xzr, [sp]``), and up to ten later where GCC schedules other work
# first (glibc's aarch64 build).
_PROBE_WINDOW = 16
_BRANCH_MNEMONICS = ("b", "bl", "blr", "br", "ret", "call", "jmp", "cbz", "cbnz", "tbz", "tbnz")
# GCC schedules unrelated instructions before the register save that acts
# as its AArch64 probe, so that store is looked for further out. A wider
# window only leaves more frames unclassified; it never adds a verdict.
_IMPLICIT_PROBE_WINDOW = 8
# GCC on AArch64 probes at the caller-guard offset, Clang at the new top.
_AARCH64_PROBE_OFFSETS = {0, 1024}
# GCC's AArch64 guard size (64 KiB by default): below it, a register save
# at the new stack top is all the probing GCC emits; at or above it GCC
# always adds an explicit ``str xzr`` probe.
_AARCH64_GCC_GUARD = 65536

_X86_SUB_SP_RE = re.compile(rf"^(?:rsp|esp), ({_IMM})$")
_X86_OR_PROBE_RE = re.compile(rf"^(?:\w+ ptr )?\[(?:rsp|esp)(?: ?[+-] ?{_IMM})?\], ({_IMM})$")
_X86_MOV_PROBE_RE = re.compile(rf"^(?:\w+ ptr )?\[(?:rsp|esp)\], ({_IMM})$")
_AARCH64_SUB_SP_RE = re.compile(rf"^sp, sp, (?:({_IMM})(?:, lsl ({_IMM}))?|(x\d+))$")
_AARCH64_MOV_IMM_RE = re.compile(rf"^(x\d+), ({_IMM})$")
_AARCH64_PROBE_RE = re.compile(rf"^xzr, \[sp(?:, ({_IMM}))?\]$")
# Any register store this close to the new stack top: GCC on AArch64 counts
# the callee-saved register store after the allocation as the probe, and the
# same store appears in an unprotected build, so such a frame proves nothing.
_AARCH64_SP_STORE_RE = re.compile(rf"^(?:[xwqd]\d+|x29|x30)(?:, [xwqd]\d+)?, \[sp(?:, ({_IMM}))?\]$")


def _stack_probe_line(machine: str, mnemonic: str, operands: str) -> bool:
    """Whether one instruction stores zero to the top of the stack."""
    if machine == "AARCH64":
        match = _AARCH64_PROBE_RE.match(operands) if mnemonic == "str" else None
        return bool(match) and (_parse_immediate(match.group(1) or "0") in _AARCH64_PROBE_OFFSETS)
    if mnemonic == "or":
        # OR with zero changes nothing; compilers emit it only to probe.
        match = _X86_OR_PROBE_RE.match(operands)
    elif mnemonic == "mov":
        # A zeroing MOV is ordinary code too, so only the exact stack top
        # counts (Clang's probe shape).
        match = _X86_MOV_PROBE_RE.match(operands)
    else:
        return False
    return bool(match) and _parse_immediate(match.group(1)) == 0


def _stack_sub_amount(
    machine: str, mnemonic: str, operands: str, registers: dict[str, int]
) -> int | None:
    """Bytes one instruction subtracts from the stack pointer, if it does."""
    if mnemonic != "sub":
        return None
    if machine == "AARCH64":
        match = _AARCH64_SUB_SP_RE.match(operands)
        if not match:
            return None
        if match.group(3):
            # GCC loads frames that do not fit an immediate into a scratch
            # register first: ``mov x13, #20016``; ``sub sp, sp, x13``.
            return registers.get(match.group(3))
        amount = _parse_immediate(match.group(1))
        shift = _parse_immediate(match.group(2)) if match.group(2) else 0
        return None if amount is None or shift is None else amount << shift
    match = _X86_SUB_SP_RE.match(operands)
    return _parse_immediate(match.group(1)) if match else None


def _implicit_aarch64_probe(mnemonic: str, operands: str) -> bool:
    """Whether a register store lands where GCC's AArch64 probe would."""
    if mnemonic not in ("str", "stp", "stur"):
        return False
    match = _AARCH64_SP_STORE_RE.match(operands)
    if not match:
        return False
    offset = _parse_immediate(match.group(1) or "0")
    return offset is not None and 0 <= offset <= max(_AARCH64_PROBE_OFFSETS)


def _classify_frame(machine: str, assembly: str) -> str | None:
    """``probed``, ``unprobed`` or ``ambiguous`` for a function whose frame
    crosses a page, ``None`` for any other function."""
    lines = []
    for line in assembly.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) == 2:
            lines.append((parts[0].lower(), parts[1].strip()))
    registers: dict[str, int] = {}
    large = probed = implicit = False
    for index, (mnemonic, operands) in enumerate(lines):
        if machine == "AARCH64" and mnemonic == "mov":
            if match := _AARCH64_MOV_IMM_RE.match(operands):
                value = _parse_immediate(match.group(2))
                if value is not None:
                    registers[match.group(1)] = value
            continue
        amount = _stack_sub_amount(machine, mnemonic, operands, registers)
        if amount is None:
            continue
        window = []
        for following in lines[index + 1 : index + 1 + _PROBE_WINDOW]:
            if following[0] in _BRANCH_MNEMONICS or following[0].startswith(("b.", "j")):
                break
            window.append(following)
        if any(_stack_probe_line(machine, m, o) for m, o in window):
            probed = True
        if amount >= STACK_PROBE_PAGE:
            large = True
            wide = lines[index + 1 : index + 1 + _IMPLICIT_PROBE_WINDOW]
            if (
                machine == "AARCH64"
                and amount < _AARCH64_GCC_GUARD
                and any(_implicit_aarch64_probe(m, o) for m, o in wide)
            ):
                implicit = True
    if not large:
        return None
    if probed:
        return "probed"
    return "ambiguous" if implicit else "unprobed"


def parse_stack_clash_protection(metadata: dict) -> dict:
    """Stack-clash protection verdict from disassembled functions.

    ``-fstack-clash-protection`` leaves no note and no symbol. Its evidence
    is the probe store the compilers place right after each page-sized
    stack adjustment in functions whose frame crosses a page: GCC
    ``or qword ptr [rsp], 0`` and Clang ``mov qword ptr [rsp], 0`` on x86,
    ``str xzr, [sp, #1024]`` and ``str xzr, [sp]`` on AArch64. Nyxstone
    gives text only, so the match is on the assembly text, and the whole
    fact exists only when ``--disassemble`` ran.

    Only functions with a page-crossing frame are classified, each as
    probed or unprobed: ``protected`` when all of them probe,
    ``unprotected`` when none does, ``partial`` when the binary mixes both
    (objects built with different flags). On AArch64 a frame smaller than
    GCC's 64 KiB guard whose allocation is followed by a register save at
    the new stack top is left out: GCC uses that store as the probe, and an
    unprotected build emits the same store. A binary with no classified function cannot show the
    flag either way and reports ``not determined``.
    """
    machine = str(metadata.get("machine_type") or "").upper()
    probed: list[str] = []
    unprobed: list[str] = []
    disassembled = metadata.get("disassembled_functions")
    if isinstance(disassembled, dict):
        for func_key, func_data in disassembled.items():
            if not isinstance(func_data, dict) or not func_data.get("assembly"):
                continue
            verdict = _classify_frame(machine, str(func_data["assembly"]))
            name = str(func_data.get("name") or func_key)
            if verdict == "probed":
                probed.append(name)
            elif verdict == "unprobed":
                unprobed.append(name)
    if probed and unprobed:
        status = "partial"
    elif probed:
        status = "protected"
    elif unprobed:
        status = "unprotected"
    else:
        status = "not determined"
    return {
        "status": status,
        "reason": "no_function_with_page_crossing_frame" if status == "not determined" else None,
        "probed_function_count": len(probed),
        "unprobed_function_count": len(unprobed),
        "probed_functions": sorted(probed)[:32],
        "unprobed_functions": sorted(unprobed)[:32],
    }


# Instruction evidence for the branch-protection and CFI markings, read from
# the assembly text nyxstone returns (AGENTS.md: no register metadata, so
# text matching is what there is to work with). Without --disassemble the
# evidence is "not determined" and never false: a missing instruction stream
# proves nothing about the code.

# A landing pad is the first instruction a guarded indirect target carries.
# The `bti` forms are BTI's own encodings; paciasp/pacibsp act as an implicit
# `bti c` (AArch64 ELF ABI, "Tool requirements for generating BTI
# instructions"), so they count. Old objects disassemble the same encodings
# in the hint space, hence the hint immediates: 34/36/38 are bti c/j/jc and
# 25/27 are paciasp/pacibsp.
_AARCH64_LANDING_PAD_MNEMONICS = frozenset({"bti", "paciasp", "pacibsp"})
_AARCH64_LANDING_PAD_HINTS = frozenset({"34", "36", "38", "25", "27"})
# A signed return pair: the sign in the prologue, the authenticate in the
# epilogue. retaa/retab authenticate lr as they return; paciaz/pacibz and
# autiaz/autibz are the no-push variants. hint 29/31 are autiasp/autibsp.
# Matched against "mnemonic operands", so the hint-space spellings a
# decoder without the PAuth feature prints (hint #24 to #31, Arm ARM HINT
# encodings) count with their aliases, and so do the FEAT_PAuth_LR forms
# that -mbranch-protection=pac-ret+pc emits.
_AARCH64_PAC_SIGN_RE = re.compile(
    r"^(?:paciasp|pacibsp|paciaz|pacibz|paciasppc|pacibsppc|pacnbiasppc|pacnbibsppc|hint #?(?:24|25|26|27))$"
)
_AARCH64_PAC_AUTH_RE = re.compile(
    r"^(?:autiasp|autibsp|autiaz|autibz|retaa|retab|autiasppc|autibsppc|autiasppcr|autibsppcr"
    r"|retaasppc|retabsppc|retaasppcr|retabsppcr|hint #?(?:28|29|30|31))(?: .*)?$"
)
_AARCH64_CALL_RE = re.compile(r"^(?:bl|blr|blraa|blraaz|blrab)(?: |$)")
# Guarded control stack (Zicfilp's AArch64 counterpart, GCS): every mnemonic
# of the extension starts with gcs.
_GCS_MNEMONIC_PREFIX = "gcs"


def _instruction_lines(assembly: str) -> list[tuple[str, str]]:
    """(mnemonic, operand text) pairs from one function's assembly."""
    lines = []
    for line in assembly.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) == 1:
            lines.append((parts[0].lower(), ""))
        elif parts:
            lines.append((parts[0].lower(), parts[1].strip()))
    return lines


def parse_branch_protection_instructions(metadata: dict) -> dict:
    """BTI landing pads, PAC sign/authenticate pairs and GCS instructions.

    Counts, over the disassembled functions: the functions whose first
    instruction is a landing pad; the non-leaf functions holding both a
    sign and an authenticate (a leaf keeps lr in its register and pairs
    nothing, so a pair implies a call unless the build signed leaves with
    ``pac-ret+leaf``); and the GCS instructions. Existence of the pair is
    the evidence, not coverage: the share of protected functions is the
    per-function coverage work, not a fact.
    """
    landing = signed_pairs = gcs = 0
    functions = 0
    disassembled = metadata.get("disassembled_functions")
    if isinstance(disassembled, dict):
        for func_data in disassembled.values():
            if not isinstance(func_data, dict) or not func_data.get("assembly"):
                continue
            lines = _instruction_lines(str(func_data["assembly"]))
            if not lines:
                continue
            functions += 1
            mnemonic, operands = lines[0]
            if mnemonic in _AARCH64_LANDING_PAD_MNEMONICS or (
                mnemonic == "hint" and operands.lstrip("#") in _AARCH64_LANDING_PAD_HINTS
            ):
                landing += 1
            # A leaf keeps lr in its register, so the disassembly alone
            # tells the two apart only through the call; the record's own
            # call fields are the first witness, the bl/blr mnemonics the
            # fallback for records without them.
            has_call = bool(func_data.get("direct_calls")) or bool(
                func_data.get("has_indirect_call")
            ) or any(_AARCH64_CALL_RE.match(m) for m, _o in lines)
            texts = [f"{m} {o}".strip() for m, o in lines]
            has_sign = any(_AARCH64_PAC_SIGN_RE.match(t) for t in texts)
            has_auth = any(_AARCH64_PAC_AUTH_RE.match(t) for t in texts)
            if has_sign and has_auth and has_call:
                signed_pairs += 1
            gcs += sum(1 for m, _o in lines if m.startswith(_GCS_MNEMONIC_PREFIX))
    return {
        "status": "measured" if functions else "not determined",
        "landing_pad_function_count": landing if functions else None,
        "pac_signed_nonleaf_function_count": signed_pairs if functions else None,
        "gcs_instruction_count": gcs if functions else None,
    }


# RISC-V Zicfilp: `lpad` is the landing pad (its encoding is an auipc of x0),
# Zicfiss pushes and pops the return address with sspush/sspopchk (RISC-V
# ELF psABI, Zicfilp/Zicfiss instruction chapters).
def parse_riscv_cfi_instructions(metadata: dict) -> dict:
    """Landing pads and shadow-stack instructions over the disassembled functions."""
    landing = shadow = 0
    functions = 0
    disassembled = metadata.get("disassembled_functions")
    if isinstance(disassembled, dict):
        for func_data in disassembled.values():
            if not isinstance(func_data, dict) or not func_data.get("assembly"):
                continue
            lines = _instruction_lines(str(func_data["assembly"]))
            if not lines:
                continue
            functions += 1
            if lines[0][0] == "lpad":
                landing += 1
            shadow += sum(1 for m, _o in lines if m in ("sspush", "sspopchk"))
    return {
        "status": "measured" if functions else "not determined",
        "landing_pad_function_count": landing if functions else None,
        "shadow_stack_instruction_count": shadow if functions else None,
    }


# kCFI (LLVM's -fsanitize=kcfi) checks the type hash stored just before the
# callee against a constant in a scratch register, and traps on mismatch.
# The hash sits at -4 from the callee, or at -(prefix + 4) when functions
# carry patchable prefix NOPs (-fpatchable-function-entry, the Linux
# kernel's CALL_PADDING and CALL_OPS), so any negative offset is accepted.
# x86-64 lowers the check to `add r10d, dword ptr [target - N]` followed by
# the trap `ud2`; AArch64 loads the word with a negative offset, compares,
# and falls through into `brk #0x8xxx` (Linux arch/arm64 brk-imm.h reserves
# 0x8000 upwards for CFI; UBSan traps are 0x55xx and never match); RISC-V
# loads it with `lw` at a negative offset, compares with a branch and falls
# into `ebreak`.
_KCFI_X86_CHECK_RE = re.compile(r"^r10d, (?:dword ptr )?\[\w+ ?- ?(?:0x[0-9a-f]+|\d+)\]$")
_KCFI_AARCH64_LOAD_RE = re.compile(r"^w\d+, \[\w+, #-(?:0x[0-9a-f]+|\d+)\]$")
_KCFI_RISCV_LOAD_RE = re.compile(r"^\w+, -(?:0x[0-9a-f]+|\d+)\(\w+\)$")
_KCFI_AARCH64_TRAP_RE = re.compile(r"^#(?:0x)?8[0-9a-f]{3}$")
_KCFI_CHECK_WINDOW = 4


def parse_kcfi_checks(metadata: dict) -> dict:
    """kCFI checks before indirect calls over the disassembled functions."""
    checks = 0
    functions = 0
    machine = str(metadata.get("machine_type") or "").upper()
    disassembled = metadata.get("disassembled_functions")
    if isinstance(disassembled, dict):
        for func_data in disassembled.values():
            if not isinstance(func_data, dict) or not func_data.get("assembly"):
                continue
            lines = _instruction_lines(str(func_data["assembly"]))
            if not lines:
                continue
            functions += 1
            if machine == "X86_64":
                for index, (mnemonic, operands) in enumerate(lines):
                    if mnemonic == "add" and _KCFI_X86_CHECK_RE.match(operands):
                        window = [m for m, _o in lines[index + 1 : index + 1 + _KCFI_CHECK_WINDOW]]
                        if "ud2" in window:
                            checks += 1
            elif machine == "AARCH64":
                for index, (mnemonic, operands) in enumerate(lines):
                    if mnemonic != "brk" or not _KCFI_AARCH64_TRAP_RE.match(operands):
                        continue
                    before = lines[max(0, index - _KCFI_CHECK_WINDOW - 2) : index]
                    has_load = any(
                        m in ("ldur", "ldr") and _KCFI_AARCH64_LOAD_RE.match(o) for m, o in before
                    )
                    has_compare = any(m == "cmp" for m, _o in before)
                    if has_load and has_compare:
                        checks += 1
            elif machine == "RISCV":
                for index, (mnemonic, _operands) in enumerate(lines):
                    if mnemonic not in ("ebreak", "c.ebreak"):
                        continue
                    before = lines[max(0, index - _KCFI_CHECK_WINDOW - 1) : index]
                    has_load = any(m in ("lw", "c.lw") and _KCFI_RISCV_LOAD_RE.match(o) for m, o in before)
                    has_compare = any(m in ("beq", "bne") for m, _o in before)
                    if has_load and has_compare:
                        checks += 1
    return {
        "status": "measured" if functions else "not determined",
        "check_count": checks if functions else None,
    }


_X86_LANDING_PAD_MNEMONICS = frozenset({"endbr64", "endbr32"})
# What stands before the jump in crtbegin.o's frame_dummy: a landing pad,
# padding, and the frame setup of builds that keep the frame pointer.
_FRAME_DUMMY_PROLOGUE = frozenset(
    {"endbr64", "endbr32", "bti", "hint", "lpad", "auipc", "nop", "push", "mov", "pop"}
)


def _sections_named(
    parsed_obj: lief.ELF.Binary, names: tuple[str, ...]
) -> list[tuple[int, int]]:
    """The address ranges of the sections with these names, ``.plt.sec`` for ``.plt``
    included."""
    prefixes = tuple(f"{name}." for name in names)
    return [
        (int(section.virtual_address), int(section.virtual_address) + int(section.size))
        for section in parsed_obj.sections
        if section.virtual_address
        and (str(section.name) in names or str(section.name).startswith(prefixes))
    ]


def linker_stubs(parsed_obj: lief.ELF.Binary, starts: Iterable[int]) -> frozenset[int]:
    """Those of ``starts`` that lie in a PLT section, which the linker writes."""
    spans = _sections_named(parsed_obj, (".plt", ".iplt"))
    return frozenset(s for s in starts if any(low <= s < high for low, high in spans))


def _pointer_slots(parsed_obj: lief.ELF.Binary, slots: list[int]) -> dict[int, int]:
    """The addresses that the pointer-sized words at ``slots`` hold once loaded."""
    width = 8 if parsed_obj.header.identity_class == lief.ELF.Header.CLASS.ELF64 else 4
    found: dict[int, int] = {}
    for slot in slots:
        with contextlib.suppress(Exception):
            word = bytes(parsed_obj.get_content_from_virtual_address(slot, width))
            if len(word) == width and (value := int.from_bytes(word, "little")):
                found[slot] = value
    wanted = set(slots)
    with contextlib.suppress(Exception):
        for relocation in parsed_obj.dynamic_relocations:
            slot = int(relocation.address)
            if slot not in wanted:
                continue
            value = int(relocation.addend) + (
                int(relocation.symbol.value) if relocation.has_symbol else 0
            )
            if value:
                found[slot] = value
    return found


# How _start hands __libc_start_main the constructor and destructor walkers:
# in rcx and r8, position-independent or not.
_START_ARGUMENT_RE = re.compile(rf"^(?:lea (?:rcx|r8), \[rip ([+-]) ({_IMM})\]|mov (?:rcx|r8), ({_IMM}))$")


def _startup_arguments(entry: int, record: Mapping) -> set[int]:
    """The addresses an x86-64 ``_start`` passes in ``rcx`` and ``r8``."""
    lines = str(record.get("assembly") or "").split("\n")
    lengths = record.get("instruction_lengths") or []
    found = set()
    end = entry
    for line, length in zip(lines, lengths, strict=False):
        end += length
        if match := _START_ARGUMENT_RE.match(line):
            sign, distance, absolute = match.groups()
            if absolute is not None:
                found.add(int(absolute, 0))
            else:
                found.add(end + int(f"{sign}{distance}", 0))
    return found


def toolchain_functions(
    parsed_obj: lief.ELF.Binary, records: Mapping[int, Mapping]
) -> frozenset[int]:
    """The functions that the linker and the C runtime start files add, by address.

    A stripped file does not name them, so they are read from their place:
    the PLT, ``.init`` and ``.fini`` sections, the entry point, and the first
    entries of ``.init_array`` and ``.fini_array``. crtbegin.o is linked before
    the program's own objects, which makes ``frame_dummy`` and
    ``__do_global_dtors_aux`` those first entries. A program linked without
    crtbegin.o has a constructor of its own there, so the entries count only
    when the first one is ``frame_dummy``, which does nothing but jump to
    ``register_tm_clones``. Programs linked with a glibc older than 2.34 also
    contain ``__libc_csu_init`` and ``__libc_csu_fini``, which an x86-64
    ``_start`` passes on in registers.

    ``records`` maps the start of each disassembled function to its record.
    """
    entry = int(parsed_obj.entrypoint)
    found = {entry, *linker_stubs(parsed_obj, records)}
    if parsed_obj.header.machine_type == lief.ELF.ARCH.X86_64 and entry in records:
        found |= _startup_arguments(entry, records[entry])
    spans = _sections_named(parsed_obj, (".init", ".fini"))
    found.update(s for s in records if any(low <= s < high for low, high in spans))
    arrays = {
        str(section.name): int(section.virtual_address)
        for section in parsed_obj.sections
        if section.virtual_address and str(section.name) in (".init_array", ".fini_array")
    }
    pointers = _pointer_slots(parsed_obj, list(arrays.values()))
    constructor = pointers.get(arrays.get(".init_array", 0))
    if constructor is not None:
        # In a stripped file the listing can run on into the next function.
        assembly = str(records.get(constructor, {}).get("assembly") or "")
        first = next(
            (
                mnemonic
                for mnemonic, _operands in _instruction_lines(assembly)
                if mnemonic not in _FRAME_DUMMY_PROLOGUE
            ),
            "",
        )
        if first in ("jmp", "b", "j"):
            found.add(constructor)
            if destructor := pointers.get(arrays.get(".fini_array", 0)):
                found.add(destructor)
    return frozenset(found)


def _x86_branch_targets(start: int, record: dict) -> set[int]:
    """The addresses outside the function that its direct calls and jumps name.

    nyxstone prints a branch operand as the distance from the end of the
    instruction, so the target follows from the instruction lengths.
    """
    lines = str(record["assembly"]).split("\n")
    lengths = record.get("instruction_lengths") or []
    if len(lines) != len(lengths):
        return set()
    targets = set()
    end = start
    for line, length in zip(lines, lengths, strict=True):
        end += length
        if line.startswith(("j", "call")):
            with contextlib.suppress(ValueError, IndexError):
                targets.add(end + int(line.split(" ", 1)[1], 0))
    return {target for target in targets if not start <= target < end}


def parse_x86_cet_instructions(metadata: dict, parsed_obj: lief.ELF.Binary | None = None) -> dict:
    """Landing pads over the disassembled x86 functions.

    ``landing_pad_function_count`` counts the functions that start with
    ``endbr64`` or ``endbr32``, and ``function_count`` all of them. The PLT is
    in neither, because it follows a linker option. A single landing pad says
    little about the build: the C runtime start files and the static part of
    glibc carry them in a program built with ``-fcf-protection=none`` as well.
    A compiler that emits landing pads leaves them out of functions whose
    address is never taken, so their share of all functions says little either.

    ``code_has_landing_pads`` therefore looks at the functions that no direct
    call or jump reaches, without those of the start files. Such a function is
    entered through a pointer or not at all, and a build with landing pads
    gives it one. More than half of these must start with a landing pad. In
    ``-fcf-protection=none`` code the functions with landing pads come from
    ``libc_nonshared.a`` and are called directly, so they are not among them.
    """
    from blint.lib.memsafe.coverage import is_crt_glue

    records: dict[int, dict] = {}
    for record in (metadata.get("disassembled_functions") or {}).values():
        if isinstance(record, dict) and record.get("assembly"):
            with contextlib.suppress(TypeError, ValueError):
                records[int(str(record.get("address")), 16)] = record
    reached: set[int] = set()
    for start, record in records.items():
        reached |= _x86_branch_targets(start, record)
    if parsed_obj is not None:
        for start in linker_stubs(parsed_obj, records):
            del records[start]
    if not records:
        return _undetermined_x86_cet_instructions()
    marked = {
        start
        for start, record in records.items()
        if str(record["assembly"]).split(maxsplit=1)[0] in _X86_LANDING_PAD_MNEMONICS
    }
    excluded = {start for start, r in records.items() if is_crt_glue(str(r.get("name") or ""))}
    if parsed_obj is not None:
        excluded |= toolchain_functions(parsed_obj, records)
    pointer_only = records.keys() - reached - excluded
    return {
        "status": "measured",
        "function_count": len(records),
        "landing_pad_function_count": len(marked),
        "pointer_only_function_count": len(pointer_only),
        "pointer_only_landing_pad_count": len(pointer_only & marked),
        "code_has_landing_pads": 2 * len(pointer_only & marked) > len(pointer_only),
    }


def _undetermined_x86_cet_instructions() -> dict:
    """The instruction half of the x86 CET fact before disassembly."""
    return {
        "status": "not determined",
        "function_count": None,
        "landing_pad_function_count": None,
        "pointer_only_function_count": None,
        "pointer_only_landing_pad_count": None,
        "code_has_landing_pads": None,
    }


def _undetermined_branch_protection_instructions() -> dict:
    """The instruction half of the branch-protection fact before disassembly."""
    return {
        "status": "not determined",
        "landing_pad_function_count": None,
        "pac_signed_nonleaf_function_count": None,
        "gcs_instruction_count": None,
    }


def _undetermined_riscv_cfi_instructions() -> dict:
    """The instruction half of the RISC-V CFI fact before disassembly."""
    return {
        "status": "not determined",
        "landing_pad_function_count": None,
        "shadow_stack_instruction_count": None,
    }


def attach_cfi_instruction_evidence(
    metadata: dict, parsed_obj: lief.ELF.Binary | None = None
) -> None:
    """Fills the instruction half of the CFI facts after --disassemble.

    The note and the instruction stream are separate evidence: one object
    built with branch protection is enough for instructions in a binary
    whose note was ANDed away, and a forced note says nothing about the
    code. This only ever runs where disassembly produced functions, so the
    "not determined" placeholder set by parse_memory_safety is replaced
    with measured counts. ``parsed_obj`` locates the start files' functions
    in a stripped x86 file.
    """
    facts = metadata.get("memory_safety")
    if not isinstance(facts, dict) or not metadata.get("disassembled_functions"):
        return
    machine = str(metadata.get("machine_type") or "").upper()
    if machine == "AARCH64" and "branch_protection" in facts:
        facts["branch_protection"]["instructions"] = parse_branch_protection_instructions(metadata)
    elif machine == "RISCV" and "riscv_cfi" in facts:
        facts["riscv_cfi"]["instructions"] = parse_riscv_cfi_instructions(metadata)
    elif machine in _X86_MACHINE_TYPES and "cet" in facts:
        facts["cet"]["instructions"] = parse_x86_cet_instructions(metadata, parsed_obj)
    if machine in _KCFI_MACHINE_TYPES and "kcfi" in facts:
        facts["kcfi"] = parse_kcfi_checks(metadata)


def parse_android_facts(parsed_obj: lief.ELF.Binary, metadata: dict) -> dict | None:
    """Collects the bionic-specific ELF facts (02/A) under one nested key.

    The block is emitted only for binaries that target Android
    (``.note.android.ident`` present), and the arm64-only facts (memtag,
    aarch64_features) only for AArch64 — a fact that cannot apply to an
    ABI is not present for it, so "absent" never means "not checked"
    (ground rule 35). Everything here is additive: the notes, dynamic
    entries and segments it reads are parsed once by the existing paths.

    The fact shapes mirror what ``llvm-readelf -a --notes`` reports for
    the same file (the ``elf_facts_probe.py`` oracle), so a disagreement
    is a bug by definition, not a formatting difference.
    """
    if not metadata.get("is_targeting_android"):
        return None
    facts: dict = {}
    for note in metadata.get("notes") or []:
        if note.get("type") == "ANDROID_IDENT" and "android_ident" not in facts:
            facts["android_ident"] = _decode_android_ident(note)
    # The memtag and GNU-property payloads are decoded from the LIEF note
    # objects directly: the metadata notes dict carries a truncated
    # description string, and these payloads must not depend on that cap.
    with contextlib.suppress(AttributeError, TypeError):
        for note in parsed_obj.notes:
            note_type = str(getattr(note, "type", ""))
            if "ANDROID_MEMTAG" in note_type and _is_aarch64(metadata):
                facts["memtag"] = _decode_memtag_note(note)
            elif "GNU_PROPERTY_TYPE_0" in note_type and _is_aarch64(metadata):
                if features := _decode_aarch64_property_note(note):
                    facts["aarch64_features"] = features
    packed: dict[str, dict] = {}
    text_relocations = False
    needed_absolute = False
    soname = None
    dynamic_entries = getattr(parsed_obj, "dynamic_entries", None)
    if dynamic_entries and not isinstance(dynamic_entries, lief.lief_errors):
        sizes: dict[str, int] = {}
        for entry in dynamic_entries:
            tag = entry.tag
            name = str(tag).removeprefix("TAG.")
            if name in (
                "ANDROID_REL",
                "ANDROID_RELA",
                "RELR",
                "ANDROID_RELR",
            ):
                packed.setdefault(name, {})
            elif name in ("ANDROID_RELSZ", "ANDROID_RELASZ", "RELRSZ", "ANDROID_RELRSZ"):
                sizes[name] = int(entry.value)
            elif name in ("RELRENT", "ANDROID_RELRENT"):
                sizes.setdefault("_entry_size", int(entry.value))
            elif tag == lief.ELF.DynamicEntry.TAG.TEXTREL:
                text_relocations = True
            elif tag == lief.ELF.DynamicEntry.TAG.FLAGS:
                text_relocations = text_relocations or bool(int(entry.value) & DF_TEXTREL)
            elif tag == lief.ELF.DynamicEntry.TAG.NEEDED:
                if "/" in (entry.name or ""):
                    needed_absolute = True
            elif tag == lief.ELF.DynamicEntry.TAG.SONAME and not soname:
                soname = entry.name or None
    if packed:
        # The APS2 table has no entry-size tag (bionic decodes the packed
        # stream itself), so the honest fact is the table size in bytes;
        # RELR carries DT_RELRENT and a count is derived from it.
        kind_names = {
            "ANDROID_REL": "aps2",
            "ANDROID_RELA": "aps2",
            "RELR": "relr",
            "ANDROID_RELR": "android_relr",
        }
        size_tags = {
            "aps2": ("ANDROID_RELSZ", "ANDROID_RELASZ"),
            "relr": ("RELRSZ",),
            "android_relr": ("ANDROID_RELRSZ",),
        }
        result: list[dict] = []
        for raw_kind, kind in kind_names.items():
            if raw_kind not in packed:
                continue
            kind_fact = {"kind": kind}
            for size_tag in size_tags[kind]:
                if size_tag in sizes:
                    kind_fact["size_bytes"] = sizes[size_tag]
                    break
            if kind_fact["kind"] != "aps2" and sizes.get("_entry_size"):
                kind_fact["entry_count"] = kind_fact.get("size_bytes", 0) // sizes["_entry_size"]
            result.append(kind_fact)
        facts["packed_relocations"] = result
    facts["text_relocations"] = text_relocations
    facts["soname"] = soname
    facts["needed_absolute"] = needed_absolute
    segments = getattr(parsed_obj, "segments", None)
    if segments and not isinstance(segments, lief.lief_errors):
        loads = [s for s in segments if s.type == lief.ELF.Segment.TYPE.LOAD]
        if loads:
            # 16 KB page-size fact (01/B): the minimum PT_LOAD p_align and
            # whether every LOAD's p_offset and p_vaddr are congruent
            # modulo 16384. The fact is emitted for every Android ELF; the
            # 16 KB *verdict* is 64-bit-only, and lives in the app summary.
            min_align = min(int(s.alignment) for s in loads)
            incongruent = [
                {"offset": int(s.file_offset), "vaddr": int(s.virtual_address)}
                for s in loads
                if (int(s.file_offset) - int(s.virtual_address)) % PAGE_16K
            ]
            facts["page_alignment"] = {
                "min_load_align": min_align,
                "mod_16384_incongruent": incongruent,
            }
        # RELRO end alignment for the 16 KB page-size verdict beside
        # page_alignment. Read straight from the program headers here, not
        # through parse_relro: the verdict needs the p_vaddr + p_memsz end
        # address, which the RELRO name alone does not carry. Computed for
        # every Android ELF that has a PT_GNU_RELRO segment; a library
        # without one is not assessed (the Android page-sizes guidance
        # lists that as compliant by construction).
        for segment in segments:
            if segment.type == lief.ELF.Segment.TYPE.GNU_RELRO:
                relro_start = int(segment.virtual_address)
                relro_end = relro_start + int(segment.virtual_size)
                relro_fact: dict = {"end_vaddr": relro_end, "end_mod_16384": relro_end % PAGE_16K}
                for load in loads:
                    load_start = int(load.virtual_address)
                    load_end = load_start + int(load.virtual_size)
                    if load_start <= relro_start < load_end:
                        # The Android page-sizes guidance: a RELRO end that
                        # is not 16 KB aligned is still compliant when the
                        # RELRO segment fills the rest of its LOAD segment,
                        # because then no writable .data/.bss shares the
                        # page the loader read-only-protects.
                        relro_fact["load_end_vaddr"] = load_end
                        relro_fact["fills_load"] = load_end == relro_end
                        break
                facts["relro_end_alignment"] = relro_fact
                break
        for segment in segments:
            if segment.type == lief.ELF.Segment.TYPE.TLS:
                facts["tls_segment"] = {
                    "align": int(segment.alignment),
                    "vaddr": int(segment.virtual_address),
                }
                break
    symbol_names = {
        entry.get("name")
        for entry in metadata.get("dynamic_symbols") or []
        if isinstance(entry, dict) and entry.get("name")
    }
    if sanitizers := parse_android_sanitizers(symbol_names):
        facts["sanitizers"] = sanitizers
    if fortify := parse_android_fortify(symbol_names):
        facts["fortify"] = fortify
    if unwind := parse_android_unwind(parsed_obj):
        facts["unwind"] = unwind
    # Static JNI surface (A5.1): Java_* exports and the lifecycle hooks,
    # decoded from the dynamic symbols both twins of a build carry.
    if jni_surface := parse_static_jni_surface(metadata.get("dynamic_symbols")):
        facts["jni"] = jni_surface
    return facts


def add_elf_metadata(exe_file: str, metadata: dict, parsed_obj: lief.ELF.Binary) -> dict:
    """Adds ELF metadata to the given metadata dictionary.

    Args:
        exe_file (str): The path of the executable file.
        metadata (dict): The dictionary to store the metadata.
        parsed_obj: The parsed object representing the ELF binary.

    Returns:
        dict: The updated metadata dictionary.
    """
    metadata["binary_type"] = "ELF"
    header = parsed_obj.header
    identity = header.identity
    metadata["magic"] = ("{:<02x} " * 8).format(*identity[:8]).strip()
    metadata = add_elf_header(header, metadata)
    metadata["name"] = exe_file
    metadata["imagebase"] = parsed_obj.imagebase
    if parsed_obj.interpreter:
        metadata["interpreter"] = parsed_obj.interpreter
        if "mipsel" in parsed_obj.interpreter:
            metadata["is_mips"] = True
        if "musl" in parsed_obj.interpreter:
            metadata["is_musl"] = True
    metadata["is_pie"] = parsed_obj.is_pie
    # ELF header type as a plain name (EXEC/DYN/REL). PIE and NX are
    # properties of loadable images: a REL object has no segments and a DYN
    # without an interpreter is a shared library, so rules keyed on those
    # facts need the type to ask whether they apply at all (F1a).
    metadata["elf_type"] = enum_to_str(parsed_obj.header.file_type)
    metadata["is_targeting_android"] = parsed_obj.is_targeting_android
    metadata["virtual_size"] = parsed_obj.virtual_size
    metadata["has_nx"] = parsed_obj.has_nx
    metadata["wx_segments"] = parse_elf_wx_segments(parsed_obj)
    # Layout coherence: the raw program-header table, where execution starts,
    # and the contradictions between them. Additive, and computed for every
    # ELF because they cost one pass over headers that are already parsed.
    metadata["entry_point_section"] = parse_elf_entry_point_section(parsed_obj)
    metadata["segments_summary"] = parse_elf_segments_summary(parsed_obj)
    metadata["layout_anomalies"] = parse_elf_layout_anomalies(exe_file, parsed_obj)
    metadata["has_interpreter"] = parsed_obj.has_interpreter
    metadata["has_notes"] = parsed_obj.has_notes
    metadata["has_overlay"] = parsed_obj.has_overlay
    metadata["use_gnu_hash"] = parsed_obj.use_gnu_hash
    metadata["use_sysv_hash"] = parsed_obj.use_sysv_hash
    metadata["eof_offset"] = parsed_obj.eof_offset
    metadata["relro"] = parse_relro(parsed_obj)
    metadata["exe_type"] = detect_exe_type(parsed_obj, metadata)
    # Stack-protector evidence, the same tristate the PE and Mach-O paths
    # use: an explicit verdict or no key at all, never a silently absent key
    # that CHECK_CANARY collapses into "protected".
    if (elf_canary := _elf_has_canary(parsed_obj)) is not None:
        metadata["has_canary"] = elf_canary
    # rpath check
    rpath = parsed_obj.get(lief.ELF.DynamicEntry.TAG.RPATH)
    if isinstance(rpath, lief.lief_errors):
        metadata["has_rpath"] = False
    elif rpath:
        metadata["has_rpath"] = True
    # runpath check
    runpath = parsed_obj.get(lief.ELF.DynamicEntry.TAG.RUNPATH)
    if isinstance(runpath, lief.lief_errors):
        metadata["has_runpath"] = False
    elif runpath:
        metadata["has_runpath"] = True
    symtab_symbols = parsed_obj.symtab_symbols
    metadata["static"] = bool(symtab_symbols and not isinstance(symtab_symbols, lief.lief_errors))
    dynamic_entries = parsed_obj.dynamic_entries
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", category=RuntimeWarning)
        metadata = add_elf_dynamic_entries(dynamic_entries, metadata)
    metadata = add_elf_symbols(metadata, parsed_obj)
    metadata["notes"] = parse_notes(parsed_obj)
    metadata["dlopen_dependencies"] = consolidate_dlopen_dependencies(metadata["notes"])
    metadata["strings"] = parse_strings(parsed_obj)
    metadata["symtab_symbols"], exe_type = parse_symbols(symtab_symbols)
    rdata_section = parsed_obj.get_section(".rodata")
    text_section = parsed_obj.get_section(".text")
    add_rdata_symbols(metadata, rdata_section, text_section, parsed_obj.sections)
    if exe_type:
        metadata["exe_type"] = exe_type
    metadata["dynamic_symbols"], exe_type = parse_symbols(elf_dynamic_symbols(parsed_obj))
    if exe_type:
        metadata["exe_type"] = exe_type
    # Bionic-specific facts (02/A), one nested key, Android-targeting ELFs
    # only (arm64-only facts gated again inside); None on other binaries.
    # Runs after the dynamic symbol tables are in metadata because the
    # sanitizer and fortify facts read their names.
    android_facts = parse_android_facts(parsed_obj, metadata)
    if android_facts is not None:
        metadata["android"] = android_facts
    # Memory-safety facts for every ELF, the format-neutral
    # twin of the sanitizer/fortify facts above: same symbol evidence, both
    # buckets, any libc or linkage.
    metadata["memory_safety"] = parse_memory_safety(parsed_obj, metadata)
    # Framework/runtime identification (04/B, rule 38): evidence-keyed only,
    # stored under "frameworks" when anything matches. Runs after the android
    # facts (the NDK-note detector reads them) and the symbol tables.
    metadata = attach_frameworks(metadata, parsed_obj)
    metadata["functions"] = parse_functions(_elf_function_starts(parsed_obj))
    metadata["ctor_functions"] = parse_functions(parsed_obj.ctor_functions)
    metadata["dtor_functions"] = parse_functions(parsed_obj.dtor_functions)
    bundle_deps = read_native_bundle_deps(parsed_obj, exe_file)
    if bundle_deps is None:
        metadata["dotnet_dependencies"] = parse_overlay(parsed_obj)
    else:
        metadata["dotnet_dependencies"] = {}
        attach_bundle_deps_json(metadata, bundle_deps)
    metadata["go_dependencies"], metadata["go_formulation"] = parse_go_buildinfo(parsed_obj)
    metadata["rust_dependencies"] = parse_rust_buildinfo(parsed_obj)
    metadata["graalvm_sbom"] = parse_graalvm_sbom(parsed_obj)
    # The ABI, runtime-loading and link-closure passes all read the symbol and
    # dynamic-entry buckets populated above, so they have to run last.
    metadata["abi_analysis"] = analyze_elf_abi(metadata)
    metadata["runtime_loading"] = summarize_runtime_loading(metadata)
    metadata["recovered_dependencies"] = recover_runtime_dependencies(metadata, parsed_obj)
    if RESOLVE_LINK_CLOSURE:
        # Resolution reads the filesystem the scan is running on, which is only
        # meaningful when that filesystem is the binary's intended runtime, so
        # it stays opt-in rather than firing on every parse.
        metadata["link_closure"] = resolve_link_closure(
            metadata,
            exe_file,
            root=LINK_CLOSURE_ROOT,
            extra_search_paths=LINK_CLOSURE_SEARCH_PATHS,
        )

    return metadata


def add_elf_header(header, metadata: dict) -> dict:
    """Adds ELF header data to the metadata dictionary.

    Args:
        header: The ELF header.
        metadata: The dictionary to store the metadata.

    Returns:
        The updated metadata dictionary.
    """
    if not header or isinstance(header, lief.lief_errors):
        return metadata
    try:
        eflags_str = determine_elf_flags(header)
        metadata["class"] = enum_to_str(header.identity_class)
        metadata["endianness"] = enum_to_str(header.identity_data)
        metadata["identity_version"] = enum_to_str(header.identity_version)
        metadata["identity_os_abi"] = enum_to_str(header.identity_os_abi)
        metadata["identity_abi_version"] = enum_to_str(header.identity_abi_version)
        metadata["file_type"] = enum_to_str(header.file_type)
        metadata["machine_type"] = enum_to_str(header.machine_type)
        metadata["object_file_version"] = enum_to_str(header.object_file_version)
        metadata["entrypoint"] = header.entrypoint
        for k in (
            "header_size",
            "identity_class",
            "numberof_sections",
            "numberof_segments",
            "program_header_offset",
            "program_header_size",
            "section_header_offset",
            "object_type",
            "section_header_size",
            "modes_list",
            "is_32",
            "is_64",
        ):
            if hasattr(header, k):
                metadata[k] = getattr(header, k)
        metadata["processor_flag"] = eflags_str
    except (AttributeError, TypeError, ValueError) as e:
        LOG.debug(f"Caught {type(e)}: {e} while parsing elf headers.")
    return metadata


def add_elf_symbols(metadata: dict, parsed_obj: lief.ELF.Binary) -> dict:
    """Extracts ELF symbols version information and adds it to the metadata dictionary.

    Args:
        metadata: The dictionary to store the metadata.
        parsed_obj: The parsed object representing the ELF binary.

    Returns:
        The updated metadata dictionary.
    """
    try:
        symbols_version = parsed_obj.symbols_version
        if symbols_version and not isinstance(symbols_version, lief.lief_errors):
            metadata["symbols_version"] = []
            symbol_version_auxiliary_cache: dict = {}
            for entry in symbols_version:
                symbol_version_auxiliary = entry.symbol_version_auxiliary
                if symbol_version_auxiliary and not symbol_version_auxiliary_cache.get(
                    symbol_version_auxiliary.name
                ):
                    symbol_version_auxiliary_cache[symbol_version_auxiliary.name] = True
                    metadata["symbols_version"].append(
                        {
                            "name": demangle_symbolic_name(symbol_version_auxiliary.name),
                            # Only the auxiliary entries of a version
                            # *requirement* carry a hash. The entries a library
                            # emits for the versions it defines do not, and
                            # reading the attribute unconditionally aborted the
                            # whole table for every versioned shared object.
                            "hash": getattr(symbol_version_auxiliary, "hash", None),
                            "value": entry.value,
                        }
                    )
    except (AttributeError, TypeError) as e:
        # Naming the attribute matters: this path goes silent when the parser
        # library renames a field, and an empty symbols_version block is
        # indistinguishable from a binary that genuinely has none.
        LOG.warning(
            "Symbol version table unavailable for %s (%s: %s). Version-derived "
            "components and the ABI floor will be missing from this result.",
            metadata.get("name", "binary"),
            type(e).__name__,
            e,
        )
        metadata["symbols_version"] = []
    return metadata


def add_elf_dynamic_entries(dynamic_entries, metadata: dict) -> dict:
    """Extracts ELF dynamic entries and adds them to the metadata dictionary.

    Args:
        dynamic_entries: The dynamic entries of the ELF binary.
        metadata: The dictionary to store the metadata.

    Returns:
        dict: The updated metadata dictionary.
    """
    metadata["dynamic_entries"] = []
    if isinstance(dynamic_entries, lief.lief_errors):
        return metadata
    for entry in dynamic_entries:
        if entry.tag == lief.ELF.DynamicEntry.TAG.NULL:
            continue
        if entry.tag in [
            lief.ELF.DynamicEntry.TAG.SONAME,
            lief.ELF.DynamicEntry.TAG.NEEDED,
        ]:
            metadata["dynamic_entries"].append(
                {
                    "name": demangle_symbolic_name(entry.name),
                    "tag": enum_to_str(entry.tag),
                    "value": entry.value,
                }
            )
            if "netcoredeps" in entry.name:
                metadata["exe_type"] = "dotnetbinary"
        if entry.tag in [
            lief.ELF.DynamicEntry.TAG.RUNPATH,
        ]:
            metadata["dynamic_entries"].append(
                {
                    "name": "runpath",
                    "tag": enum_to_str(entry.tag),
                    "value": entry.runpath,
                }
            )
        if entry.tag in [
            lief.ELF.DynamicEntry.TAG.RPATH,
        ]:
            metadata["dynamic_entries"].append(
                {
                    "name": "rpath",
                    "tag": enum_to_str(entry.tag),
                    "value": entry.rpath,
                }
            )
    return metadata


def _elf_function_starts(parsed_obj) -> list:
    """LIEF's function list without nameless starts outside executable code.

    The same unread ``.MIPS.xhash`` that inflates the dynamic symbol table
    (see ``elf_dynamic_symbols``) gives LIEF a nameless 565-byte "function"
    at 0x1 in gcc MIPS64 builds. Decoding it produced a ``sub_1`` of MIPS16
    garbage. A named function is kept wherever it points.
    """
    functions = list(parsed_obj.functions or [])
    exec_ranges = [
        (int(section.virtual_address), int(section.virtual_address) + int(section.size))
        for section in parsed_obj.sections
        if section.size and section.flags & 0x4  # SHF_EXECINSTR
    ]
    if not exec_ranges:
        return functions
    return [
        function
        for function in functions
        if function.name
        or any(start <= function.address < end for start, end in exec_ranges)
    ]


def determine_elf_flags(header) -> str:
    """Determines the ELF flags based on the given ELF header.
    Args:
        header: The ELF header.

    Returns:
        A string representing the ELF flags.
    """
    eflags_str = ""
    if header.machine_type == lief.ELF.ARCH.ARM and hasattr(header, "arm_flags_list"):
        eflags_str = ", ".join([enum_to_str(s) for s in header.arm_flags_list])
    if header.machine_type in [
        lief.ELF.ARCH.MIPS,
        lief.ELF.ARCH.MIPS_RS3_LE,
        lief.ELF.ARCH.MIPS_X,
    ]:
        eflags_str = ", ".join([enum_to_str(s) for s in header.flags_list])
    # LIEF 1.0 dropped the per-architecture lists for PPC64 and Hexagon and
    # folded them into flags_list. A missing attribute must not raise here:
    # the caller would lose the whole header (machine type, class,
    # endianness) and blint would read the binary as an unknown architecture.
    if header.machine_type in (lief.ELF.ARCH.PPC64, lief.ELF.ARCH.HEXAGON):
        arch_list = (
            "ppc64_flags_list"
            if header.machine_type == lief.ELF.ARCH.PPC64
            else "hexagon_flags_list"
        )
        flags = getattr(header, arch_list, None)
        if flags is None:
            flags = getattr(header, "flags_list", None) or []
        eflags_str = ", ".join([enum_to_str(s) for s in flags])
    return eflags_str

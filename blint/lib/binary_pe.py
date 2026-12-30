"""Portable Executable (PE/COFF) parsing.

Split out of ``binary.py``; imports only ``binary_common``, never the
orchestrator that imports it.
"""

# pylint: disable=too-many-lines,consider-using-f-string
import codecs
import contextlib
import json
import re
import warnings
from collections.abc import Callable, Iterable
from typing import Any

import lief

from blint.config import (
    FIRST_STAGE_WORDS,
    PII_WORDS,
)
from blint.lib.absint import decode_pointer_string
from blint.lib.binary_common import (
    ADDRESS_FMT,
    PE_STACK_CHK_MARKERS,
    _rwx_permissions_str,
    format_symbol_section_index,
    guess_exe_type,
    parse_functions,
    parse_go_buildinfo,
    parse_graalvm_sbom,
    parse_overlay,
    parse_rust_buildinfo,
)
from blint.lib.binary_wasm import (  # noqa: F401
    build_wasm_callgraph,
    is_wasm_file,
    parse_wasm_metadata,
    trim_wasm_instruction_streams,
)
from blint.lib.driver_ioctl import (
    IOCTL_TABLE_SECTIONS,
)
from blint.lib.installers import detect_installer
from blint.lib.pdb_publics import pdb_public_symbols
from blint.lib.pe_constants import (
    IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS,
    decode_dll_characteristics,
    decode_guard_flags,
    guard_cf_function_table_stride,
)
from blint.lib.pe_debug import (
    decode_rich_header,
    parse_pe_debug,
)
from blint.lib.pe_dotnet import parse_pe_dotnet
from blint.lib.pe_dotnet_shape import classify_dotnet_shape, read_bundle_deps_json
from blint.lib.pe_driver import build_driver_block
from blint.lib.pe_imports import (
    TAG_FORWARDER,
    TAG_PINVOKE,
    apiset_host,
    delay_import_hash,
    forwarder_target,
    normalize_forwarder_library,
    parse_pe_delay_imports,
    summarize_resolution,
)
from blint.lib.pe_imports import parse_pe_imports as pe_imports_parse
from blint.lib.pe_layout import parse_pe_layout, parse_pre_main_execution
from blint.lib.pe_overlay import classify_pe_overlay
from blint.lib.pe_resources import parse_pe_resources
from blint.lib.pe_signature import parse_pe_code_signature
from blint.lib.pe_usermode_surface import (
    collect_amsi_references,
    collect_com_registration,
    collect_persistence_surfaces,
    collect_privilege_markers,
)
from blint.lib.utils import (
    camel_to_snake,
    decode_lief_name,
    demangle_symbolic_name,
    enum_to_str,
)
from blint.logger import LOG

# How many bytes to read at a candidate pointer, and how long the run must be
# to count as the string it points at. The longer minimum (the stack-string
# decoder accepts three) keeps near-coincidental three-byte decodes out.
_POINTER_STRING_MAX_READ = 256
_POINTER_STRING_MIN_LEN = 4


def parse_pe_wx_sections(parsed_obj: lief.PE.Binary) -> list[dict]:
    """Collects the PE sections the loader maps both writable and executable.

    Args:
        parsed_obj: The parsed PE binary.

    Returns:
        A list of section descriptors with a name, normalized permissions and
        the relative virtual address, usable as evidence for the W^X check.
    """
    wx_sections: list[dict] = []
    with contextlib.suppress(AttributeError, TypeError):
        for section in parsed_obj.sections:
            characteristics = section.characteristics_lists
            writable = lief.PE.Section.CHARACTERISTICS.MEM_WRITE in characteristics
            executable = lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE in characteristics
            if writable and executable:
                wx_sections.append(
                    {
                        "name": decode_lief_name(section.name),
                        "permissions": _rwx_permissions_str(
                            lief.PE.Section.CHARACTERISTICS.MEM_READ in characteristics,
                            writable,
                            executable,
                        ),
                        "virtual_address": ADDRESS_FMT.format(section.virtual_address).strip(),
                    }
                )
    return wx_sections


def parse_pe_data(parsed_obj: lief.PE.Binary) -> list[dict]:
    """
    Parses the data directories from the given parsed PE binary object.

    Args:
        parsed_obj: The parsed PE binary object to extract from.

    Returns:
        list[dict]: A list of dictionaries, each representing a data directory.
    """
    data_list: list[dict] = []
    data_directories = parsed_obj.data_directories
    if not data_directories or isinstance(data_directories, lief.lief_errors):
        return data_list
    for directory in data_directories:
        section_name = ""
        section_chars = ""
        section_entropy = ""
        dir_type = enum_to_str(directory.type)
        if not dir_type.startswith("?") and directory.size:
            if directory.has_section:
                if directory.section.has_characteristic:
                    section_chars = ", ".join(
                        [enum_to_str(chara) for chara in directory.section.characteristics_lists]
                    )
                section_name = decode_lief_name(directory.section.name)
                section_entropy = directory.section.entropy
            data_list.append(
                {
                    "name": section_name,
                    "type": dir_type,
                    "rva": directory.rva,
                    "size": directory.size,
                    "section_characteristics": section_chars,
                    "section_entropy": section_entropy,
                }
            )
    return data_list


def process_pe_resources(parsed_obj: lief.PE.Binary) -> dict:
    """
    Processes the resources of the parsed PE (Portable Executable) binary object
    and returns metadata about the resources.

    Args:
        parsed_obj: The parsed PE binary object to process the resources from.

    Returns:
        dict: A dictionary containing metadata about the resources
    """
    rm = parsed_obj.resources_manager
    if not rm or isinstance(rm, lief.lief_errors):
        return {}
    resources = {}
    version_metadata = {}
    version_info = rm.version if rm.has_version else None
    if isinstance(version_info, list) and len(version_info):
        if not isinstance(version_info[0], lief.lief_errors):
            version_info = version_info[0]
    if version_info and hasattr(version_info, "string_file_info"):
        string_file_info: lief.PE.ResourceStringFileInfo = version_info.string_file_info
        for lc_item in string_file_info.children:
            if lc_item.entries:
                for e in lc_item.entries:
                    version_metadata[e.key] = e.value
    try:
        version_info_dict = {}
        if version_info:
            for k in ("file_info", "key", "type"):
                if hasattr(version_info, k):
                    version_info_dict[k] = re.sub(
                        "\\s+", " ", str(getattr(version_info, k))
                    ).strip()
        resources = {
            "has_accelerator": rm.has_accelerator,
            "has_dialogs": rm.has_dialogs,
            "has_html": rm.has_html,
            "has_icons": rm.has_icons,
            "has_manifest": rm.has_manifest,
            "has_string_table": rm.has_string_table,
            "has_version": rm.has_version,
            "manifest": (
                rm.manifest.replace("\\xef\\xbb\\xbf", "").removeprefix("\ufeff")
                if rm.has_manifest
                else None
            ),
            "version_info": version_info_dict,
            "html": rm.html if rm.has_html else None,
        }
        if version_metadata:
            resources["version_metadata"] = version_metadata
    except (AttributeError, UnicodeError):
        return resources
    return resources


def process_pe_signature(parsed_obj: lief.PE.Binary) -> list[dict]:
    """
    Processes the signatures of the parsed PE (Portable Executable) binary
    object and returns information about the signatures.

    Args:
        parsed_obj: The parsed PE binary object to process the signatures from.

    Returns:
        list[dict]: A list of dictionaries containing signatures info.
    """
    signature_list = []
    with contextlib.suppress(AttributeError, TypeError, KeyError):
        for sig in parsed_obj.signatures:
            ci = sig.content_info
            signature_obj = {
                "version": sig.version,
                "digest_algorithm": enum_to_str(sig.digest_algorithm),
                "content_info": {
                    "content_type": lief.PE.oid_to_string(ci.content_type),
                    "digest_algorithm": enum_to_str(ci.digest_algorithm),
                    "digest": ci.digest.hex(),
                },
            }
            signers_list = []
            for signer in sig.signers:
                signer_obj = {
                    "version": signer.version,
                    "serial_number": signer.serial_number.hex(),
                    "issuer": str(signer.issuer),
                    "digest_algorithm": enum_to_str(signer.digest_algorithm),
                    "encryption_algorithm": str(signer.encryption_algorithm).rsplit(
                        ".", maxsplit=1
                    )[-1],
                    "encrypted_digest": signer.encrypted_digest.hex(),
                }
                signers_list.append(signer_obj)
            signature_obj["signers"] = signers_list
            signature_list.append(signature_obj)
    return signature_list


def parse_pe_authenticode(parsed_obj: lief.PE.Binary) -> dict:
    """
    Parses the Authenticode information from the given parsed PE.

    Args:
        parsed_obj: The parsed PE binary object to extract.

    Returns:
        dict: A dictionary containing the Authenticode information
    """
    try:
        sep = ":"  # blint requires Python 3.10+
        authenticode = {
            "md5_hash": parsed_obj.authentihash_md5.hex(*sep),
            "sha256_hash": parsed_obj.authentihash_sha256.hex(*sep),
            "sha512_hash": parsed_obj.authentihash_sha512.hex(*sep),
            "sha1_hash": parsed_obj.authentihash(lief.PE.ALGORITHMS.SHA_1).hex(*sep),
            "verification_flags": enum_to_str(parsed_obj.verify_signature()),
        }
        if signatures := parsed_obj.signatures:
            if not isinstance(signatures, lief.lief_errors) and signatures[0].signers:
                cert_signer_str = str(parsed_obj.signatures[0].signers[0].cert)
                cert_signer_obj = {}
                for p in cert_signer_str.split("\n"):
                    tmp_a = p.split(" : ")
                    if len(tmp_a) == 2:
                        tmp_key = tmp_a[0].strip().replace(" ", "_")
                        if "version" in tmp_key:
                            tmp_key = "version"
                        value = tmp_a[1].strip()
                        if value in (
                            "???",
                            "???, ???",
                        ):
                            value = "N/A"
                        cert_signer_obj[tmp_key] = value
                authenticode["cert_signer"] = cert_signer_obj
        return authenticode
    except (AttributeError, IndexError, KeyError, TypeError) as e:
        LOG.exception(f"Caught {type(e)} while parsing PE authentihash.")
        return {}


def parse_pe_symbols(symbols) -> tuple[list[dict], str]:
    """
    Parses the symbols and determines the executable type.

    Args:
        symbols (list): A list of symbol objects to parse.

    Returns:
        tuple: A tuple containing two elements:
            - symbols_list (list): A list of symbol dictionaries
            - exe_type (str): The determined executable type.
    """
    symbols_list = []
    exe_type = ""
    # Toolchains emit COFF storage classes that are absent from LIEF's enum (the
    # GNU toolchain uses 106, which the Microsoft PE/COFF spec leaves unassigned).
    # LIEF returns the raw int and warns once per symbol, so the warning is
    # suppressed around the loop rather than thousands of times inside it.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", category=RuntimeWarning)
        for symbol in symbols:
            if not symbol:
                continue
            try:
                if symbol.section and symbol.section.name:
                    section_nb_str = decode_lief_name(symbol.section.name)
                else:
                    section_nb_str = format_symbol_section_index(symbol)
            except (AttributeError, TypeError) as e:
                LOG.debug(f"Caught {type(e)}: {e} while parsing {symbol} PE symbol.")
                section_nb_str = ""
            try:
                symbol_name = decode_lief_name(symbol.name)
                if not exe_type:
                    exe_type = guess_exe_type(symbol_name.lower())
                if symbol_name:
                    symbols_list.append(
                        {
                            "name": demangle_symbolic_name(symbol_name),
                            "value": symbol.value,
                            "size": symbol.size,
                            "id": section_nb_str,
                            "base_type": enum_to_str(symbol.base_type),
                            "complex_type": enum_to_str(symbol.complex_type),
                            "storage_class": enum_to_str(symbol.storage_class),
                        }
                    )
            except (IndexError, AttributeError, ValueError, RuntimeError):
                pass
    return symbols_list, exe_type


def parse_pe_imports(imports, imagebase: int) -> tuple[list[dict], list[dict]]:
    """
    Parses the imports and returns lists of imported symbols and DLLs.

    Thin delegation to the W1.2 module, which resolves ordinal imports
    through the generated ordinal map and apiset names through the generated
    snapshot (``pe_imports`` holds the semantics). Exported under this name
    so existing imports keep working.

    Args:
        imports (it_imports): A list of import objects to parse.
        imagebase (int): The image base, added to entry IAT addresses.

    Returns:
        tuple: A tuple containing two elements:
            - imports_list (list[dict])
            - dll_list (list[dict])
    """
    return pe_imports_parse(imports, imagebase)


def parse_pe_exports(exports) -> list[dict]:
    """
    Parses the exports and returns a list of exported symbols.

    Args:
        exports: The exports object to parse.

    Returns:
        list[dict]: A list of exported symbol dictionaries.

    """
    exports_list: list[dict] = []
    if not exports or isinstance(exports, lief.lief_errors):
        return exports_list
    if not (entries := exports.entries) or isinstance(exports.entries, lief.lief_errors):
        return exports_list
    for entry in entries:
        metadata = {}
        extern = "[EXTERN]" if entry.is_extern else ""
        if entry.name:
            metadata = {
                "name": demangle_symbolic_name(entry.name),
                "ordinal": entry.ordinal,
                "address": ADDRESS_FMT.format(entry.address).strip(),
                "extern": extern,
            }
        fwd = entry.forward_information if entry.is_forwarded else None
        metadata["is_forwarded"] = entry.is_forwarded
        if fwd:
            metadata["fwd_library"] = decode_lief_name(fwd.library)
            metadata["fwd_function"] = decode_lief_name(fwd.function)
            # W1.2: the target in the dumpbin form ("NTDLL.RtlAllocHeap") —
            # the target DLL is a real load-time dependency of the exporting
            # image even though no import-table entry names it.
            metadata["forwarded_to"] = forwarder_target(
                metadata["fwd_library"], metadata["fwd_function"]
            )
        if metadata:
            exports_list.append(metadata)
    return exports_list


def _parse_unwind_flags(flags_int: int) -> list[str]:
    """Decodes the integer flags into a list of readable names."""
    try:
        flag_obj = lief.PE.RuntimeFunctionX64.UNWIND_FLAGS(flags_int)
        return [f.name for f in lief.PE.RuntimeFunctionX64.UNWIND_FLAGS if f in flag_obj]
    except Exception:
        return [str(flags_int)]


def _get_unwind_reg_name(reg_int: int) -> str:
    """Maps the register integer to its name."""
    try:
        return lief.PE.RuntimeFunctionX64.UNWIND_REG(reg_int).name
    except Exception:
        return str(reg_int)


def _parse_x64_opcode(opcode) -> dict | None:
    if not opcode:
        return None

    data = {
        "name": opcode.opcode.name,
        "position": opcode.position,
    }

    if hasattr(opcode, "reg"):
        data["reg"] = enum_to_str(opcode.reg)
    if hasattr(opcode, "offset"):
        data["offset"] = opcode.offset
    if hasattr(opcode, "size"):
        data["size"] = opcode.size

    return data


def _parse_x64_unwind_info(ei) -> dict:
    """The unwind fields of one UNWIND_INFO, empty when LIEF could not read it."""
    if ei is None:
        return {}
    f_reg = _get_unwind_reg_name(ei.frame_reg) if hasattr(ei, "frame_reg") else None
    info = {
        "version": ei.version,
        "flags_raw": ei.flags,
        "flags": _parse_unwind_flags(ei.flags),
        "sizeof_prologue": ei.sizeof_prologue,
        "count_opcodes": ei.count_opcodes,
        "frame_reg": f_reg,
        "frame_reg_offset": ei.frame_reg_offset,
        "handler_rva": ADDRESS_FMT.format(ei.handler).strip() if ei.handler else "0x0",
        "opcodes": [_parse_x64_opcode(o) for o in ei.opcodes],
    }
    return info


# The CHPE code range map's entry types, in the spellings blint uses for
# architectures elsewhere. AMD64 is the x64 ISA (Microsoft's CHPE documentation
# and the IMAGE_ARM64EC_CHPE_METADATA_XCODE_RANGE type it defines call the
# range entries ARM64, ARM64EC and AMD64); a type LIEF learns about later is
# carried through lower-cased rather than dropped.
_CHPE_RANGE_TYPE_NAMES = {
    "ARM64": "arm64",
    "ARM64EC": "arm64ec",
    "AMD64": "x86_64",
}


def parse_chpe_code_ranges(parsed_obj) -> dict:
    """Read the CHPE code range map of an ARM64EC or ARM64X image.

    An ARM64EC image is a PE whose executable code mixes AArch64 code
    (compiled to the ARM64EC ABI) with real x86-64 code, and an ARM64X image
    adds a third kind; the loader tells them apart through the code range
    map in the CHPE load configuration (``IMAGE_ARM64EC_CHPE_METADATA``,
    documented in Microsoft's "Understanding Arm64EC ABI and assembly
    code"). The map is the only authority on which bytes decode as which
    architecture: the COFF header's machine field cannot be trusted here,
    because an ARM64EC image carries AMD64 in it so x64 tooling accepts the
    file. Ranges are RVAs, sorted and non-overlapping, so the disassembly
    input can be split per instruction set with a lookup per start address.

    Returns a dict with ``status`` ("parsed", "absent" when the image has no
    CHPE metadata, or "parse_failed" with the exception name), the metadata
    ``version`` and the ``ranges`` list. An unreadable map means the split
    cannot be done honestly, and the caller records that instead of decoding
    the whole image with one architecture.
    """
    out: dict = {"status": "absent", "ranges": []}
    try:
        if not getattr(parsed_obj, "has_configuration", False):
            return out
        chpe = parsed_obj.load_configuration.chpe_metadata
        if chpe is None:
            return out
        out["version"] = int(getattr(chpe, "version", 0) or 0)
        ranges = []
        for entry in chpe.code_ranges:
            type_name = str(getattr(entry.type, "name", entry.type) or "")
            ranges.append(
                {
                    "start": ADDRESS_FMT.format(entry.start).strip(),
                    "end": ADDRESS_FMT.format(entry.end).strip(),
                    "type": _CHPE_RANGE_TYPE_NAMES.get(type_name, type_name.lower()),
                }
            )
        ranges.sort(key=lambda r: int(r["start"], 16))
        out["ranges"] = ranges
        out["status"] = "parsed"
    except (AttributeError, TypeError, ValueError) as e:
        LOG.debug(f"CHPE code range map read failed: {type(e).__name__}: {e}")
        out["status"] = "parse_failed"
        out["parse_error"] = type(e).__name__
    return out


def _lacks_unwind_info(exceptions_list: list[dict]) -> bool:
    """True when an x64 entry, or the entry it chains to, has no unwind fields."""
    return any(
        "unwind_rva" in block and "version" not in block
        for entry in exceptions_list
        for block in (entry, entry.get("chained") or {})
    )


def parse_pe_exceptions(exceptions) -> list[dict]:
    exceptions_list = []
    for exc in exceptions:
        em = {
            "arch": exc.arch.name,
            "rva_start": ADDRESS_FMT.format(exc.rva_start).strip(),
            "section_offset": exc.offset,
            "raw_str": str(exc),
        }
        if isinstance(exc, lief.PE.RuntimeFunctionX64):
            em["rva_end"] = ADDRESS_FMT.format(exc.rva_end).strip()
            em["size"] = exc.size
            em["unwind_rva"] = ADDRESS_FMT.format(exc.unwind_rva).strip()
            ei = exc.unwind_info
            em.update(_parse_x64_unwind_info(ei))
            if hasattr(ei, "chained") and ei.chained:
                chained_obj = ei.chained
                chained_info = chained_obj.unwind_info
                em["chained"] = {
                    "arch": chained_obj.arch.name,
                    "rva_start": ADDRESS_FMT.format(chained_obj.rva_start).strip(),
                    "rva_end": ADDRESS_FMT.format(chained_obj.rva_end).strip(),
                    "size": chained_obj.size,
                    "unwind_rva": ADDRESS_FMT.format(chained_obj.unwind_rva).strip(),
                    **_parse_x64_unwind_info(chained_info),
                }
        elif isinstance(exc, lief.PE.RuntimeFunctionAArch64):
            em["rva_end"] = ADDRESS_FMT.format(exc.rva_end).strip()
            em["length"] = exc.length
            em["flags"] = exc.flag.name
            if _aarch64_is_fragment(exc):
                em["fragment"] = True
        exceptions_list.append(em)
    _join_aarch64_fragments(exceptions_list)
    return exceptions_list


# ARM64 unwind codes and their byte lengths, keyed by the first byte. The
# table follows the "ARM64 exception handling" page on Microsoft Learn.
_AARCH64_END = 0xE4
_AARCH64_END_C = 0xE5


def _aarch64_unwind_code_length(first: int) -> int:
    if first < 0xC0:
        return 1  # alloc_s, save_r19r20_x, save_fplr, save_fplr_x
    if first < 0xE0:
        return 2  # alloc_m and the save_reg* / save_freg* pairs, alloc_z
    if first == 0xE0:
        return 4  # alloc_l
    if first in (0xE2, 0xF8):
        return 2  # add_fp, reserved custom
    if first in (0xE7, 0xF9):
        return 3  # save_any_reg, reserved custom
    if first == 0xFA:
        return 4
    if first == 0xFB:
        return 5
    return 1


def _aarch64_is_fragment(exc) -> bool:
    """True when the .pdata entry is a fragment of another function.

    A packed entry says so with the PACKED_FRAGMENT flag. An unpacked entry
    whose prolog codes reach ``end_c`` before ``end`` describes a phantom or
    partial prolog chained to the primary fragment's prolog: the fragment
    starts in the middle of a function whose frame is already set up.
    """
    flag = getattr(exc, "flag", None)
    if flag == lief.PE.RuntimeFunctionAArch64.PACKED_FLAGS.PACKED_FRAGMENT:
        return True
    codes = getattr(exc, "unwind_code", None)
    if codes is None:
        return False
    try:
        data = bytes(codes)
    except (TypeError, ValueError):
        return False
    cursor = 0
    while cursor < len(data):
        first = data[cursor]
        if first == _AARCH64_END:
            return False
        if first == _AARCH64_END_C:
            return True
        cursor += _aarch64_unwind_code_length(first)
    return False


def _join_aarch64_fragments(exceptions_list: list[dict]) -> None:
    """Mark each fragment that directly follows its parent's code.

    MSVC shrink-wraps ARM64 functions into contiguous .pdata entries; the
    later ones are fragments with no prolog of their own. A fragment whose
    start is the previous entry's end continues that function, so it gets
    ``fragment_of`` with the function's start and is not a function start
    itself, and the function's first entry gets ``function_length`` covering
    all of its fragments. A fragment placed elsewhere keeps its own entry.
    """
    ordered = sorted(
        (entry for entry in exceptions_list if entry.get("arch") == "ARM64"),
        key=lambda entry: int(entry["rva_start"], 16),
    )
    owner = None
    previous_end = None
    for entry in ordered:
        start = int(entry["rva_start"], 16)
        end = int(entry["rva_end"], 16)
        if entry.get("fragment") and owner is not None and start == previous_end:
            entry["fragment_of"] = owner["rva_start"]
            owner["function_length"] = end - int(owner["rva_start"], 16)
        else:
            owner = entry
        previous_end = end


def _pe_has_canary(parsed_obj: lief.PE.Binary, metadata: dict) -> bool | None:
    """Explicit canary verdict for a PE, or None when there is no evidence.

    Drives ``has_canary`` (and through it CHECK_CANARY) the same way the ELF
    and Mach-O paths do — the rule only fires on an explicit ``False``, so a
    PE that never set the key silently read as protected. Evidence order:
    the stack-protector runtime an image IMPORTS proves the fact (an import
    table is the whole surface a dynamically linked build can call), and the
    load-config guard flag is the MSVC ``/GS`` source, the same one
    ``construct_security_properties`` uses for ``security_properties.canary``.
    A ``.symtab`` definition is deliberately not evidence: mingw-w64 links
    ``__stack_chk_fail`` into every image whether or not any function uses
    it, so a defined symbol says nothing. Images that neither import the
    runtime nor carry a load configuration get no verdict here; the
    call-counting verdict under ``--disassemble``
    (:func:`apply_pe_chk_call_facts`) is the other evidence path.
    """
    for symbol in metadata.get("imports") or []:
        if not isinstance(symbol, dict):
            continue
        name = symbol.get("short_name") or symbol.get("name") or ""
        if isinstance(name, str) and any(
            marker in name.lower() for marker in PE_STACK_CHK_MARKERS
        ):
            return True
    try:
        if not parsed_obj.has_configuration:
            return None
        load_config = parsed_obj.load_configuration
        guard_flags = lief.PE.LoadConfiguration.IMAGE_GUARD
        return not load_config.has(guard_flags.SECURITY_COOKIE_UNUSED)
    except (AttributeError, TypeError, ValueError):
        return None


def _plain_pe_call_name(name: str) -> str:
    """The C name of a call target: the ``dll.dll::name`` qualifier stripped."""
    return name.rsplit("::", 1)[-1]


# The functions a stack-protected function calls: mingw-w64's
# ``__stack_chk_fail`` and MSVC's ``__security_check_cookie``. The guard is
# a variable, not a call, and ``_RTC_CheckStackVars`` is the /RTCs debug
# check, not a canary.
PE_CANARY_CALL_MARKERS = ("security_check_cookie", "stack_chk_fail")


def _pe_is_canary_name(name: str) -> bool:
    return any(marker in _plain_pe_call_name(name).lower() for marker in PE_CANARY_CALL_MARKERS)


def _pe_is_fortify_name(name: str) -> bool:
    plain = _plain_pe_call_name(name).lower()
    return plain.startswith("__") and plain.endswith("_chk") and not plain.startswith("__stack_chk")


def _pe_called_targets(metadata: dict) -> tuple[set[int], set[str]]:
    """The addresses and names of every call target the disassembly named."""
    addresses: set[int] = set()
    names: set[str] = set()
    for func in (metadata.get("disassembled_functions") or {}).values():
        if not isinstance(func, dict):
            continue
        for target in func.get("direct_call_targets") or []:
            if not isinstance(target, dict):
                continue
            raw = target.get("target_address")
            try:
                addresses.add(int(raw, 16))
            except (TypeError, ValueError):
                pass
            name = target.get("target_name")
            if isinstance(name, str) and name:
                names.add(name)
    return addresses, names


def _coff_function_addresses(parsed_obj: lief.PE.Binary, imagebase: int, section_rvas: dict[int, int]) -> dict[int, str]:
    """``address -> name`` of the functions the image's COFF symbol table defines.

    A COFF symbol's value is an offset into its section (``section_idx``
    counts from 1), so the address is the image base plus the section's
    RVA plus that value. Only function symbols count: section, file and
    data entries name no call target.
    """
    out: dict[int, str] = {}
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        for symbol in parsed_obj.symbols:
            if not symbol or not getattr(symbol, "is_function", False):
                continue
            rva = section_rvas.get(int(symbol.section_idx))
            name = symbol.name
            if rva is None or not name:
                continue
            out.setdefault(imagebase + rva + int(symbol.value), name)
    return out


def _pe_chk_symbol_addresses(parsed_obj: lief.PE.Binary, metadata: dict, exe_file: str) -> tuple[dict[int, str], bool]:
    """Where the image's own check functions sit, and whether names are complete.

    mingw-w64 links ``__stack_chk_fail`` and the ``__*_chk`` wrappers into
    every image statically, so their names exist only in the CodeView PDB
    beside it or, when the image kept one, in its COFF symbol table. The
    PDB's public symbols are read through :func:`pdb_public_symbols` and
    joined by GUID and age, so a PDB from another build names nothing. The
    completeness flag says whether one of those sources named the image's
    functions: without one, the absence of a named check call proves
    nothing and no verdict may be given. Strings that only look like file
    names (``helper.dll`` in ``.rdata``) are not a source.
    """
    imagebase = int(getattr(parsed_obj.optional_header, "imagebase", 0) or 0)
    section_rvas = {}
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        section_rvas = {
            index: int(section.virtual_address)
            for index, section in enumerate(parsed_obj.sections, start=1)
        }
    codeview = (metadata.get("debug") or {}).get("codeview") or {}
    publics = pdb_public_symbols(
        exe_file,
        codeview.get("pdb_path"),
        codeview.get("guid"),
        codeview.get("age"),
        imagebase,
        section_rvas,
    )
    coff = _coff_function_addresses(parsed_obj, imagebase, section_rvas) if imagebase else {}
    addresses: dict[int, str] = {}
    for address, name in [(a, n) for n, a in publics.items()] + list(coff.items()):
        if _pe_is_canary_name(name) or _pe_is_fortify_name(name):
            addresses.setdefault(address, name)
    return addresses, bool(publics) or bool(coff)


def apply_pe_chk_call_facts(metadata: dict, parsed_obj: lief.PE.Binary, exe_file: str) -> None:
    """Canary and FORTIFY verdicts from the calls the disassembly named.

    mingw-w64 images link the stack-protector and fortify runtimes
    statically, so the facts read from calls rather than from the
    functions' presence: a call to ``__stack_chk_fail`` proves a canary,
    and a call to a ``__*_chk`` wrapper proves FORTIFY. Both verdicts
    exist only under ``--disassemble`` — without the call naming
    ``has_canary`` stays unset and ``memory_safety.fortify`` stays absent,
    which is the "not determined" answer. When no source names the image's
    internal functions (no PDB beside a stripped image), the absence of a
    named call proves nothing: the fact then reads ``not determined`` with
    its reason rather than a negative verdict, and ``has_canary`` gets no
    verdict at all.
    """
    disassembled = metadata.get("disassembled_functions")
    if not isinstance(disassembled, dict) or not disassembled:
        return
    called_addresses, called_names = _pe_called_targets(metadata)
    chk_addresses, names_complete = _pe_chk_symbol_addresses(parsed_obj, metadata, exe_file)
    canary_calls = sorted(
        {
            name
            for name in called_names
            if _pe_is_canary_name(name)
        }
        | {
            chk_addresses[address]
            for address in called_addresses
            if address in chk_addresses and _pe_is_canary_name(chk_addresses[address])
        }
    )
    fortify_calls = sorted(
        {
            _plain_pe_call_name(name)
            for name in called_names
            if _pe_is_fortify_name(name)
        }
        | {
            chk_addresses[address]
            for address in called_addresses
            if address in chk_addresses and _pe_is_fortify_name(chk_addresses[address])
        }
    )
    # A verdict the import table or the load configuration already proved
    # stays: the call evidence only adds what they could not see.
    if canary_calls:
        metadata["has_canary"] = True
    elif names_complete and metadata.get("has_canary") is not True:
        metadata["has_canary"] = False
    memory_safety = metadata.setdefault("memory_safety", {})
    if (memory_safety.get("fortify") or {}).get("status") == "fortified" and not fortify_calls:
        return
    if fortify_calls:
        memory_safety["fortify"] = {
            "status": "fortified",
            "reason": None,
            "symbols": fortify_calls,
        }
    elif names_complete:
        memory_safety["fortify"] = {
            "status": "not fortified",
            "reason": "no_chk_call_named",
            "symbols": [],
        }
    else:
        memory_safety["fortify"] = {
            "status": "not determined",
            "reason": "no_chk_call_names",
            "symbols": [],
        }
    fortify = memory_safety.get("fortify") or {}
    if fortify.get("status") in ("fortified", "not fortified"):
        metadata.setdefault("security_properties", {})["fortified"] = (
            fortify["status"] == "fortified"
        )


def pe_debug_directory_facts(
    parsed_obj: lief.PE.Binary, exe_file: str, debug_block: dict | None = None
) -> dict:
    """The debug-directory facts the security properties need.

    Sources the W1.1 ``debug`` block when the caller has one (one parse, one
    source), falling back to the narrow W0.3 read for metadata that predates
    the block (parse cache). ``has_debug_directory`` distinguishes "no debug
    directory at all" from "a directory without the entry in question" — the
    difference between a property that cannot be computed (omit, record the
    gap) and one that was computed as False.
    """
    facts = {
        "has_debug_directory": False,
        "has_entries": False,
        "codeview_pdb_path": None,
        "ex_dllcharacteristics": None,
    }
    if isinstance(debug_block, dict) and debug_block:
        facts["has_debug_directory"] = True
        facts["has_entries"] = bool(debug_block.get("entries"))
        codeview = debug_block.get("codeview") or {}
        pdb_path = codeview.get("pdb_path")
        if isinstance(pdb_path, str) and pdb_path.strip():
            facts["codeview_pdb_path"] = pdb_path.strip()
        if debug_block.get("ex_dllcharacteristics"):
            # The block carries flag names; recover the raw value's meaning
            # by decoding from the names — CET bits are what matters here.
            names = debug_block["ex_dllcharacteristics"]
            facts["ex_names"] = names
            return facts
        return facts
    try:
        if not parsed_obj.has_debug:
            return facts
        entries = list(parsed_obj.debug)
    except (AttributeError, TypeError, ValueError):
        return facts
    facts["has_debug_directory"] = True
    facts["has_entries"] = bool(entries)
    ex_payload = b""
    for entry in entries:
        with contextlib.suppress(AttributeError, TypeError, ValueError):
            entry_type = int(entry.type.value)
            if entry_type == 2 and not facts["codeview_pdb_path"]:  # CODEVIEW
                filename = getattr(entry, "filename", None)
                if isinstance(filename, str) and filename.strip():
                    facts["codeview_pdb_path"] = filename.strip()
            elif entry_type == IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS and not ex_payload:
                with contextlib.suppress(AttributeError, TypeError, ValueError):
                    ex_payload = bytes(entry.payload)
                if len(ex_payload) < 4:
                    with contextlib.suppress(
                        OSError, AttributeError, TypeError, ValueError
                    ), open(exe_file, "rb") as handle:
                        handle.seek(int(entry.pointerto_rawdata))
                        ex_payload = handle.read(4)
    if len(ex_payload) >= 4:
        facts["ex_dllcharacteristics"] = int.from_bytes(ex_payload[:4], "little")
    return facts


def construct_pe_security_properties(metadata: dict, parsed_obj: lief.PE.Binary, exe_file: str):
    """Security properties for a PE, each from its named source (A.3, V4).

    The tristate discipline governs every key: computed from the named
    source and reported whatever the value when the source is present,
    omitted when the source is absent — never defaulted. Sources, in order:

    - optional header ``DLLCharacteristics`` (always present in a parsed
      image): ``aslr``, ``high_entropy_va``, ``dep``, ``force_integrity``
      through the structured block's flags, and ``seh`` on x86 from
      ``NO_SEH``.
    - load configuration: ``cfg`` (``CF_INSTRUMENTED``), ``xfg``,
      ``rfg``, ``retpoline``, ``cast_guard``, ``safe_delay_load``,
      ``cfg_export_suppression`` from the GuardFlags bit decode;
      ``gs_canary`` from ``SecurityCookie`` != 0 and the
      ``SECURITY_COOKIE_UNUSED`` flag; ``safe_seh`` on x86 from
      ``SEHandlerCount``; ``eh_cont`` from the
      ``EH_CONTINUATION_TABLE_PRESENT`` GuardFlags bit, the ``/guard:ehcont``
      property, deliberately *not* read as CET.
    - debug directory: ``cet_shadow_stack`` from the EX_DLLCHARACTERISTICS
      entry's ``CET_COMPAT`` bit — user-mode CET is a debug-directory claim,
      not a GuardFlags one; ``debug_info`` from the CodeView PDB path,
      replacing the COFF ``stripped`` guess.
    - PE header machine type: ``arm64ec``/``arm64x``.
    - signature table: ``authenticode_scope`` = ``embedded``; catalog
      signing (W2.3) is not yet resolved, so a non-embedded scope is
      recorded as a gap rather than guessed as ``none``.

    Returns the properties plus the ``security_properties_gaps`` list in the
    Mach-O style: an unreadable load configuration or an unresolvable
    Authenticode scope is a declared blind spot, never a thin ``false``.
    """
    properties = {
        "nx": metadata.get("has_nx", False),
        # True when no loadable section maps the same bytes writable and
        # executable, which trivially holds for formats without sections.
        "w_xor_x": not metadata.get("wx_segments"),
        "pie": metadata.get("is_pie", False),
        "is_signed": bool(metadata.get("signatures")),
    }
    gaps: list[str] = []
    structured = metadata.get("dll_characteristics_structured")
    flags = set(structured.get("flags") or []) if isinstance(structured, dict) else None
    machine_value = metadata.get("machine_type_value")
    is_x86 = machine_value == 0x014C  # IMAGE_FILE_MACHINE_I386
    if flags is None:
        # Optional-header DLL characteristics are a fixed field of every PE;
        # reaching this means the metadata predates the structured block
        # (parse cache) and none of the bitfield answers can be given.
        gaps.append("dll_characteristics")
    else:
        properties["aslr"] = "DYNAMIC_BASE" in flags
        properties["high_entropy_va"] = "HIGH_ENTROPY_VA" in flags
        properties["dep"] = "NX_COMPAT" in flags
        properties["force_integrity"] = "FORCE_INTEGRITY" in flags
        if is_x86:
            properties["seh"] = "NO_SEH" not in flags

    load_config = parsed_obj.load_configuration if parsed_obj.has_configuration else None
    if load_config is None:
        gaps.append("load_configuration")
    else:
        # Collected separately and merged only on a full decode, so a
        # mid-parse failure can never leave partial load-config answers
        # beside a gap claiming the source was unreadable.
        lc_properties: dict = {}
        try:
            guard_flags = int(load_config.guard_flags)
            lc_properties["cfg"] = bool(guard_flags & 0x00000100)  # CF_INSTRUMENTED
            # Cross-format key kept for diff/Mach-O/ELF consumers; one source.
            lc_properties["control_flow_guard"] = lc_properties["cfg"]
            lc_properties["xfg"] = bool(guard_flags & 0x00800000)
            lc_properties["forward_edge_cfi"] = lc_properties["cfg"] or lc_properties["xfg"]
            lc_properties["rfg"] = bool(guard_flags & 0x00020000)  # RF_INSTRUMENTED
            lc_properties["retpoline"] = bool(guard_flags & 0x00100000)
            lc_properties["cast_guard"] = bool(guard_flags & 0x01000000)
            lc_properties["safe_delay_load"] = bool(guard_flags & 0x00001000)
            lc_properties["cfg_export_suppression"] = bool(guard_flags & 0x00008000)
            cookie_unused = bool(guard_flags & 0x00000800)
            try:
                cookie = int(load_config.security_cookie or 0)
            except (AttributeError, TypeError, ValueError):
                cookie = 0
            lc_properties["gs_canary"] = bool(cookie) and not cookie_unused
            # Cross-format key: same computed value as gs_canary.
            lc_properties["canary"] = lc_properties["gs_canary"]
            # /guard:ehcont: the EH continuation table the NtContinue and
            # SetThreadContext instruction-pointer validation reads. The
            # bit is IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT (0x00400000,
            # IMAGE_GUARD in winnt.h); Microsoft Learn's /guard:ehcont page
            # documents that the table count may be 0 and the image still
            # counts as carrying EHCONT data, so the GuardFlags bit alone
            # is the property and the count is never read as evidence of
            # absence.
            lc_properties["eh_cont"] = bool(guard_flags & 0x00400000)
            if is_x86:
                try:
                    lc_properties["safe_seh"] = int(load_config.se_handler_count or 0) > 0
                except (AttributeError, TypeError, ValueError):
                    lc_properties["safe_seh"] = False
            # /DEPENDENTLOADFLAG: LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800) makes the
            # loader resolve this image's dependencies from System32 only, so
            # a DLL planted beside it is never picked up.
            try:
                dependent_load_flags = int(load_config.dependent_load_flags or 0)
            except (AttributeError, TypeError, ValueError):
                dependent_load_flags = 0
            lc_properties["dll_search_system32"] = bool(dependent_load_flags & 0x800)
            if int(load_config.enclave_configuration_ptr or 0):
                # Presence-only: the enclave configuration either exists or
                # the property is omitted; absence is the Windows norm, not a
                # computed False.
                lc_properties["enclave"] = True
            properties.update(lc_properties)
        except (AttributeError, TypeError, ValueError) as e:
            LOG.debug(f"Error decoding load configuration for security properties: {e}")
            gaps.append("load_configuration")

    debug_facts = pe_debug_directory_facts(
        parsed_obj, exe_file, metadata.get("debug")
    )
    if not debug_facts["has_debug_directory"]:
        gaps.append("debug_info")
        gaps.append("cet_shadow_stack")
    else:
        if "ex_names" in debug_facts:
            # W1.1 block source: the names are already decoded.
            ex_names = debug_facts["ex_names"]
            properties["cet_shadow_stack"] = "CET_COMPAT" in ex_names
            if properties["cet_shadow_stack"]:
                properties["cet_shadow_stack_strict"] = (
                    "CET_COMPAT_STRICT_MODE" in ex_names
                )
        elif ex_value := debug_facts["ex_dllcharacteristics"]:
            properties["cet_shadow_stack"] = bool(ex_value & 0x01)  # CET_COMPAT
            if properties["cet_shadow_stack"]:
                properties["cet_shadow_stack_strict"] = bool(ex_value & 0x02)
        else:
            # A directory without the entry: the image makes no CET claim,
            # which is a computed False, not a gap.
            properties["cet_shadow_stack"] = False
        if pdb_path := debug_facts["codeview_pdb_path"]:
            properties["debug_info"] = "full"
            properties["debug_info_pdb_path"] = pdb_path
        elif debug_facts["has_entries"]:
            properties["debug_info"] = "codeview_only"
        else:
            properties["debug_info"] = "none"

    properties["arm64ec"] = bool(metadata.get("is_arm64ec"))
    properties["arm64x"] = bool(metadata.get("is_arm64x"))

    if metadata.get("signatures"):
        properties["authenticode_scope"] = "embedded"
    else:
        # Catalog signing (W2.3) is not resolved yet, so neither "catalog"
        # nor "none" is knowable; an unsigned-embedded image stays a gap.
        gaps.append("authenticode_scope")
    # W2.2: page hashes come from the code_signature block's per-signature
    # facts. Stated either way when a signature was parsed; a malformed or
    # absent block stays a gap because the tristate has no source to read.
    code_signature = metadata.get("code_signature")
    if isinstance(code_signature, dict) and code_signature.get("parse_status") == "parsed":
        page_hashed = any(
            (sig.get("page_hashes") or {}).get("present")
            for sig in code_signature.get("signatures", [])
        )
        if page_hashed or not code_signature.get("signature_walk_truncated"):
            properties["signed_page_hashes"] = page_hashed
        else:
            # A truncated walk has not seen every signature, so "none of them
            # carries page hashes" is a claim it cannot make.
            gaps.append("signed_page_hashes")
    else:
        gaps.append("signed_page_hashes")
    return properties, gaps


def parse_pe_load_config(parsed_obj: lief.PE.Binary) -> dict:
    """
    Parses the Load Configuration to extract Guard flags, Code Integrity,
    Enclaves, and Volatile Metadata.
    """
    lc_info: dict = {}
    if not parsed_obj.has_configuration:
        return lc_info
    try:
        load_config = parsed_obj.load_configuration
        lc_info["guard_flags"] = load_config.guard_flags
        # Ground rule 28: the flag names come from blint's winnt.h-derived
        # table (pe_constants) keyed by the numeric value, never from a
        # dependency's rendered enum. The legacy guard_cf_flags rendering is
        # kept alongside for one release.
        lc_info["guard_flags_flags"] = decode_guard_flags(int(load_config.guard_flags))
        lc_info["guard_cf_function_table_stride"] = guard_cf_function_table_stride(
            int(load_config.guard_flags)
        )
        lc_info["guard_cf_flags"] = [
            str(flag).split(".")[-1] for flag in load_config.guard_cf_flags_list
        ]
        for field in ("security_cookie", "se_handler_table", "se_handler_count"):
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if (value := getattr(load_config, field, None)) is not None:
                    lc_info[field] = int(value)
        if hasattr(load_config, "code_integrity"):
            ci = load_config.code_integrity
            if ci:
                lc_info["code_integrity"] = {
                    "flags": ci.flags,
                    "catalog": ci.catalog,
                    "catalog_offset": ci.catalog_offset,
                    "reserved": ci.reserved,
                }
        if hasattr(load_config, "enclave_config") and load_config.enclave_config:
            enclave = load_config.enclave_config
            lc_info["enclave_config"] = {
                "policy_flags": enclave.policy_flags,
                "profile_id": [hex(x) for x in enclave.family_id],
                "image_id": [hex(x) for x in enclave.image_id],
                "security_version": enclave.security_version,
                "enclave_size": enclave.enclave_size,
                "nb_threads": enclave.nb_threads,
                "imports": [
                    {"name": imp.import_name, "type": enum_to_str(imp.type)}
                    for imp in enclave.imports
                ],
            }
        if hasattr(load_config, "volatile_metadata") and load_config.volatile_metadata:
            vm = load_config.volatile_metadata
            lc_info["volatile_metadata"] = {
                "min_version": vm.min_version,
                "max_version": vm.max_version,
                "access_table_size": vm.access_table_size,
                "info_ranges_size": vm.info_ranges_size,
            }
        checks = {
            "guard_rf_verify_stackpointer": load_config.guard_rf_verify_stackpointer_function_pointer,
            "guard_xfg_check": load_config.guard_xfg_check_function_pointer,
            "guard_eh_continuation": load_config.guard_eh_continuation_count,
            "dynamic_value_reloc_table": load_config.dynamic_value_reloctable_offset,
        }
        lc_info["runtime_checks"] = {k: v for k, v in checks.items() if v}
    except (AttributeError, Exception) as e:
        LOG.debug(f"Error parsing Load Configuration: {e}")
    return lc_info


def _pe_section_bytes(parsed_obj: lief.PE.Binary, wanted: Iterable[str]) -> list:
    """Return the raw bytes of the named PE sections.

    Only the sections a scan looks at are read, so a large image does not pay to
    copy its resource and relocation sections into memory as well.

    Args:
        parsed_obj: The parsed PE binary.
        wanted: Lowercased section names to collect.

    Returns:
        list: (section name, bytes) pairs, empty if the content is unreadable.
    """
    sections = []
    wanted_names = {name.lower() for name in wanted}
    try:
        for section in parsed_obj.sections:
            name = (decode_lief_name(section.name) or "").rstrip("\x00")
            if name.lower() not in wanted_names:
                continue
            if content := section.content:
                sections.append((name, bytes(content)))
    except (AttributeError, TypeError, ValueError) as e:
        LOG.debug(f"Unable to read PE section content: {e}")
    return sections


def _pe_data_section_bytes(parsed_obj: lief.PE.Binary) -> list:
    """Return the raw bytes of the PE data sections that can hold IOCTL tables."""
    return _pe_section_bytes(parsed_obj, IOCTL_TABLE_SECTIONS)


def _may_hold_pointed_data(section) -> bool:
    """Whether a pointer argument could target this section."""
    if not isinstance(section, lief.ELF.Section):
        return True
    return (
        section.type == lief.ELF.Section.TYPE.PROGBITS
        and section.has(lief.ELF.Section.FLAGS.ALLOC)
        and not section.has(lief.ELF.Section.FLAGS.EXECINSTR)
    )


def _pointer_string_resolver(parsed_obj) -> Callable[[int], str | None]:
    """Build the constant→string resolver for the call-site arguments block.

    Returns a callable mapping one recovered integer constant to the string
    it points at in this image, or None. The constant is a candidate pointer
    only when it lands inside a mapped section of *this* binary — the one
    format-aware fact the format-agnostic recovery cannot know for itself.
    Results are memoized per constant because the same value is recovered at
    many call sites.

    PE sections carry RVAs while the disassembly and the constants it
    recovers live at absolute VAs — with the default image base a PE names
    every address ``0x140...``, above any RVA the sections report — so the
    image base is added to the ranges before the comparison. ELF and Mach-O
    sections already carry absolute addresses and contribute nothing. For
    ELF only allocated, non-executable ``PROGBITS`` sections count: symbol
    and string tables, notes and code are never what a call's argument
    points at, and decoding them turns integers into text.
    """
    ranges: list[tuple[int, int]] = []
    imagebase = 0
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        imagebase = int(parsed_obj.optional_header.imagebase or 0)
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        for section in parsed_obj.sections:
            va = int(section.virtual_address or 0)
            size = int(section.size or 0)
            if va and size and _may_hold_pointed_data(section):
                ranges.append((va + imagebase, va + imagebase + size))
    ranges.sort()
    resolved: dict[int, str | None] = {}

    def resolve(value: int) -> str | None:
        if value in resolved:
            return resolved[value]
        result = None
        if any(start <= value < end for start, end in ranges):
            data = b""
            with contextlib.suppress(Exception):
                data = bytes(
                    parsed_obj.get_content_from_virtual_address(value, _POINTER_STRING_MAX_READ)
                )
            result = decode_pointer_string(data, _POINTER_STRING_MIN_LEN)
        resolved[value] = result
        return result

    return resolve


def i386_address_test(parsed_obj) -> Callable[[int, int], bool] | None:
    """What decides whether an i386 instruction operand is an address.

    Returns None for any other architecture or format, and otherwise a
    function of the number and of the address of the four bytes that hold it.
    The number has to lie in a section of a PE or in a loaded segment of an
    ELF file. An ELF file that can be loaded anywhere also needs a dynamic
    relocation at those bytes that adds the load address (R_386_RELATIVE).
    Its addresses start at zero, where any small number would qualify. With
    any other type the number is what the loader adds to a symbol's address.
    """
    ranges: list[tuple[int, int]] = []
    relocated: set[int] | None = None
    if isinstance(parsed_obj, lief.PE.Binary):
        if parsed_obj.header.machine != lief.PE.Header.MACHINE_TYPES.I386:
            return None
        base = parsed_obj.optional_header.imagebase
        for section in parsed_obj.sections:
            start = base + section.virtual_address
            ranges.append((start, start + max(section.virtual_size, section.size)))
    elif isinstance(parsed_obj, lief.ELF.Binary):
        if parsed_obj.header.machine_type != lief.ELF.ARCH.I386:
            return None
        ranges += [
            (segment.virtual_address, segment.virtual_address + segment.virtual_size)
            for segment in parsed_obj.segments
            if segment.type == lief.ELF.Segment.TYPE.LOAD
        ]
        if parsed_obj.header.file_type != lief.ELF.Header.FILE_TYPE.EXEC:
            relocated = {
                entry.address
                for entry in parsed_obj.dynamic_relocations
                if entry.type == lief.ELF.Relocation.TYPE.X86_RELATIVE
            }
    else:
        return None

    def is_address(value: int, site: int) -> bool:
        if relocated is not None and site not in relocated:
            return False
        return any(start <= value < end for start, end in ranges)

    return is_address


def _read_table(unreadable: set[str], stage: str, reader: Callable[[], Any], empty: Any) -> Any:
    """Run one independent table reader so that its failure stays its own.

    Args:
        unreadable: Collects the names of the stages that failed.
        stage: Short name of the stage.
        reader: Reads the table.
        empty: The value to use when the table cannot be read.

    Returns:
        The reader's result, or ``empty``.
    """
    try:
        return reader()
    except (AttributeError, IndexError, TypeError, ValueError) as e:
        LOG.debug(f"Unable to read PE {stage}: {type(e).__name__}: {e}")
        unreadable.add(stage)
        return empty


def _parse_pe_exported_functions(parsed_obj: lief.PE.Binary) -> list[dict]:
    """The named export entries with their RVAs."""
    export_dir = parsed_obj.get_export()
    if not export_dir:
        return []
    return [
        {"name": name, "address": hex(getattr(entry, "address", 0) or 0)}
        for entry in export_dir.entries
        if (name := decode_lief_name(getattr(entry, "name", "")))
    ]


def _parse_pe_tls(parsed_obj: lief.PE.Binary) -> dict:
    """The TLS directory keys, empty for an image without one."""
    facts: dict = {}
    tls = parsed_obj.tls
    if tls:
        facts["tls_callbacks"] = [
            ADDRESS_FMT.format(cb).strip() for cb in getattr(tls, "callbacks", [])
        ]
        if hasattr(tls, "sizeof_zero_fill"):
            facts["tls_address_index"] = ADDRESS_FMT.format(tls.addressof_index).strip()
            facts["tls_sizeof_zero_fill"] = tls.sizeof_zero_fill
            facts["tls_data_template_len"] = len(tls.data_template)
            facts["tls_characteristics"] = tls.characteristics
            if tls.has_section:
                facts["tls_section_name"] = decode_lief_name(tls.section.name)
            if tls.has_data_directory:
                facts["tls_directory_type"] = str(tls.directory.type)
    return facts


def add_pe_metadata(exe_file: str, metadata: dict, parsed_obj: lief.PE.Binary) -> dict:
    """Adds PE metadata to the given metadata dictionary.

    Args:
        exe_file (str): The path of the executable file.
        metadata (dict): The dictionary to store the metadata.
        parsed_obj (lief.PE.Binary): The parsed object representing the PE binary.

    Returns:
        dict: The updated metadata dictionary. ``pe_unreadable_tables`` names
        the tables that could not be read and is absent when all were read.

    Raises:
        AttributeError: If the parsed object does not have the required attributes.
        IndexError: If there is an index error while accessing attributes.
        TypeError: If there is a type error while accessing attributes.
        ValueError: If there is a value error while accessing attributes.
    """
    unreadable: set[str] = set()
    try:
        metadata["binary_type"] = "PE"
        metadata["name"] = exe_file
        metadata["is_pie"] = parsed_obj.is_pie
        metadata["is_reproducible_build"] = parsed_obj.is_reproducible_build
        metadata["virtual_size"] = parsed_obj.virtual_size
        metadata["has_nx"] = parsed_obj.has_nx
        metadata["wx_segments"] = parse_pe_wx_sections(parsed_obj)
        metadata["imphash_pefile"] = lief.PE.get_imphash(parsed_obj, lief.PE.IMPHASH_MODE.PEFILE)
        metadata["imphash_lief"] = lief.PE.get_imphash(parsed_obj, lief.PE.IMPHASH_MODE.LIEF)
        metadata = add_pe_header_data(metadata, parsed_obj)
        metadata["load_configuration"] = parse_pe_load_config(parsed_obj)
        # W1.1: the debug directory block is parsed before the security
        # properties run, so debug_info/PDB and the CET tristate read one
        # source. The W0.3 facts fallback inside pe_debug_directory_facts
        # covers metadata exported before this block existed.
        metadata["debug"] = parse_pe_debug(parsed_obj, exe_file)
        # Legacy flat key (kept additive from W0.3) now sources the block:
        # one parse of the EX_DLLCHARACTERISTICS entry, not two.
        if (ex_names := metadata["debug"].get("ex_dllcharacteristics")) is not None:
            metadata["ex_dllcharacteristics"] = ex_names
        metadata["data_directories"] = parse_pe_data(parsed_obj)
        metadata["sections"] = []
        ep = parsed_obj.optional_header.addressof_entrypoint
        for sec in parsed_obj.sections:
            sec_size = max(getattr(sec, "virtual_size", 0), getattr(sec, "sizeof_raw_data", 0))
            if sec.virtual_address <= ep < (sec.virtual_address + sec_size):
                metadata["entry_point_section"] = decode_lief_name(sec.name)
            sec_data = {
                "name": decode_lief_name(sec.name),
                "entropy": sec.entropy,
                "virtual_size": getattr(sec, "virtual_size", 0),
                "raw_size": getattr(sec, "sizeof_raw_data", 0),
            }
            if hasattr(sec, "characteristics_lists"):
                sec_data["characteristics"] = [enum_to_str(c) for c in sec.characteristics_lists]
            metadata["sections"].append(sec_data)
        if parsed_obj.has_rich_header:
            rich = parsed_obj.rich_header
            metadata["rich_header"] = {
                "key": hex(rich.key),
                "entries": [
                    {"id": e.id, "build_id": e.build_id, "count": e.count} for e in rich.entries
                ],
            }
        # W1.1: the decoded rich header (checksum, comp.id products, the
        # toolchain facts) replaces the raw LIEF entry dump above when the
        # header can be read at the byte level; the LIEF shape stays the
        # fallback so a parse failure degrades instead of vanishing.
        if rich_decoded := decode_rich_header(exe_file):
            metadata["rich_header"] = rich_decoded
        metadata["authenticode"] = _read_table(
            unreadable, "authenticode", lambda: parse_pe_authenticode(parsed_obj), {}
        )
        metadata["signatures"] = _read_table(
            unreadable, "signatures", lambda: process_pe_signature(parsed_obj), []
        )
        # W2.1/W2.2: the structured code_signature block (signer, chain,
        # timestamps, nested signatures, page hashes) mirrors the Mach-O
        # block of the same name. The legacy ``authenticode`` key above
        # stays populated for one release (additive rule 15).
        metadata["code_signature"] = _read_table(
            unreadable,
            "code_signature",
            lambda: parse_pe_code_signature(parsed_obj, exe_file),
            {},
        )
        metadata["resources"] = _read_table(
            unreadable, "resources", lambda: process_pe_resources(parsed_obj), {}
        )
        if resources_extra := _read_table(
            unreadable,
            "resources",
            lambda: parse_pe_resources(parsed_obj, metadata["resources"]),
            {},
        ):
            # The parsed VERSIONINFO goes to the top level only; the legacy
            # rendered `resources.version_info` dict keeps its old shape.
            version_info_block = resources_extra.pop("version_info", None)
            metadata["resources"].update(resources_extra)
            if version_info_block and version_info_block.get("present"):
                # Top-level block for the SBOM identity work (03/D) and the
                # tier 0-1 presence gate; resources.version_metadata keeps
                # the flattened view it has always had.
                metadata["version_info"] = version_info_block
        metadata["is_arm64ec"] = parsed_obj.is_arm64ec
        metadata["is_arm64x"] = parsed_obj.is_arm64x
        # The code range map is the authority on which bytes decode as which
        # architecture in a hybrid image; an ARM64EC image's COFF machine is
        # AMD64 (so x64 loaders accept the file), which says nothing about
        # its code. Read for exactly these images, so every other PE's
        # metadata stays untouched.
        if metadata["is_arm64ec"] or metadata["is_arm64x"]:
            metadata["chpe_code_ranges"] = parse_chpe_code_ranges(parsed_obj)
        metadata["symtab_symbols"], exe_type = _read_table(
            unreadable, "symbols", lambda: parse_pe_symbols(parsed_obj.symbols), ([], "")
        )
        if exe_type:
            metadata["exe_type"] = exe_type
        # W1.2: imports go through pe_imports, which resolves ordinal
        # imports through the generated ordinal map and apiset names
        # (api-ms-win-*) through the generated snapshot, so the dependency
        # list and every consumer of it names real DLLs. The PE32 ordinal
        # flag is the 32-bit one; derived from the optional-header magic
        # directly — exe_type may now say dotnetbinary for the same image
        # (W3.1), which says nothing about the PE format width.
        pe_imagebase = parsed_obj.optional_header.imagebase
        is_pe32 = (
            parsed_obj.optional_header.magic == lief.PE.PE_TYPE.PE32
        )
        (
            metadata["imports"],
            metadata["dynamic_entries"],
        ) = _read_table(
            unreadable,
            "imports",
            lambda: pe_imports_parse(parsed_obj.imports, pe_imagebase, pe32=is_pe32),
            ([], []),
        )
        # A DLL's export table is its own symbol table: the COFF symbols
        # are gone from a released image, so the functions it offers are
        # the names the crypto inventory and the dependency reviews read.
        # Addresses are RVAs, the same space the section map walks.
        metadata["exported_functions"] = _read_table(
            unreadable, "exports", lambda: _parse_pe_exported_functions(parsed_obj), []
        )
        # Delay-load imports: parsed into their own list, never merged into
        # ``imports`` — the distinction between the tables is the signal
        # (01/A.6). Their DLLs join the dependency list under a DELAYLOAD
        # tag so the SBOM sees the dependency without conflating the tables.
        metadata["delay_imports"] = []
        delay_dll_entries: list[dict] = []
        if hasattr(parsed_obj, "delay_imports"):
            (
                metadata["delay_imports"],
                delay_dll_entries,
            ) = _read_table(
                unreadable,
                "delay_imports",
                lambda: parse_pe_delay_imports(
                    parsed_obj.delay_imports, pe_imagebase, pe32=is_pe32
                ),
                ([], []),
            )
        if metadata["delay_imports"]:
            metadata["delay_import_hash"] = delay_import_hash(metadata["delay_imports"])
            needed_names = {entry["name"].lower() for entry in metadata["dynamic_entries"]}
            for entry in delay_dll_entries:
                if entry["name"].lower() in needed_names:
                    # The same DLL is both directly imported and
                    # delay-loaded: the NEEDED entry speaks for the
                    # dependency, the tables stay distinct in imports vs
                    # delay_imports.
                    continue
                metadata["dynamic_entries"].append(entry)
        if metadata["imports"] or metadata["delay_imports"]:
            metadata["import_resolution"] = summarize_resolution(
                metadata["imports"],
                metadata["delay_imports"],
                [metadata["dynamic_entries"]],
            )
        # Stack-protector evidence, same as the ELF and Mach-O paths: an
        # explicit verdict (or none) rather than a silently absent key that
        # CHECK_CANARY collapses into "protected".
        if (pe_canary := _pe_has_canary(parsed_obj, metadata)) is not None:
            metadata["has_canary"] = pe_canary
        # Attempt to detect if this PE is a driver
        if metadata["dynamic_entries"]:
            for e in metadata["dynamic_entries"]:
                if e["name"] == "ntoskrnl.exe":
                    metadata["is_driver"] = True
                    break
        # W5.1: the driver identity block (kind, WDF binding, kernel object
        # paths, signing class) for every driver-shaped image. The block
        # needs imports and code_signature, both set above; binary.parse
        # refreshes it with the disassembly-derived facts (WDM callbacks,
        # dispatch routines) on the disassembly path.
        if driver_block := build_driver_block(metadata, parsed_obj):
            metadata["driver"] = driver_block
        # W5.4: the kernel-adjacent user-mode surface - the COM identity
        # the image references and the autostart/extension registry
        # surfaces it names (both section-byte scans; the rules that judge
        # them live in review_usermode_win.yml).
        if com_registration := collect_com_registration(parsed_obj):
            metadata["com_registration"] = com_registration
        if persistence := collect_persistence_surfaces(parsed_obj):
            metadata["persistence_surfaces"] = persistence
        if amsi := collect_amsi_references(parsed_obj):
            metadata["amsi_references"] = amsi
        if privilege_markers := collect_privilege_markers(parsed_obj):
            metadata["privilege_markers"] = privilege_markers
        rdata_section = parsed_obj.get_section(".rdata")
        text_section = parsed_obj.get_section(".text")
        # If there are no .rdata and .text section, then attempt to look for two alphanumeric sections
        if not rdata_section and not text_section:
            for section in parsed_obj.sections:
                if str(decode_lief_name(section.name)).removeprefix(".").isalnum():
                    if not rdata_section:
                        rdata_section = section
                    else:
                        text_section = section
        if rdata_section or text_section:
            add_rdata_symbols(metadata, rdata_section, text_section, parsed_obj.sections)
        pe_export_dir = _read_table(unreadable, "exports", parsed_obj.get_export, None)
        metadata["exports"] = _read_table(
            unreadable, "exports", lambda: parse_pe_exports(pe_export_dir), []
        )
        # W5.6: an export directory that is declared but yields no export
        # object (a directory RVA no section backs, a file truncated inside
        # the directory, a walk lief gave up on) must not read as "no
        # exports" - the host-plugin contracts are export-keyed, so an
        # unread directory is a detection gap, not an empty contract set
        # (rules 14/32). lief 1.0 returns None both for a genuinely absent
        # directory and for every unreadable one, so the declaration itself
        # is what separates them: rva == 0 is the clean no-export case and
        # stamps nothing.
        if pe_export_dir is None and not isinstance(
            pe_export_dir, lief.lief_errors
        ):
            export_directory_declared = False
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                declared = parsed_obj.data_directory(
                    lief.PE.DataDirectory.TYPES.EXPORT_TABLE
                )
                export_directory_declared = bool(declared.rva)
            if export_directory_declared:
                metadata["exports_read_status"] = "failed"
        elif isinstance(pe_export_dir, lief.lief_errors):
            metadata["exports_read_status"] = "failed"
        # A reader failure leaves the listing just as unread.
        if "exports" in unreadable:
            metadata["exports_read_status"] = "failed"
        # W1.2: forwarder targets are load-time dependencies the import
        # table never names — resolving an export that is a forwarder makes
        # the loader map the target DLL. They join the dependency list under
        # a FORWARDER tag, and the sorted target list feeds the dependency
        # graph in binary.analyze_import_deps.
        forwarder_targets: set[str] = set()
        for export_entry in metadata["exports"]:
            if not export_entry.get("forwarded_to"):
                continue
            library, _, _ = str(export_entry["forwarded_to"]).partition(".")
            target_lib = normalize_forwarder_library(library)
            if not target_lib:
                continue
            if apiset_host(target_lib):
                target_lib = apiset_host(target_lib)
            forwarder_targets.add(target_lib)
        known_names = {entry["name"].lower() for entry in metadata["dynamic_entries"]}
        for target_lib in sorted(forwarder_targets):
            if target_lib in known_names:
                continue
            metadata["dynamic_entries"].append({"name": target_lib, "tag": TAG_FORWARDER})
        if forwarder_targets:
            metadata["forwarder_targets"] = sorted(forwarder_targets)
        metadata["exceptions"] = _read_table(
            unreadable, "exceptions", lambda: parse_pe_exceptions(parsed_obj.exceptions), []
        )
        if _lacks_unwind_info(metadata["exceptions"]):
            unreadable.add("exceptions")
        for key in ("functions", "ctor_functions", "exception_functions"):
            metadata[key] = _read_table(
                unreadable, key, lambda name=key: parse_functions(getattr(parsed_obj, name)), []
            )
        # W3.1: a CLI header (data directory 14) makes this a managed
        # binary. ``exe_type`` records that decoupled from bitness — the
        # rule-15 exception argued in the packet — and the ECMA-335
        # metadata reader fills the ``dotnet`` block. ``is_dotnet`` keeps
        # its old meaning for the existing consumers.
        dotnet_block = parse_pe_dotnet(parsed_obj, exe_file)
        if dotnet_block is not None:
            metadata["is_dotnet"] = True
            metadata["dotnet"] = dotnet_block
            metadata["exe_type"] = "dotnetbinary"
        # W3.3: the publish shape (03/A.3). Runs for native PEs too,
        # because the two shapes that matter most there have no CLI header
        # at all: a single-file bundle, whose managed payload sits after
        # the sections, and a NativeAOT image, which must never be reported
        # as "not .NET" (ground rule 32). A file with no evidence of any
        # shape gets no block - silence, not a native verdict.
        shape_block = classify_dotnet_shape(
            parsed_obj, exe_file, metadata, dotnet_block
        )
        if shape_block is not None:
            metadata.setdefault("dotnet", {})["shape"] = shape_block
            if shape_block["kind"] in ("single_file_bundle", "native_aot"):
                # The managed origin is evidenced, but there is no CLI
                # metadata: ``is_dotnet`` stays false (it means "has CLI
                # metadata" to every existing consumer) and ``exe_type``
                # is left alone, because the file really is a native image
                # and the managed rules have nothing to read on it.
                metadata["dotnet"].setdefault("parse_status", "no_cli_metadata")
        # W3.2: a managed assembly's P/Invoke scopes are native
        # dependencies the import table never names — a DllImport maps at
        # first call, not at image load, which is exactly why the loader
        # does not list it. Each scope joins the dependency list under the
        # PINVOKE tag so the declaration set, the dependency graph and
        # CHECK_UNDECLARED_DEPENDENCIES see it without reading as a
        # loader-level NEEDED entry.
        if (metadata.get("dotnet") or {}).get("pinvoke"):
            known_names = {
                entry["name"].lower() for entry in metadata["dynamic_entries"]
            }
            for pinvoke_entry in metadata["dotnet"]["pinvoke"]:
                module_name = pinvoke_entry.get("module") or ""
                if not module_name or module_name.lower() in known_names:
                    continue
                known_names.add(module_name.lower())
                metadata["dynamic_entries"].append(
                    {"name": module_name, "tag": TAG_PINVOKE}
                )
        metadata["dotnet_dependencies"] = parse_overlay(parsed_obj)
        # W3.3: a single-file publish is the one shape that carries its whole
        # dependency set inside the executable, and it was the one shape
        # ``parse_overlay`` came back empty on — measured, {} on the 88 MB
        # single-file publish, because it searches the overlay for the
        # deps.json prefix and the bundler stores the file by offset with no
        # marker of its own. The manifest says where it is, so it is read
        # there instead of searched for, and the SBOM stops being empty for
        # exactly the applications that ship everything in one file.
        if not metadata["dotnet_dependencies"] and shape_block is not None:
            bundle_manifest = shape_block.get("bundle") or {}
            if raw_deps := read_bundle_deps_json(exe_file, bundle_manifest):
                with contextlib.suppress(Exception):
                    decoded = json.loads(raw_deps.decode("utf-8", "replace"))
                    if isinstance(decoded, dict) and decoded.get("libraries"):
                        metadata["dotnet_dependencies"] = decoded
                        metadata["dotnet"]["shape"]["deps_json_source"] = (
                            "single_file_bundle_manifest"
                        )
        metadata["go_dependencies"], metadata["go_formulation"] = parse_go_buildinfo(parsed_obj)
        metadata["rust_dependencies"] = parse_rust_buildinfo(parsed_obj)
        metadata["graalvm_sbom"] = parse_graalvm_sbom(parsed_obj)
        metadata.update(
            _read_table(unreadable, "tls", lambda: _parse_pe_tls(parsed_obj), {})
        )
        # W1.4: layout forensics facts (B.5) and the one pre-main summary
        # (B.1). The layout block needs the rich-header toolchain facts and
        # the go/dotnet markers set above; the pre-main block reads the
        # functions and ctor_functions parsed earlier. binary.parse refreshes
        # the pre-main block after disassembly so the anti-debug
        # reachability fact can see call targets.
        metadata["layout"] = parse_pe_layout(parsed_obj, exe_file, metadata)
        pre_main = parse_pre_main_execution(parsed_obj, metadata)
        if pre_main:
            metadata["pre_main_execution"] = pre_main
        nested_binary = parsed_obj.nested_pe_binary
        if nested_binary:
            LOG.debug("Binary has ARM64EC representation!")
            metadata["nested_binary"] = {
                "is_pie": nested_binary.is_pie,
                "is_reproducible_build": nested_binary.is_reproducible_build,
                "virtual_size": nested_binary.virtual_size,
                "has_nx": nested_binary.has_nx,
                "exports": parse_pe_exports(nested_binary.get_export()),
                "exceptions": parse_pe_exceptions(nested_binary.exceptions),
                "functions": parse_functions(nested_binary.functions),
                "ctor_functions": parse_functions(nested_binary.ctor_functions),
                "dotnet_dependencies": parse_overlay(nested_binary),
            }
    except (AttributeError, IndexError, TypeError, ValueError) as e:
        LOG.debug(f"Caught {type(e)}: {e} while parsing {exe_file} PE metadata.")
        raise
    finally:
        if unreadable:
            metadata["pe_unreadable_tables"] = sorted(unreadable)
    try:
        if hasattr(parsed_obj, "overlay") and parsed_obj.overlay:
            # V3/W0.2: the classified overlay residue, not the raw
            # past-the-sections region — the Authenticode certificate table is
            # subtracted and what remains is classified by magic in
            # pe_overlay, so a signed stock binary reports no overlay at all.
            if overlay_info := classify_pe_overlay(parsed_obj, exe_file):
                metadata["overlay_info"] = overlay_info
                # W4.3: installer families (nsis, sfx_7z, inno,
                # installshield) get documented header facts; sfx_7z adds
                # the appended 7z payload's member listing. CACHE_SCHEMA_
                # VERSION moved to 11 in this packet for this block.
                if installer_block := detect_installer(exe_file, overlay_info.get("classification")):
                    metadata["installer"] = installer_block
    except (AttributeError, TypeError, ValueError) as e:
        LOG.debug(f"Failed to parse PE overlay for {exe_file}: {e}")
    return metadata


def add_pe_header_data(metadata: dict, parsed_obj: lief.PE.Binary) -> dict:
    """Adds PE header data to the metadata dictionary.

    Args:
        metadata: The dictionary to store the metadata.
        parsed_obj: The parsed object representing the PE binary.

    Returns:
        The updated metadata dictionary.
    """
    dos_header = parsed_obj.dos_header
    if dos_header and not isinstance(dos_header, lief.lief_errors):
        try:
            metadata["magic"] = str(dos_header.magic)
            header = parsed_obj.header
            metadata["machine_type"] = enum_to_str(header.machine)
            machine_raw = getattr(header.machine, "value", header.machine)
            # Numeric IMAGE_FILE_MACHINE value. The machine_types rule gate
            # resolves the machine name through blint's own table in
            # pe_constants from this field, never from a rendered enum.
            metadata["machine_type_value"] = int(machine_raw)
            metadata["used_bytes_in_the_last_page"] = dos_header.used_bytes_in_last_page
            metadata["file_size_in_pages"] = dos_header.file_size_in_pages
            metadata["num_relocation"] = dos_header.numberof_relocation
            metadata["header_size_in_paragraphs"] = dos_header.header_size_in_paragraphs
            metadata["minimum_extra_paragraphs"] = dos_header.minimum_extra_paragraphs
            metadata["maximum_extra_paragraphs"] = dos_header.maximum_extra_paragraphs
            metadata["initial_relative_ss"] = dos_header.initial_relative_ss
            metadata["initial_sp"] = dos_header.initial_sp
            metadata["checksum"] = dos_header.checksum
            metadata["initial_ip"] = dos_header.initial_ip
            metadata["initial_relative_cs"] = dos_header.initial_relative_cs
            metadata["address_relocation_table"] = ADDRESS_FMT.format(
                dos_header.addressof_relocation_table
            ).strip()
            metadata["overlay_number"] = dos_header.overlay_number
            metadata["oem_id"] = dos_header.oem_id
            metadata["oem_info"] = dos_header.oem_info
            metadata["address_new_exeheader"] = ADDRESS_FMT.format(
                dos_header.addressof_new_exeheader
            ).strip()
            metadata["characteristics"] = ", ".join(
                [enum_to_str(chara) for chara in header.characteristics_list]
            )
            metadata["num_sections"] = header.numberof_sections
            metadata["time_date_stamps"] = header.time_date_stamps
            metadata["pointer_symbol_table"] = header.pointerto_symbol_table
            metadata["num_symbols"] = header.numberof_symbols
            metadata["size_optional_header"] = header.sizeof_optional_header
        except (IndexError, TypeError) as e:
            LOG.debug(f"Caught {type(e)}: {e} while parsing PE header metadata.")
    optional_header = parsed_obj.optional_header
    if optional_header and not isinstance(optional_header, lief.lief_errors):
        metadata = add_pe_optional_headers(metadata, optional_header)
    return metadata


def add_pe_optional_headers(metadata: dict, optional_header: lief.PE.OptionalHeader) -> dict:
    """Adds PE optional headers data to the metadata dictionary.

    Args:
        metadata: The dictionary to store the metadata.
        optional_header: The optional header of the PE binary.

    Returns:
        The updated metadata dictionary.
    """
    with contextlib.suppress(IndexError, TypeError):
        # Ground rule 28: decode the DLL characteristics bitfield through
        # blint's own PE-spec table (pe_constants) instead of matching on
        # whatever LIEF's enum rendering produces this release. V1: LIEF 1.0
        # renders DLL_CHARACTERISTICS members as bare integers, which turned
        # the joined string into "UNKNOWN(32), UNKNOWN(64), ..." and made
        # every PE hardening check read the flags as absent.
        dll_characteristics_value = int(optional_header.dll_characteristics)
        dll_characteristics_flags = decode_dll_characteristics(dll_characteristics_value)
        metadata["dll_characteristics_structured"] = {
            "value": dll_characteristics_value,
            "flags": dll_characteristics_flags,
            "source": "optional_header",
        }
        # Compat alias, one release: the joined form of `flags` under the
        # long-standing key so checks.py's substring match and downstream
        # consumers keep working. Scheduled for removal once the structured
        # block above is the only consumed form.
        metadata["dll_characteristics"] = ", ".join(dll_characteristics_flags)
        # Detect if this binary is a driver
        if "WDM_DRIVER" in dll_characteristics_flags:
            metadata["is_driver"] = True
        metadata["subsystem"] = enum_to_str(optional_header.subsystem)
        subsystem_raw = getattr(optional_header.subsystem, "value", optional_header.subsystem)
        metadata["subsystem_value"] = int(subsystem_raw)
        metadata["is_gui"] = metadata["subsystem"] == "WINDOWS_GUI"
        metadata["exe_type"] = "PE32" if optional_header.magic == lief.PE.PE_TYPE.PE32 else "PE64"
        metadata["major_linker_version"] = optional_header.major_linker_version
        metadata["minor_linker_version"] = optional_header.minor_linker_version
        metadata["sizeof_code"] = optional_header.sizeof_code
        metadata["sizeof_initialized_data"] = optional_header.sizeof_initialized_data
        metadata["sizeof_uninitialized_data"] = optional_header.sizeof_uninitialized_data
        metadata["addressof_entrypoint"] = ADDRESS_FMT.format(
            optional_header.addressof_entrypoint
        ).strip()
        metadata["baseof_code"] = optional_header.baseof_code
        metadata["baseof_data"] = optional_header.baseof_data
        metadata["imagebase"] = optional_header.imagebase
        metadata["section_alignment"] = optional_header.section_alignment
        metadata["file_alignment"] = optional_header.file_alignment
        metadata["major_operating_system_version"] = optional_header.major_operating_system_version
        metadata["minor_operating_system_version"] = optional_header.minor_operating_system_version
        metadata["major_image_version"] = optional_header.major_image_version
        metadata["minor_image_version"] = optional_header.minor_image_version
        metadata["major_subsystem_version"] = optional_header.major_subsystem_version
        metadata["minor_subsystem_version"] = optional_header.minor_subsystem_version
        metadata["win32_version_value"] = optional_header.win32_version_value
        metadata["sizeof_image"] = optional_header.sizeof_image
        metadata["sizeof_headers"] = optional_header.sizeof_headers
        metadata["checksum"] = optional_header.checksum
        metadata["sizeof_stack_reserve"] = optional_header.sizeof_stack_reserve
        metadata["sizeof_stack_commit"] = optional_header.sizeof_stack_commit
        metadata["sizeof_heap_reserve"] = optional_header.sizeof_heap_reserve
        metadata["sizeof_heap_commit"] = optional_header.sizeof_heap_commit
        metadata["loader_flags"] = optional_header.loader_flags
        metadata["numberof_rva_and_size"] = optional_header.numberof_rva_and_size
    return metadata


def add_rdata_symbols(metadata: dict, rdata_section, text_section, sections) -> dict:
    """Adds rdata symbols to the metadata dictionary.

    Args:
        metadata: The dictionary to store the metadata.
        rdata_section: .rdata section of the binary.
        text_section: .text section of the binary.
        sections: All sections for advanced analysis

    Returns:
        The updated metadata dictionary.
    """
    file_extns_from_rdata = r".*\.(go|s|dll|exe|pdb)(\s|$)"
    rdata_symbols = set()
    pii_symbols = []
    first_stage_symbols = []
    for pii in PII_WORDS:
        for vari in (
            f"get{pii}",
            f"get_{pii}",
            f"get_{camel_to_snake(pii)}",
            f"Get{pii}",
        ):
            if (rdata_section and rdata_section.search_all(vari)) or (
                text_section and text_section.search_all(vari)
            ):
                pii_symbols.append(
                    {
                        "name": vari.lower(),
                        "type": "FUNCTION",
                        "is_function": True,
                        "is_imported": False,
                    }
                )
                continue
    for sw in FIRST_STAGE_WORDS:
        if (rdata_section and rdata_section.search_all(sw)) or (
            text_section and text_section.search_all(sw)
        ):
            first_stage_symbols.append(
                {
                    "name": sw,
                    "type": "FUNCTION",
                    "is_function": True,
                    "is_imported": True,
                }
            )
    # rdata and rodata can be technically anywhere
    # go binaries could have them under .gopclntab and .gosymtab for example
    # We attempt to search for symbols in every section.
    data_sections = []
    for section in sections:
        if str(decode_lief_name(section.name)).removeprefix(".").isalnum():
            data_sections.append(section)
    for section in data_sections:
        str_content = (
            codecs.decode(section.content.tobytes("A"), encoding="utf-8", errors="ignore")
            if section and section.content
            else ""
        )
        for block in str_content.split(" "):
            if (
                "runtime." in block
                or "internal/" in block
                or re.match(file_extns_from_rdata, block)
            ):
                if ".go" in block:
                    metadata["exe_type"] = "gobinary"
                for asym in block.split("\x00"):
                    if re.match(file_extns_from_rdata + "$", asym):
                        rdata_symbols.add(asym)
    if not metadata["symtab_symbols"]:
        metadata["symtab_symbols"] = []
    metadata["symtab_symbols"] += [
        {"name": s, "type": "FILE", "is_function": False, "is_imported": True}
        for s in sorted(rdata_symbols)
    ]
    if pii_symbols:
        metadata["pii_symbols"] = pii_symbols
    if first_stage_symbols:
        metadata["first_stage_symbols"] = first_stage_symbols
    return metadata

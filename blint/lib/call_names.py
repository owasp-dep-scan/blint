"""Names, versions and libraries for every call that reaches an import.

The memory-safety engine needs, for a call it found in disassembly, the
function the binary imports, the symbol version it binds against
(``memcpy@GLIBC_2.14``), and the library that supplies it, so the platform
summaries (glibc, musl, bionic, Apple libSystem, msvcrt, ucrt) can apply
later. A name comes from the binary's own tables only: relocation slots,
import directories, the dyld binding table and the indirect symbol table.
Nothing here reads a function's code for its name or a stub's position in
its section.

Two address families answer for each import:

* The **slot** the loader fills: a GOT entry (ELF), a binding or lazy
  pointer (Mach-O), an import address table entry (PE, delay-load
  included). Calls that read the slot directly, the ``-fno-plt`` form and
  the ``__imp_`` calls, are named from it.
* The **stub** the call lands on: a PLT entry in its per-architecture
  form, a Mach-O ``__stubs`` or ``__auth_stubs`` entry, or a PE import
  thunk. Each stub is named by decoding its own reference to its slot
  (the ``jmp [rip + disp]``, the ``adrp``/``ldr`` pair, the TOC-relative
  ``ld``); a stub whose reference cannot be decoded is left out rather
  than named from where it sits.

ELF symbol versions come from the GNU version tables behind the
relocation's symbol. The library an ELF import resolves to is only known
once the dependency closure has been resolved, so it is decorated from the
metadata's symbol-provider map (see ``import_attribution``) when a caller
passes metadata; the other formats carry the library in their own tables.
Intermediate analysis state stays out of the metadata JSON: consumers call
:func:`call_name_lookup` with the parsed object, as the debug-info reader
is called with ``address_to_line``.
"""

from __future__ import annotations

import contextlib
import struct
from dataclasses import dataclass

import lief

from blint.lib.import_attribution import UNATTRIBUTED_LIBRARY
from blint.lib.pe_imports import delay_import_slot
from blint.logger import LOG

# Symbol-version index meaning "no version record": 0 is local, 1 global.
_NO_VERSION_VALUES = (0, 1, 2)

# ELF sections that hold import stubs, in the forms the linkers emit.
ELF_STUB_SECTIONS = (
    ".plt",
    ".plt.got",
    ".plt.sec",
    ".iplt",
    ".plt.bnd",
    ".MIPS.stubs",
    ".glink",
)

# Relocation operations that bind an imported symbol to a slot. The
# operation string carries its architecture prefix (X86_64_JUMP_SLOT,
# PPC64_JMP_SLOT, RISCV_JUMP_SLOT), so the match is on the suffix.
_IMPORT_RELOC_SUFFIXES = ("JUMP_SLOT", "JMP_SLOT", "IPLT", "GLOB_DAT")

# Library functions that never return, as the C and platform manuals
# declare them, are listed in the API-summary table
# (``blint/data/memsafe/apis.yml``) with the citation of the manual or
# header that declares each one. ``TerminateProcess`` is left out: it
# returns when the handle names another process. A call to one ends its
# control-flow block with no fall-through edge. The names are matched
# plain: Mach-O prefixes one underscore to every C symbol and
# :func:`is_noreturn_call_name` strips it before the comparison.
_NORETURN_CACHE: frozenset[str] | None = None

# These names are Windows functions. Each counts only for an import that
# a PE import table takes from one of the DLLs listed beside it, because a
# symbol of the same name elsewhere says nothing about them. Their evidence
# is in the API-summary table.
_WINDOWS_DLLS = ("kernel32.dll", "kernelbase.dll", "api-ms-win-core-")
_KERNEL_IMAGES = ("ntoskrnl.exe", "ntkrnlpa.exe", "ntkrnlmp.exe", "ntkrpamp.exe")
_C_RUNTIME_DLLS = ("msvcr", "ucrtbase", "api-ms-win-crt-", "vcruntime")
PE_IMPORT_NORETURN: dict[str, tuple[str, ...]] = {
    "ExitThread": _WINDOWS_DLLS,
    "FreeLibraryAndExitThread": _WINDOWS_DLLS,
    "RaiseFailFastException": _WINDOWS_DLLS,
    "KeBugCheck": _KERNEL_IMAGES,
    "KeBugCheckEx": _KERNEL_IMAGES,
    "_endthread": _C_RUNTIME_DLLS,
    "_endthreadex": _C_RUNTIME_DLLS,
    "_invalid_parameter_noinfo_noreturn": _C_RUNTIME_DLLS,
    "_invoke_watson": _C_RUNTIME_DLLS,
    "terminate": _C_RUNTIME_DLLS,
    "?terminate@@YAXXZ": _C_RUNTIME_DLLS,
}
_PE_IMPORT_SOURCES = ("import_table", "delay_load")


def noreturn_calls() -> frozenset[str]:
    """The no-return names, read from the API-summary table once."""
    global _NORETURN_CACHE
    if _NORETURN_CACHE is None:
        from blint.lib.memsafe.apis import table

        _NORETURN_CACHE = table().noreturn_names
    return _NORETURN_CACHE


def is_noreturn_call_name(name: str | None) -> bool:
    """True when a called function's plain name is a known no-return function.

    The name comes from the binary's own import and stub tables, never
    from a local symbol. A ``@GLIBC_2.14`` style version suffix and the
    one underscore Mach-O adds are both ignored. The names in
    ``PE_IMPORT_NORETURN`` do not count here; see
    :func:`is_noreturn_import`.
    """
    if not name:
        return False
    plain = name.rsplit("@", 1)[0]
    # The _abort suffix marks the no-return variant of the sanitizer and
    # bounds-check handlers; the recoverable forms without it return and
    # the call keeps its fall-through. The suffix alone is not evidence:
    # any other name that happens to end in _abort stays out.
    if plain.endswith("_abort") and (
        plain.startswith("__ubsan_handle_") or "__bounds" in plain
    ):
        return True
    calls = noreturn_calls()
    if plain in calls:
        return plain not in PE_IMPORT_NORETURN
    if plain.startswith("_"):
        return plain[1:] in calls and plain[1:] not in PE_IMPORT_NORETURN
    return False


def is_noreturn_import(import_name: ImportName) -> bool:
    """True when an import is a function that never returns.

    Adds to :func:`is_noreturn_call_name` the Windows names in
    ``PE_IMPORT_NORETURN``, for a PE import or delay-load entry whose DLL
    is one of those listed for the name.
    """
    libraries = PE_IMPORT_NORETURN.get(import_name.name)
    if libraries is None:
        return is_noreturn_call_name(import_name.name)
    return import_name.source in _PE_IMPORT_SOURCES and import_name.library.lower().startswith(
        libraries
    )


@dataclass(frozen=True)
class ImportName:
    """An imported function as the binary's own tables name it."""

    name: str
    version: str = ""
    library: str = ""
    source: str = ""


def _reloc_symbol_version(symbol) -> str:
    """The version name a relocation's symbol binds against."""
    with contextlib.suppress(AttributeError, TypeError):
        if symbol.has_version:
            auxiliary = symbol.symbol_version.symbol_version_auxiliary
            if auxiliary is not None:
                return auxiliary.name or ""
    return ""


def _elf_machine(parsed_obj) -> str:
    with contextlib.suppress(AttributeError, TypeError):
        machine = str(parsed_obj.header.machine_type).upper()
        if "X86_64" in machine or "AMD64" in machine:
            return "x86_64"
        if "I386" in machine or "386" in machine:
            return "i386"
        if "AARCH64" in machine:
            return "aarch64"
        if "PPC64" in machine:
            return "ppc64"
        if "S390" in machine:
            return "s390x"
        if "RISCV" in machine:
            return "riscv64"
        if "MIPS" in machine:
            return "mips"
        if "ARM" in machine:
            return "arm"
        return machine.lower()
    return ""


# MIPS dynamic tags the GOT layout is derived from.
DT_MIPS_LOCAL_GOTNO = 0x7000000A
DT_MIPS_GOTSYM = 0x70000013


def _mips_dynamic_values(parsed_obj) -> dict[int, int]:
    """The MIPS-specific dynamic tag values, read from the `.dynamic` bytes.

    MIPS records `DT_MIPS_LOCAL_GOTNO` (the local GOT entries that precede
    the imported ones) and `DT_MIPS_GOTSYM` (the first dynamic symbol with a
    GOT entry). Generic ELF loaders drop these processor-specific tags, so
    the table is read as the words it is: 16-byte entries on N64, 8-byte on
    o32.
    """
    values: dict[int, int] = {}
    section = _section_bytes(parsed_obj, ".dynamic")
    if not section:
        return values
    _base, data = section
    is_64bit = "ELF64" in str(getattr(parsed_obj.header, "identity_class", "")).upper()
    entry_size = 16 if is_64bit else 8
    fmt = "<QQ" if not _is_big_endian_mips(parsed_obj) else ">QQ"
    if entry_size == 8:
        fmt = fmt.replace("QQ", "II")
    for offset in range(0, len(data) - entry_size + 1, entry_size):
        tag, value = struct.unpack(fmt, data[offset : offset + entry_size])
        values[tag] = value
        if tag == 0:  # DT_NULL ends the table
            break
    return values


def _is_big_endian_mips(parsed_obj) -> bool:
    with contextlib.suppress(AttributeError, TypeError):
        return "MSB" in str(parsed_obj.header.identity_data).upper()
    return False


def mips_got_slots(parsed_obj) -> dict[int, ImportName]:
    """Map each MIPS GOT entry to its imported symbol via the GOT layout.

    MIPS binds no JUMP_SLOT relocations for its GOT: the loader fills one
    GOT entry per dynamic symbol, starting after the local entries. The
    dynamic tags `DT_MIPS_LOCAL_GOTNO` and `DT_MIPS_GOTSYM` order the two
    runs, the `.got` address anchors them, and the dynamic symbol table
    names the entries. This is the binary's own binding table; both zig's
    lld output (no relocations at all) and GNU ld output bind this way.
    """
    slots: dict[int, ImportName] = {}
    tags = _mips_dynamic_values(parsed_obj)
    local_gotno = tags.get(DT_MIPS_LOCAL_GOTNO)
    gotsym = tags.get(DT_MIPS_GOTSYM)
    got = _section_bytes(parsed_obj, ".got")
    if not local_gotno or gotsym is None or not got:
        return slots
    got_base, _data = got
    is_64bit = "ELF64" in str(getattr(parsed_obj.header, "identity_class", "")).upper()
    entry_size = 8 if is_64bit else 4
    symbols = []
    with contextlib.suppress(AttributeError, TypeError):
        symbols = list(parsed_obj.dynamic_symbols)
    for index, symbol in enumerate(symbols):
        if index < gotsym:
            continue
        name = (getattr(symbol, "name", "") or "").strip()
        if not name:
            continue
        got_index = local_gotno + (index - gotsym)
        slots.setdefault(
            got_base + entry_size * got_index,
            ImportName(name=name, version=_reloc_symbol_version(symbol), source="got_layout"),
        )
    return slots


def elf_import_slots(parsed_obj) -> dict[int, ImportName]:
    """Map each GOT slot bound by a dynamic relocation to its import.

    MIPS is the exception the relocation table cannot answer: its GOT is
    laid out from the dynamic tags, so :func:`mips_got_slots` fills it.
    """
    slots: dict[int, ImportName] = {}
    for reloc_list in (
        getattr(parsed_obj, "pltgot_relocations", []),
        getattr(parsed_obj, "dynamic_relocations", []),
    ):
        for reloc in reloc_list or []:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if not reloc.has_symbol or not (reloc.symbol.name or "").strip():
                    continue
                operation = str(reloc.type).rsplit(".", 1)[-1]
                if not operation.endswith(_IMPORT_RELOC_SUFFIXES):
                    continue
                symbol = reloc.symbol
                slots.setdefault(
                    int(reloc.address),
                    ImportName(
                        name=symbol.name.strip(),
                        version=_reloc_symbol_version(symbol),
                        source="relocation",
                    ),
                )
    if _elf_machine(parsed_obj) == "mips":
        # The GOT layout is the binding table for the GOT; relocation slots
        # (the JUMP_SLOTs of a non-PIC `.plt`) sit at other addresses.
        slots.update(mips_got_slots(parsed_obj))
    return slots


def _section_bytes(parsed_obj, name: str) -> tuple[int, bytes] | None:
    with contextlib.suppress(Exception):
        section = parsed_obj.get_section(name)
        data = bytes(section.content)
        base = int(section.virtual_address)
        if data and base:
            return base, data
    return None


def _stub_entry_base(base: int, offset: int) -> int:
    """The entry address a jump at this offset belongs to.

    Linkers lay stubs out on a 16-byte stride on the x86 and AArch64 ABIs,
    so the entry is the aligned base that holds the jump. The jump's own
    address is keyed beside it, which covers layouts whose stride differs.
    """
    return base + offset - (offset % 16)


def _elf_stubs_x86(
    parsed_obj, slots: dict[int, ImportName], machine: str
) -> dict[int, ImportName]:
    """Decode x86 and x86-64 stubs: every ``jmp`` through a GOT slot.

    Covers `.plt`, `.plt.sec`, `.plt.got` and the bound forms: the jump is
    ``ff 25 disp32`` (rip-relative on x86-64, absolute on i386) or, on
    i386 PIC, ``ff a3 disp32``, relative to the `.got.plt` base the ABI
    keeps in ebx; optionally under an ``endbr64``/``endbr32`` or ``f2``
    (bnd) prefix. No entry size is assumed: an
    entry is keyed at its aligned base and at the jump address itself.
    """
    stubs: dict[int, ImportName] = {}
    gotplt_base = 0
    with contextlib.suppress(AttributeError, TypeError):
        gotplt_base = int(parsed_obj.get_section(".got.plt").virtual_address)
    for section_name in ELF_STUB_SECTIONS:
        section = _section_bytes(parsed_obj, section_name)
        if not section:
            continue
        base, data = section
        offset = 0
        n = len(data)
        is_i386 = machine == "i386"
        while offset + 6 <= n:
            if data[offset : offset + 4] in (b"\xf3\x0f\x1e\xfa", b"\xf3\x0f\x1e\xfb"):
                offset += 4
                continue
            # (displacement offset, jump length, how the slot is addressed)
            if (
                data[offset] == 0xF2
                and offset + 7 <= n
                and data[offset + 1] == 0xFF
                and data[offset + 2] in (0x25, 0xA3)
            ):
                disp_at, jump_len = offset + 3, 7
                modrm = data[offset + 2]
            elif data[offset] == 0xFF and data[offset + 1] in (0x25, 0xA3):
                disp_at, jump_len = offset + 2, 6
                modrm = data[offset + 1]
            else:
                offset += 1
                continue
            disp = struct.unpack_from("<i", data, disp_at)[0]
            if not is_i386:
                if modrm != 0x25:
                    offset += 1
                    continue
                slot = base + offset + jump_len + disp
            elif modrm == 0xA3:
                if not gotplt_base:
                    offset += 1
                    continue
                slot = (gotplt_base + disp) & 0xFFFFFFFF
            else:
                slot = disp & 0xFFFFFFFF
            name = slots.get(slot)
            if name:
                stubs.setdefault(_stub_entry_base(base, offset), name)
                stubs.setdefault(base + offset, name)
            offset += jump_len
    return stubs


_BTI_C = 0xD503245F


def _adrp_target(word: int, address: int) -> int:
    """The page an ``adrp xn, imm`` computes."""
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return (address & ~0xFFF) + (imm << 12)


def _elf_stubs_aarch64(
    parsed_obj, slots: dict[int, ImportName]
) -> dict[int, ImportName]:
    """Decode AArch64 stubs: ``adrp x16`` then ``ldr x17, [x16, #imm]``."""
    stubs: dict[int, ImportName] = {}
    for section_name in ELF_STUB_SECTIONS:
        section = _section_bytes(parsed_obj, section_name)
        if not section:
            continue
        base, data = section
        page = None
        stub_start = None
        for offset in range(0, len(data) - 3, 4):
            word = struct.unpack_from("<I", data, offset)[0]
            address = base + offset
            if (word & 0x9F000000) == 0x90000000 and (word & 0x1F) == 16:
                page = _adrp_target(word, address)
                stub_start = address
                # A BTI PLT opens each entry with `bti c`; the call lands on
                # it, one word before the adrp.
                if offset >= 4 and struct.unpack_from("<I", data, offset - 4)[0] == _BTI_C:
                    stub_start = address - 4
            elif (word & 0xFFC00000) == 0xF9400000 and (word & 0x1F) == 17 and page is not None:
                slot = page + ((word >> 10) & 0xFFF) * 8
                name = slots.get(slot)
                if name and stub_start is not None:
                    stubs.setdefault(stub_start, name)
                page = None
                stub_start = None
    return stubs


def _rotated_immediate(imm12: int) -> int:
    """An ARM32 immediate in the rotated form."""
    amount = ((imm12 >> 8) & 0xF) * 2
    imm8 = imm12 & 0xFF
    if not amount:
        return imm8
    return ((imm8 >> amount) | (imm8 << (32 - amount))) & 0xFFFFFFFF


# GNU ld's Thumb-to-ARM veneer in front of a PLT entry: `bx pc; nop`.
_ARM32_THUMB_PLT_PREFIX = b"\x78\x47\xc0\x46"


def _elf_stubs_arm32(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Decode ARM32 stubs: ``add ip, pc`` then ``add ip, ip`` then ``ldr pc, [ip]!``.

    The entry names its slot as stub + 8 + the sum of its immediates, the
    ``add`` ones in the ARM rotated form. GNU ld's default entry has two
    ``add``s (lld's has the same words in a 16-byte entry), its
    ``--long-plt`` entry three. The entries are ARM code: Thumb callers
    reach them with ``blx``, or through the 4-byte ``bx pc; nop`` veneer GNU
    ld places in front, which is keyed too.
    """
    stubs: dict[int, ImportName] = {}
    for section_name in ELF_STUB_SECTIONS:
        section = _section_bytes(parsed_obj, section_name)
        if not section:
            continue
        base, data = section
        n = len(data)
        for offset in range(0, n - 11, 4):
            w0 = struct.unpack_from("<I", data, offset)[0]
            if (w0 & 0xFFFFF000) != 0xE28FC000:  # add ip, pc, #A
                continue
            total = _rotated_immediate(w0 & 0xFFF)
            cursor = offset + 4
            # One or two `add ip, ip, #imm` words follow.
            while cursor + 4 <= n and cursor - offset <= 8:
                word = struct.unpack_from("<I", data, cursor)[0]
                if (word & 0xFFFFF000) != 0xE28CC000:
                    break
                total += _rotated_immediate(word & 0xFFF)
                cursor += 4
            if cursor == offset + 4 or cursor + 4 > n:
                continue
            last = struct.unpack_from("<I", data, cursor)[0]
            if (last & 0xFFFFF000) != 0xE5BCF000:  # ldr pc, [ip, #C]!
                continue
            slot = (base + offset + 8 + total + (last & 0xFFF)) & 0xFFFFFFFF
            name = slots.get(slot)
            if name:
                stubs.setdefault(base + offset, name)
                if offset >= 4 and data[offset - 4 : offset] == _ARM32_THUMB_PLT_PREFIX:
                    stubs.setdefault(base + offset - 4, name)
    return stubs


def _elf_stubs_riscv(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Decode RISC-V stubs: ``auipc t3, hi`` then ``ld t3, lo(t3)``."""
    stubs: dict[int, ImportName] = {}
    for section_name in ELF_STUB_SECTIONS:
        section = _section_bytes(parsed_obj, section_name)
        if not section:
            continue
        base, data = section
        auipc_addr = None
        auipc_hi = None
        auipc_rd = None
        for offset in range(0, len(data) - 3, 4):
            word = struct.unpack_from("<I", data, offset)[0]
            address = base + offset
            if (word & 0x7F) == 0x17:  # auipc
                auipc_rd = (word >> 7) & 0x1F
                imm20 = (word >> 12) & 0xFFFFF
                if imm20 & (1 << 19):
                    imm20 -= 1 << 20
                auipc_addr = address
                auipc_hi = imm20 << 12
                continue
            if (word & 0x7F) == 0x03 and auipc_addr is not None:  # ld
                rd = (word >> 7) & 0x1F
                rs1 = (word >> 15) & 0x1F
                if rd == rs1 and rs1 == auipc_rd:
                    imm = (word >> 20) & 0xFFF
                    if imm & (1 << 11):
                        imm -= 1 << 12
                    name = slots.get(auipc_addr + auipc_hi + imm)
                    if name:
                        stubs.setdefault(auipc_addr, name)
            auipc_addr = None
            auipc_hi = None
            auipc_rd = None
    return stubs


def mips_gp_base(parsed_obj) -> int | None:
    """The ``$gp`` value MIPS PIC code assumes for GOT-relative loads.

    The static ``_gp`` symbol states it while it is present; the linkers'
    convention, ``.got + 0x7ff0``, holds once it is stripped. None when the
    binary has no GOT to anchor on.
    """
    with contextlib.suppress(AttributeError, TypeError):
        for symbol in parsed_obj.symtab_symbols:
            if (symbol.name or "") == "_gp" and symbol.value:
                return int(symbol.value)
    with contextlib.suppress(AttributeError, TypeError):
        got = parsed_obj.get_section(".got")
        base = int(got.virtual_address)
        if base:
            return base + 0x7FF0
    return None


def _elf_stubs_mips(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Decode `.MIPS.stubs` entries by the dynamic symbol index they carry.

    A lazy-binding stub loads GOT[0] (the resolver, not the import) into
    ``$t9``, saves ``$ra`` into ``$t7``, calls the resolver, and passes the
    import's dynamic symbol index in ``$t8``: ``li t8, index`` (``ori`` or
    ``addiu`` from ``$zero``, after a ``lui`` for large indexes). The index
    names the entry; the ``$t8`` load opens the entry it belongs to only
    after the ``jalr``, so the entry address is the first word of the run.
    """
    del slots
    stubs: dict[int, ImportName] = {}
    section = _section_bytes(parsed_obj, ".MIPS.stubs")
    if not section:
        return stubs
    symbols: list = []
    with contextlib.suppress(AttributeError, TypeError):
        symbols = list(parsed_obj.dynamic_symbols)
    if not symbols:
        return stubs
    base, data = section
    word_fmt = ">I" if _is_big_endian_mips(parsed_obj) else "<I"
    entry_start = None
    high = 0
    for offset in range(0, len(data) - 3, 4):
        word = struct.unpack_from(word_fmt, data, offset)[0]
        operation = word >> 26
        rs = (word >> 21) & 0x1F
        rt = (word >> 16) & 0x1F
        immediate = word & 0xFFFF
        # lw/ld $t9, disp($gp): the resolver load that opens an entry.
        if operation in (0x23, 0x37) and rs == 28 and rt == 25:
            entry_start = base + offset
            high = 0
            continue
        if entry_start is None or rt != 24:
            continue
        if operation == 0x0F and rs == 0:  # lui $t8, high
            high = immediate << 16
            continue
        if operation in (0x0D, 0x09) and rs in (0, 24):  # ori/addiu $t8, ...
            index = (high if rs == 24 else 0) | immediate
            if 0 < index < len(symbols):
                name = (getattr(symbols[index], "name", "") or "").strip()
                if name:
                    stubs.setdefault(
                        entry_start,
                        ImportName(
                            name=name,
                            version=_reloc_symbol_version(symbols[index]),
                            source="mips_stub_index",
                        ),
                    )
            entry_start = None
    return stubs


_PPC64_MTCTR_R12 = 0x7D8903A6
_PPC64_BCTR = 0x4E800420


def _elf_stubs_ppc64(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Decode PowerPC 64 import thunks by their TOC-relative slot load.

    lld's ``__plt_*`` thunks live in `.text`, GNU ld's entries in `.glink`
    or at the start of `.init`. Each loads its slot off the TOC pointer (r2,
    the `.got` base + 0x8000), either as ``addis rX, 2, ha`` then
    ``ld 12, lo(rX)`` or directly as ``ld 12, disp(2)``, then branches
    through CTR: ``mtctr 12`` and, within a few words (ELFv1 restores the
    TOC in between), ``bctr``. Only that whole shape counts, so a local
    function that happens to open with a TOC load keeps its own name. rX is
    r12 on ELFv2 and r11 on ELFv1, whose slot holds a function descriptor
    whose first word the ``ld`` reads. Words are read in the file's byte
    order. The lazy `.glink` branch entries carry no slot reference of
    their own and are left unnamed rather than paired with relocations by
    position.
    """
    stubs: dict[int, ImportName] = {}
    toc = None
    with contextlib.suppress(AttributeError, TypeError):
        got = parsed_obj.get_section(".got")
        toc = int(got.virtual_address)
    if not toc:
        return stubs
    big_endian = False
    with contextlib.suppress(AttributeError, TypeError):
        big_endian = "MSB" in str(parsed_obj.header.identity_data).upper()
    word_fmt = ">I" if big_endian else "<I"

    def _signed(value: int) -> int:
        return value - 0x10000 if value & 0x8000 else value

    def _branches_through_ctr(words_after: list[int]) -> bool:
        return (
            bool(words_after)
            and words_after[0] == _PPC64_MTCTR_R12
            and _PPC64_BCTR in words_after[1:5]
        )

    def _is_toc_save(word: int) -> bool:
        # std 2, 24(1) on ELFv2, std 2, 40(1) on ELFv1.
        return (
            (word >> 26) == 62
            and ((word >> 21) & 0x1F) == 2
            and ((word >> 16) & 0x1F) == 1
            and (word & 0xFFFF) in (24, 40)
        )

    for section_name in (".glink", ".text", ".init"):
        section = _section_bytes(parsed_obj, section_name)
        if not section:
            continue
        base, data = section
        words = [w for (w,) in struct.iter_unpack(word_fmt, data[: len(data) - len(data) % 4])]
        index = 0
        while index < len(words):
            word = words[index]
            operation = word >> 26
            rt = (word >> 21) & 0x1F
            ra = (word >> 16) & 0x1F
            slot = None
            load_end = index + 1
            if operation == 15 and rt in (11, 12) and ra == 2 and index + 1 < len(words):
                # addis rX, 2, ha; its low field is the shifted high half.
                word2 = words[index + 1]
                if (
                    (word2 >> 26) == 58
                    and (word2 & 0x3) == 0
                    and ((word2 >> 21) & 0x1F) == 12
                    and ((word2 >> 16) & 0x1F) == rt
                ):
                    slot = toc + 0x8000 + (_signed(word & 0xFFFF) << 16) + _signed(word2 & 0xFFFC)
                    load_end = index + 2
            elif operation == 58 and (word & 0x3) == 0 and rt == 12 and ra == 2:
                # ld r12, disp(2), no addis.
                slot = toc + 0x8000 + _signed(word & 0xFFFC)
            if slot is not None and _branches_through_ctr(words[load_end : load_end + 6]):
                name = slots.get(slot)
                if name:
                    stubs.setdefault(base + 4 * index, name)
                    # The call lands on the TOC save one word earlier.
                    if index and _is_toc_save(words[index - 1]):
                        stubs.setdefault(base + 4 * (index - 1), name)
                index = load_end
                continue
            index += 1
    return stubs


def _elf_stubs_s390x(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Decode s390x `.plt` entries: ``larl %r1, target`` then ``lg %r1, dl``.

    The slot is the load's effective address, ``larl_target + disp`` with
    r1 supplying the base or index register. ``lg`` is an RXY instruction:
    ``e3 R1X2 B2DL DL DH 04``, the signed 20-bit displacement being DH
    (high byte) over the 12-bit DL.
    """
    stubs: dict[int, ImportName] = {}
    section = _section_bytes(parsed_obj, ".plt")
    if not section:
        return stubs
    base, data = section
    offset = 0
    n = len(data)
    while offset < n - 12:
        # larl %r1, disp32: the hardware halves the halfword distance.
        if data[offset] == 0xC0 and data[offset + 1] == 0x10:
            disp = struct.unpack_from(">i", data, offset + 2)[0] * 2
            target = base + offset + disp
            for scan in range(offset + 6, min(offset + 0x20, n - 6)):
                if data[scan] != 0xE3 or data[scan + 5] & 0x3F != 0x04:
                    continue
                r1 = data[scan + 1] >> 4
                x2 = data[scan + 1] & 0xF
                b2 = data[scan + 2] >> 4
                distance = ((data[scan + 4] << 12) | ((data[scan + 2] & 0xF) << 8)) | data[
                    scan + 3
                ]
                if distance & 0x80000:
                    distance -= 0x100000
                if (x2 == r1 and b2 == 0) or (b2 == r1 and x2 == 0):
                    name = slots.get(target + distance)
                    if name:
                        stubs.setdefault(base + offset, name)
                break
            # The resolver's larl sits mid-entry, so the next larl may lie at
            # any word: walk on rather than assume a stride.
            offset += 2
            continue
        offset += 2
    return stubs


def elf_stub_names(parsed_obj) -> dict[int, ImportName]:
    """Map each ELF stub entry address to the import it transfers to.

    Decodes the stub sections every architecture the memory-safety analysis
    claims: the x86 `.plt`, `.plt.sec` and `.plt.got` forms, the AArch64
    ``adrp``/``ldr`` pairs, the ARM32 `add ip, pc` triples, the RISC-V
    ``auipc``/``ld`` pairs, `.MIPS.stubs`, the PowerPC 64 TOC-loading
    thunks in `.glink` and `.text`, and the s390x ``larl`` entries. Each
    stub is named by decoding its own reference to its GOT slot; a stub
    whose reference cannot be decoded stays out of the map.
    """
    slots = elf_import_slots(parsed_obj)
    if not slots:
        return {}
    machine = _elf_machine(parsed_obj)
    decoders = {
        "x86_64": _elf_stubs_x86,
        "i386": _elf_stubs_x86,
        "aarch64": _elf_stubs_aarch64,
        "arm": _elf_stubs_arm32,
        "riscv64": _elf_stubs_riscv,
        "mips": _elf_stubs_mips,
        "ppc64": _elf_stubs_ppc64,
        "s390x": _elf_stubs_s390x,
    }
    decoder = decoders.get(machine)
    if not decoder:
        return {}
    try:
        if decoder is _elf_stubs_x86:
            return decoder(parsed_obj, slots, machine)
        return decoder(parsed_obj, slots)
    except (struct.error, IndexError, ValueError, TypeError, AttributeError) as exc:
        # The decoders read section bytes the binary controls; one that
        # does not decode leaves its stubs unnamed instead of failing the
        # disassembly of the whole binary.
        LOG.debug("Stub decoding failed for %s: %s", machine, exc)
        return {}


def _macho_plain_name(name: str) -> str:
    """Drop the one underscore Mach-O prefixes to every C symbol.

    `___error` is the C function `__error`, not `error`: only the linker's
    own underscore goes.
    """
    return name.removeprefix("_")


def macho_import_slots(parsed_obj) -> dict[int, ImportName]:
    """Map each dyld binding slot to its import and supplying dylib."""
    slots: dict[int, ImportName] = {}
    with contextlib.suppress(AttributeError, TypeError):
        for binding in parsed_obj.bindings:
            symbol = binding.symbol
            if symbol is None or not (symbol.name or "").strip():
                continue
            library = ""
            with contextlib.suppress(AttributeError, TypeError):
                dylib = binding.library
                if dylib is not None:
                    library = (dylib.name or "").rsplit("/", 1)[-1]
            slots.setdefault(
                int(binding.address),
                ImportName(
                    name=_macho_plain_name(symbol.name.strip()),
                    library=library,
                    source="binding",
                ),
            )
    return slots


def macho_stub_names(parsed_obj) -> dict[int, ImportName]:
    """Map each `__stubs`/`__auth_stubs` entry to its import.

    The section's ``reserved1`` indexes the indirect symbol table and its
    ``reserved2`` states the entry size, so every SYMBOL_STUBS section is
    decoded the same way; arm64e's authenticated entries are one of them.
    """
    stubs: dict[int, ImportName] = {}
    libraries: dict[str, str] = {}
    for slot in macho_import_slots(parsed_obj).values():
        if slot.library:
            libraries.setdefault(slot.name, slot.library)
    indirect_symbols: list = []
    with contextlib.suppress(AttributeError, TypeError):
        indirect_symbols = list(parsed_obj.dynamic_symbol_command.indirect_symbols)
    if not indirect_symbols:
        return stubs
    for section in parsed_obj.sections:
        with contextlib.suppress(AttributeError, TypeError, ValueError):
            if section.type != lief.MachO.Section.TYPE.SYMBOL_STUBS:
                continue
            entry_size = section.reserved2 or 0
            if entry_size <= 0:
                continue
            base_index = section.reserved1
            for i in range(int(section.size) // entry_size):
                index = base_index + i
                if index >= len(indirect_symbols):
                    break
                name = (indirect_symbols[index].name or "").strip()
                if not name:
                    continue
                plain = _macho_plain_name(name)
                slot_ref = ImportName(
                    name=plain, library=libraries.get(plain, ""), source="indirect_symbols"
                )
                stubs.setdefault(int(section.virtual_address) + i * entry_size, slot_ref)
    return stubs


def _is_pe32(parsed_obj) -> bool:
    with contextlib.suppress(AttributeError, TypeError):
        return "PE32_PLUS" not in str(parsed_obj.optional_header.magic).upper()
    return False


def pe_import_slots(parsed_obj) -> dict[int, ImportName]:
    """Map each IAT entry, delay-load included, to its import and DLL.

    Keys are virtual addresses: LIEF's ``iat_address`` is image-relative,
    and call targets in disassembly are absolute. LIEF's delay-load entries
    carry no slot address of their own, so the slot is the descriptor's
    IAT plus the entry's position in it.
    """
    slots: dict[int, ImportName] = {}
    imagebase = 0
    with contextlib.suppress(AttributeError, TypeError):
        imagebase = int(parsed_obj.optional_header.imagebase)
    for table, source in (
        (getattr(parsed_obj, "imports", []), "import_table"),
        (getattr(parsed_obj, "delay_imports", []), "delay_load"),
    ):
        for import_ in table or []:
            with contextlib.suppress(AttributeError, TypeError):
                dll = (import_.name or "").rsplit("/", 1)[-1]
                if dll == f"{UNATTRIBUTED_LIBRARY}.dll":
                    # The laid-out image of a COFF object lists the undefined
                    # symbols that name no library under this descriptor.
                    dll = ""
                for position, entry in enumerate(import_.entries or []):
                    with contextlib.suppress(AttributeError, TypeError, ValueError):
                        name = entry.name or ""
                        if not name:
                            # Ordinal-only entries keep their number: the
                            # snapshot resolution pe_imports does for the
                            # metadata is a caller concern, not a table fact.
                            if getattr(entry, "is_ordinal", False):
                                ordinal = int(entry.data) & 0xFFFF
                                name = f"#{ordinal}"
                            else:
                                continue
                        iat = getattr(entry, "iat_address", None)
                        if iat is None:
                            iat = delay_import_slot(
                                import_, position, imagebase, pe32=_is_pe32(parsed_obj)
                            )
                        if iat is None:
                            continue
                        slots.setdefault(
                            int(iat) + imagebase,
                            ImportName(name=name.strip(), library=dll, source=source),
                        )
    slots.update(_pe_auxiliary_iat_slots(parsed_obj, slots, imagebase))
    return slots


def _is_hybrid_pe(parsed_obj) -> bool:
    """True for an ARM64EC or ARM64X image (code of more than one ISA)."""
    with contextlib.suppress(AttributeError, TypeError):
        return bool(parsed_obj.is_arm64ec or parsed_obj.is_arm64x)
    return False


def _pe_auxiliary_iat_slots(parsed_obj, slots: dict[int, ImportName], imagebase: int) -> dict[int, ImportName]:
    """The CHPE auxiliary IAT entries of an ARM64EC or ARM64X image.

    ARM64EC code calls imports through the auxiliary IAT the CHPE metadata
    names (Microsoft, "Understanding Arm64EC ABI and assembly code"), which
    has the regular IAT's layout slot for slot; each auxiliary slot names
    the import its regular twin names.
    """
    aux: dict[int, ImportName] = {}
    if not slots or not _is_hybrid_pe(parsed_obj):
        return aux
    with contextlib.suppress(AttributeError, TypeError, ValueError):
        chpe = parsed_obj.load_configuration.chpe_metadata
        aux_rva = int(getattr(chpe, "auxiliary_iat", 0) or 0)
        iat_dir = parsed_obj.data_directory(lief.PE.DataDirectory.TYPES.IAT)
        iat_rva, iat_size = int(iat_dir.rva), int(iat_dir.size)
        if not aux_rva or not iat_rva or not iat_size:
            return aux
        for address, name in slots.items():
            rva = address - imagebase
            if name.source == "import_table" and iat_rva <= rva < iat_rva + iat_size:
                aux.setdefault(aux_rva + (rva - iat_rva) + imagebase, name)
    return aux


def pe_thunk_names(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Map each PE import thunk in `.text` to the import it jumps to.

    x64 and i386 thunks are a six-byte ``jmp [rip + disp32]`` (or absolute)
    onto an IAT entry; AArch64 thunks are the ``adrp``/``ldr``/``br``
    triple through x16 or x17 (ARM64EC thunks read the auxiliary IAT
    through x16). An ARM64EC or ARM64X image holds both kinds, whatever its
    COFF machine field says, so both scans run on it. A jump counts only
    when its slot is an import the tables name, so ordinary jumps in the
    code cannot be mistaken for thunks.
    """
    stubs: dict[int, ImportName] = {}
    text = _section_bytes(parsed_obj, ".text")
    if not text:
        return stubs
    base, data = text
    imagebase = 0
    with contextlib.suppress(AttributeError, TypeError):
        imagebase = int(parsed_obj.optional_header.imagebase)
    machine = ""
    with contextlib.suppress(AttributeError, TypeError):
        machine = str(parsed_obj.header.machine).upper()
    hybrid = _is_hybrid_pe(parsed_obj)
    if "ARM64" in machine or "ARMNT" in machine or hybrid:
        page = None
        page_reg = None
        for offset in range(0, len(data) - 3, 4):
            word = struct.unpack_from("<I", data, offset)[0]
            address = base + offset
            reg = word & 0x1F
            if (word & 0x9F000000) == 0x90000000 and reg in (16, 17):
                page = _adrp_target(word, address)
                page_reg = reg
            elif (
                (word & 0xFFC00000) == 0xF9400000
                and page is not None
                and reg == page_reg
                and ((word >> 5) & 0x1F) == page_reg
            ):
                name = slots.get(page + ((word >> 10) & 0xFFF) * 8 + imagebase)
                if name:
                    stubs.setdefault(address + imagebase - 4, name)
                page = None
        if not hybrid:
            return stubs
    for offset in range(len(data) - 5):
        if data[offset] != 0xFF or data[offset + 1] != 0x25:
            continue
        if offset and data[offset - 1] == 0x48 and "I386" not in machine:
            # REX.W `jmp [rip + disp]` is a compiler's tail call through the
            # IAT inside a function; the linker's thunk has no prefix.
            continue
        disp = struct.unpack_from("<i", data, offset + 2)[0]
        # LIEF's section virtual_address is image-relative for PE; the IAT
        # keys above are absolute. An i386 thunk's operand is already the
        # slot's absolute address.
        if "I386" in machine:
            slot = disp & 0xFFFFFFFF
        else:
            slot = base + offset + 6 + disp + imagebase
        name = slots.get(slot)
        if name:
            stubs.setdefault(base + offset + imagebase, name)
    return stubs


def pe_thunk_starts(parsed_obj, thunks: dict[int, ImportName]) -> set[int]:
    """The thunks that start a routine of their own: a direct jump or call lands there.

    Linkers emit import thunks without symbols, often straight after the
    last function, so function discovery would fold them into it. A thunk
    that some ``call rel32``, ``jmp rel32`` or ``jmp rel8`` in `.text`
    targets is a routine start; an IAT jump nothing branches to is a tail
    call inside a function and must not split it. Addresses are absolute.
    """
    if not thunks:
        return set()
    text = _section_bytes(parsed_obj, ".text")
    if not text:
        return set()
    base, data = text
    imagebase = 0
    with contextlib.suppress(AttributeError, TypeError):
        imagebase = int(parsed_obj.optional_header.imagebase)
    start = base + imagebase
    wanted = set(thunks)
    starts: set[int] = set()
    n = len(data)
    for offset in range(n - 1):
        opcode = data[offset]
        if opcode in (0xE8, 0xE9) and offset + 5 <= n:
            target = start + offset + 5 + struct.unpack_from("<i", data, offset + 1)[0]
        elif opcode == 0xEB:
            target = start + offset + 2 + struct.unpack_from("<b", data, offset + 1)[0]
        else:
            continue
        if target in wanted:
            starts.add(target)
    return starts


def call_name_lookup(parsed_obj, metadata: dict | None = None) -> dict[int, ImportName]:
    """Every address a call may land on that names an import.

    Covers the slots (GOT, binding, IAT, delay-load) and the stubs (PLT
    forms, Mach-O stub sections, PE import thunks). When metadata is given,
    ELF imports gain the library the resolved dependency closure supplies;
    the other formats carry the library in their own tables.
    """
    if isinstance(parsed_obj, lief.ELF.Binary):
        lookup = elf_import_slots(parsed_obj)
        lookup.update(elf_stub_names(parsed_obj))
        if metadata:
            _decorate_elf_libraries(lookup, metadata)
        return lookup
    if isinstance(parsed_obj, lief.MachO.Binary):
        lookup = macho_import_slots(parsed_obj)
        lookup.update(macho_stub_names(parsed_obj))
        return lookup
    if isinstance(parsed_obj, lief.PE.Binary):
        lookup = pe_import_slots(parsed_obj)
        lookup.update(pe_thunk_names(parsed_obj, lookup))
        return lookup
    return {}


def _decorate_elf_libraries(lookup: dict[int, ImportName], metadata: dict) -> None:
    """Attach the supplying library to ELF imports that a closure resolved."""
    with contextlib.suppress(Exception):
        from blint.lib.import_attribution import build_symbol_provider_map

        providers, _sources = build_symbol_provider_map(metadata)
        if not providers:
            return
        decorated = {}
        for address, name in lookup.items():
            library = providers.get(name.name, "")
            if library and library != name.library:
                decorated[address] = ImportName(
                    name=name.name,
                    version=name.version,
                    library=library,
                    source=name.source,
                )
        if decorated:
            lookup.update(decorated)
    LOG.debug("call_name_lookup built %d names for one binary", len(lookup))


def lookup_address(
    lookup: dict[int, ImportName], address: int, thumb: bool = False
) -> ImportName | None:
    """The import an address (stub, slot or thunk) names, or None.

    On ARM32 (``thumb=True``) a callee address may carry the Thumb
    interworking bit; no other architecture sets it, and clearing it there
    could name an odd address after the stub one byte before it.
    """
    if not lookup or address is None:
        return None
    name = lookup.get(address)
    if name is None and thumb and address & 1:
        name = lookup.get(address & ~1)
    return name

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
        slots = mips_got_slots(parsed_obj) or slots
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
    ``ff 25 disp32`` (rip-relative or, on i386, absolute or ebx-relative
    against the `.got.plt` base the PIC ABI keeps in ebx), optionally under
    an ``endbr64`` or ``f2`` (bnd) prefix. No entry size is assumed: an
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
        while offset < n - 5:
            if data[offset : offset + 4] == b"\xf3\x0f\x1e\xfa":
                offset += 4
                continue
            if (
                data[offset] == 0xF2
                and offset + 3 <= n
                and data[offset + 1] == 0xFF
                and data[offset + 2] == 0x25
            ):
                disp_at, jump_len, rip_relative = offset + 3, 7, True
            elif data[offset] == 0xFF and data[offset + 1] == 0x25:
                disp_at, jump_len, rip_relative = offset + 2, 6, machine != "i386"
            elif machine == "i386" and data[offset] == 0xFF and data[offset + 1] == 0xA3:
                disp_at, jump_len, rip_relative = offset + 2, 6, False
            else:
                offset += 1
                continue
            disp = struct.unpack_from("<i", data, disp_at)[0]
            if rip_relative:
                slot = base + offset + jump_len + disp
            elif gotplt_base:
                slot = gotplt_base + disp
            else:
                slot = disp & 0xFFFFFFFF
            name = slots.get(slot)
            if name:
                stubs.setdefault(_stub_entry_base(base, offset), name)
                stubs.setdefault(base + offset, name)
            offset += jump_len
    return stubs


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
            # A bti c opens an entry; the adrp after it carries the page.
            if (word & 0x9F000000) == 0x90000000 and (word & 0x1F) == 16:
                page = _adrp_target(word, address)
                stub_start = address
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


def _elf_stubs_arm32(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Decode ARM32 stubs: ``add ip, pc``/``add ip, ip``/``ldr pc, [ip]!``.

    The three-word shape names the slot as stub + 8 + A + B + C, with the
    first two immediates in the ARM rotated form. Thumb-encoded stubs are
    the 16-bit ``ldr rN, [pc, #imm]`` pair on the same idea and are keyed
    the same way.
    """
    stubs: dict[int, ImportName] = {}
    for section_name in ELF_STUB_SECTIONS:
        section = _section_bytes(parsed_obj, section_name)
        if not section:
            continue
        base, data = section
        for offset in range(0, len(data) - 12, 4):
            w0 = struct.unpack_from("<I", data, offset)[0]
            if (w0 & 0xFFFFF000) != 0xE28FC000:  # add ip, pc, #A
                continue
            w1 = struct.unpack_from("<I", data, offset + 4)[0]
            if (w1 & 0xFFFFF000) != 0xE28CC000:  # add ip, ip, #B
                continue
            w2 = struct.unpack_from("<I", data, offset + 8)[0]
            if (w2 & 0xFFFFF000) != 0xE5BCF000:  # ldr pc, [ip, #C]!
                continue
            slot = (
                base
                + offset
                + 8
                + _rotated_immediate(w0 & 0xFFF)
                + _rotated_immediate(w1 & 0xFFF)
                + (w2 & 0xFFF)
            )
            name = slots.get(slot)
            if name:
                stubs.setdefault(base + offset, name)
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
    """Decode `.MIPS.stubs`: each entry loads its slot off ``$gp``."""
    stubs: dict[int, ImportName] = {}
    section = _section_bytes(parsed_obj, ".MIPS.stubs")
    if not section:
        return stubs
    gp = mips_gp_base(parsed_obj)
    if gp is None:
        return stubs
    base, data = section
    for offset in range(0, len(data) - 3, 4):
        word = struct.unpack_from("<I", data, offset)[0]
        operation = word >> 26
        rs = (word >> 21) & 0x1F
        rt = (word >> 16) & 0x1F
        # ld $t9, disp($gp) on MIPS64, lw $t9, disp($gp) on MIPS32.
        if rs == 28 and rt == 25 and operation in (0x37, 0x23, 0x1D):
            disp = word & 0xFFFF
            if disp & 0x8000:
                disp -= 0x10000
            name = slots.get(gp + disp)
            if name:
                stubs.setdefault(base + offset, name)
    return stubs


def _elf_stubs_ppc64(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Decode PowerPC 64 import thunks by their TOC-relative slot load.

    lld's ``__plt_*`` thunks live in `.text`, GNU ld's entries in `.glink`
    or at the start of `.init`. Both load their slot off the TOC pointer
    (r2, the `.got` base + 0x8000), in one of two shapes: ``addis 12, 2,
    ha`` then ``ld 12, lo(12)``, or directly ``ld 12, disp(2)`` when the
    displacement fits. The slot address is
    ``toc + 0x8000 + (ha << 16) + lo`` either way, and the relocation on
    it names the import. The lazy `.glink` branch entries carry no slot
    reference of their own and are left unnamed rather than paired with
    relocations by position.
    """
    stubs: dict[int, ImportName] = {}
    toc = None
    with contextlib.suppress(AttributeError, TypeError):
        got = parsed_obj.get_section(".got")
        toc = int(got.virtual_address)
    if not toc:
        return stubs

    def _record(offset: int, slot: int) -> int:
        name = slots.get(slot)
        if name:
            stubs.setdefault(base + offset, name)
            # The thunk opens with the TOC save one word earlier (lld's
            # `std 2, 24(1)`, GNU ld's too); the call lands on that word.
            if offset >= 4:
                word0 = struct.unpack_from("<I", data, offset - 4)[0]
                if (
                    (word0 >> 26) == 62
                    and ((word0 >> 21) & 0x1F) == 2
                    and (word0 & 0xFFFF) == 24
                    and ((word0 >> 16) & 0x1F) == 1
                ):
                    stubs.setdefault(base + offset - 4, name)
            return 12  # the load plus `mtctr` and `bctr`
        return 4

    for section_name in (".glink", ".text", ".init"):
        section = _section_bytes(parsed_obj, section_name)
        if not section:
            continue
        base, data = section
        offset = 0
        n = len(data)
        while offset + 4 <= n:
            word = struct.unpack_from("<I", data, offset)[0]
            operation = word >> 26
            rt = (word >> 21) & 0x1F
            ra = (word >> 16) & 0x1F
            low = word & 0xFFFF
            if low & 0x8000:
                low -= 0x10000
            if operation == 15 and rt == 12 and ra == 2:
                # addis r12, 2, ha; its low field is the shifted high half.
                if offset + 8 <= n:
                    word2 = struct.unpack_from("<I", data, offset + 4)[0]
                    if (
                        (word2 >> 26) == 58
                        and ((word2 >> 21) & 0x1F) == 12
                        and ((word2 >> 16) & 0x1F) == 12
                    ):
                        lo2 = word2 & 0xFFFF
                        if lo2 & 0x8000:
                            lo2 -= 0x10000
                        offset += _record(offset, toc + 0x8000 + (low << 16) + lo2)
                        continue
            elif operation == 58 and rt == 12 and ra == 2:
                # GNU ld's short form: ld r12, disp(2), no addis.
                offset += _record(offset, toc + 0x8000 + low)
                continue
            offset += 4
    return stubs


def _elf_stubs_s390x(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Decode s390x `.plt` entries: ``larl %r1, target`` then ``lg %r1, dl``.

    The slot is the load's effective address, ``larl_target + dl`` with r1
    supplying the base or index register. The 20-bit displacement is split
    across the instruction: its top four bits sit under r1, its middle byte
    after the register byte, its low byte last before the opcode.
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
                x2 = data[scan + 2] >> 4
                b2 = data[scan + 2] & 0xF
                distance = (
                    ((data[scan + 1] & 0xF) << 16) | (data[scan + 4] << 8) | data[scan + 3]
                )
                if x2 == r1 and b2 == 0 or b2 == r1 and x2 == 0:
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
    if decoder is _elf_stubs_x86:
        return decoder(parsed_obj, slots, machine)
    return decoder(parsed_obj, slots)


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
                    name=symbol.name.strip().lstrip("_"),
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
    slots = macho_import_slots(parsed_obj)
    with contextlib.suppress(AttributeError, TypeError):
        indirect_symbols = list(parsed_obj.dynamic_symbol_command.indirect_symbols)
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
                plain = name.lstrip("_")
                slot_ref = ImportName(name=plain, source="indirect_symbols")
                for candidate in slots.values():
                    if candidate.name == plain:
                        slot_ref = ImportName(
                            name=plain, library=candidate.library, source="indirect_symbols"
                        )
                        break
                stubs.setdefault(int(section.virtual_address) + i * entry_size, slot_ref)
    return stubs


def pe_import_slots(parsed_obj) -> dict[int, ImportName]:
    """Map each IAT entry, delay-load included, to its import and DLL.

    Keys are virtual addresses: LIEF's ``iat_address`` is image-relative,
    and call targets in disassembly are absolute.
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
                for entry in import_.entries or []:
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
                            continue
                        slots.setdefault(
                            int(iat) + imagebase,
                            ImportName(name=name.strip(), library=dll, source=source),
                        )
    return slots


def pe_thunk_names(parsed_obj, slots: dict[int, ImportName]) -> dict[int, ImportName]:
    """Map each PE import thunk in `.text` to the import it jumps to.

    x64 and i386 thunks are a six-byte ``jmp [rip + disp32]`` (or absolute)
    onto an IAT entry; AArch64 thunks are the ``adrp x17``/``ldr x17``/
    ``br x17`` triple. A jump counts only when its slot is an import the
    tables name, so ordinary jumps in the code cannot be mistaken for
    thunks.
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
    if "ARM64" in machine or "ARMNT" in machine:
        page = None
        for offset in range(0, len(data) - 3, 4):
            word = struct.unpack_from("<I", data, offset)[0]
            address = base + offset
            if (word & 0x9F000000) == 0x90000000 and (word & 0x1F) == 17:
                page = _adrp_target(word, address)
            elif (word & 0xFFC00000) == 0xF9400000 and (word & 0x1F) == 17 and page is not None:
                name = slots.get(page + ((word >> 10) & 0xFFF) * 8 + imagebase)
                if name:
                    stubs.setdefault(address + imagebase - 4, name)
                page = None
        return stubs
    for offset in range(len(data) - 6):
        if data[offset] != 0xFF or data[offset + 1] != 0x25:
            continue
        disp = struct.unpack_from("<i", data, offset + 2)[0]
        # LIEF's section virtual_address is image-relative for PE; the IAT
        # keys above are absolute. i386 thunks name the slot absolutely.
        if "I386" in machine:
            slot = disp + imagebase
        else:
            slot = base + offset + 6 + disp + imagebase
        name = slots.get(slot)
        if name:
            stubs.setdefault(base + offset + imagebase, name)
    return stubs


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


def lookup_address(lookup: dict[int, ImportName], address: int) -> ImportName | None:
    """The import an address (stub, slot or thunk) names, or None."""
    if not lookup or address is None:
        return None
    name = lookup.get(address)
    if name is None and address:
        # A Thumb callee's address carries the interworking bit.
        name = lookup.get(address & ~1)
    return name

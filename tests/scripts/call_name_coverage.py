#!/usr/bin/env python3
"""Measure call-name coverage: does blint name every call to an imported function?

For each binary the script lists every call instruction whose target is an
imported or library function, names the target from an independent source,
and compares with the names blint produces under ``--disassemble``.

The independent source is ``llvm-objdump -d`` (``--macho`` for Mach-O), whose
target annotations name PLT, ``__stubs`` and ``__auth_stubs`` targets from
the binary's own relocations and import tables. Where objdump prints no
name (`.plt.sec` entries, MIPS and PowerPC stubs, s390x `.plt`), the target
is named from the binary's own tables read directly: relocation slots, the
indirect symbol table, the import directories. Every reference name records
which source it came from. A stub whose reference this model cannot decode
is counted with form ``reference_gap`` and is never named by its position.

Forms counted per call instruction: ``plt`` (`.plt`, `.plt.got`),
``plt_sec`` (`.plt.sec`), ``got_no_plt`` (the call reads an import slot
directly: the ``-fno-plt`` form, the MIPS ``jalr $t9`` after a GOT load, the
Mach-O call through a ``__got`` binding slot), ``mips_stubs`` (`.MIPS.stubs`
entries), ``ppc_glink`` (PowerPC 64 import thunks in `.glink` or `.text`),
``macho_stubs`` (``__stubs`` and ``__auth_stubs``), ``pe_iat_thunk`` (a call
to a `.text` thunk that jumps through the IAT), ``imp_call`` (a ``call
[iat]`` through an import slot), ``delay_load`` (a call through a delay-load
slot). ``local`` marks a call to a local function: those must never carry an
import's name.

blint's side of the comparison is the in-process parse with disassembly,
which is what ``--disassemble`` and the callgraph read. A reference call
counts as ``named`` when the call-site address carries blint's name and it
equals the reference name, ``wrong`` when blint names it differently,
``unnamed`` when blint saw the site without a name, and ``unseen`` when
blint never reported the site (the function was not disassembled or was
truncated before the call).

Usage:
    python tests/scripts/call_name_coverage.py BIN [BIN ...] [--json OUT]
    python tests/scripts/call_name_coverage.py --dir DIR [--dir DIR ...]
        [--json OUT] [--details N] [--workers N]

Exit codes: 0 measured, 2 unusable input (no binary, no objdump).
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

OBJDUMP = os.environ.get("LLVM_OBJDUMP", "llvm-objdump")

# Section names that hold import stubs.
ELF_STUB_SECTIONS = (
    ".plt",
    ".plt.got",
    ".plt.sec",
    ".iplt",
    ".plt.bnd",
    ".MIPS.stubs",
    ".glink",
)

FORMS = (
    "plt",
    "plt_sec",
    "got_no_plt",
    "mips_stubs",
    "ppc_glink",
    "macho_stubs",
    "pe_iat_thunk",
    "imp_call",
    "delay_load",
    "local",
    "reference_gap",
)

IMPORT_RELOC_OPERATIONS = {
    "JMP_SLOT",
    "JUMP_SLOT",
    "IPLT",
    "GLOB_DAT",
}


def _is_import_reloc(operation: str) -> bool:
    """True when a relocation operation binds an imported symbol.

    The operation string carries its architecture prefix
    (``X86_64_JUMP_SLOT``, ``PPC64_JUMP_SLOT``, ``RISCV_JUMP_SLOT``), so the
    match is on the suffix.
    """
    return operation.endswith(tuple(IMPORT_RELOC_OPERATIONS))

CALL_MNEMONICS = {
    "x86": {"call", "callq", "callw", "calll", "calld", "lcall", "lcallq"},
    "arm32": {"bl", "blx"},
    "aarch64": {"bl"},
    "riscv64": {"jal", "jalr"},
    "mips": {"jal", "jalr"},
    "ppc64": {"bl"},
    "s390x": {"brasl"},
}


def detect_format(path: Path) -> str:
    """Return elf, macho, pe or wasm from the file magic."""
    with path.open("rb") as handle:
        magic = handle.read(16)
    if magic.startswith(b"MZ"):
        return "pe"
    if magic[:4] == b"\x00asm":
        return "wasm"
    if magic[:4] == b"\x7fELF":
        return "elf"
    if magic[:4] in (
        struct.pack(">I", 0xFEEDFACE),
        struct.pack("<I", 0xFEEDFACE),
        struct.pack(">I", 0xFEEDFACF),
        struct.pack("<I", 0xFEEDFACF),
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
        b"\xbe\xba\xfe\xca",
    ):
        return "macho"
    return "unknown"


def elf_machine(path: Path) -> tuple[str, bool, bool]:
    """(machine_name, is_64bit, little_endian) from the ELF header."""
    with path.open("rb") as handle:
        ident = handle.read(20)
    if len(ident) < 20 or ident[:4] != b"\x7fELF":
        return "", False, True
    is_64bit = ident[4] == 2
    little_endian = ident[5] == 1
    fmt = "<H" if little_endian else ">H"
    machine = struct.unpack(fmt, ident[18:20])[0]
    names = {
        3: "i386",
        8: "mips",
        20: "ppc",
        21: "ppc64",
        40: "arm",
        62: "x86_64",
        183: "aarch64",
        22: "s390x",
        243: "riscv64",
    }
    return names.get(machine, str(machine)), is_64bit, little_endian


def run_objdump(path: Path) -> str | None:
    """llvm-objdump -d text, or None when objdump cannot disassemble it."""
    args = [OBJDUMP, "-d", "--no-show-raw-insn"]
    if detect_format(path) == "macho":
        args.append("--macho")
    try:
        proc = subprocess.run(
            [*args, str(path)], capture_output=True, text=True, timeout=120
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 and not proc.stdout.strip():
        return None
    return proc.stdout


# --- objdump listing parsing -------------------------------------------------


def parse_objdump_listing(text: str):
    """Yield (address, mnemonic, operand) per instruction line.

    Handles the ELF column order (address, mnemonic, operand, optional
    annotation) and the Mach-O column order (address, raw bytes, mnemonic,
    operand), with or without ``--no-show-raw-insn`` bytes present.
    """
    for line in text.splitlines():
        line = line.rstrip()
        if "\t" not in line or ":" not in line:
            continue
        head, rest = line.split("\t", 1)
        addr_part = head.strip()
        if not addr_part.endswith(":"):
            continue
        try:
            address = int(addr_part[:-1], 16)
        except ValueError:
            continue
        tokens = [t.strip() for t in rest.split("\t") if t.strip()]
        while tokens and _is_bytes_column(tokens[0]):
            tokens.pop(0)
        if not tokens:
            continue
        mnemonic = tokens[0]
        operand = tokens[1] if len(tokens) > 1 else ""
        if not mnemonic or not mnemonic.replace(".", "").isalnum():
            continue
        yield address, mnemonic, operand


def _is_bytes_column(token: str) -> bool:
    parts = token.split()
    return len(parts) > 2 and all(
        len(p) in (1, 2) and all(c in "0123456789abcdef" for c in p) for p in parts
    )


def operand_target(operand: str) -> int | None:
    """The absolute target address a direct branch prints, when it does.

    Takes the last hex token: x86 puts the target first while s390x's
    ``brasl %r14, 0xac8`` puts it last.
    """
    token = ""
    for candidate in operand.split():
        if candidate.startswith("0x") and all(
            c in "0123456789abcdefx" for c in candidate
        ):
            token = candidate
    if not token:
        return None
    try:
        return int(token, 16)
    except ValueError:
        return None


# --- reference model ---------------------------------------------------------


class SlotRef:
    """An imported name as the binary's own tables state it."""

    __slots__ = ("library", "name", "source", "version")

    def __init__(self, name, version: str = "", source: str = "", library: str = ""):
        if isinstance(name, bytes):
            name = name.decode("utf-8", "replace")
        self.name = name
        self.version = version
        self.source = source
        self.library = library

    def as_dict(self):
        return {
            "name": self.name,
            "version": self.version,
            "library": self.library,
            "source": self.source,
        }


class Reference:
    """The import-name model built from the binary's own tables.

    ``slots`` maps a GOT/IAT/binding slot address to its import.
    ``stubs`` maps a stub entry address to its import. ``section_order``
    lists (name, start, end) ranges. ``local_syms`` holds the static
    function starts, for the local-call negative control.
    """

    def __init__(self):
        self.slots: dict[int, SlotRef] = {}
        self.stubs: dict[int, SlotRef] = {}
        self.section_order: list[tuple[str, int, int]] = []
        self.local_syms: set[int] = set()
        self.local_by_name: dict[str, int] = {}
        self.local_names: dict[int, str] = {}
        self.toc_base: int | None = None
        self.gp_value: int | None = None
        self.machine = ""
        self.fmt = ""
        # The x86-64 %rbx register is an ordinary base; only i386 PIC gives
        # %ebx the GOT-base meaning the indirect-slot arithmetic below uses.
        self.is_64bit = True

    def section_of(self, address: int) -> str | None:
        for name, start, end in self.section_order:
            if start <= address < end:
                return name
        return None


def _read_symbols(obj, ref: Reference, imagebase: int = 0) -> None:
    """Static symbols: local function starts, MIPS _gp, PPC TOC."""
    import contextlib

    with contextlib.suppress(AttributeError, TypeError):
        for sym in obj.symtab_symbols:
            name = getattr(sym, "name", "") or ""
            value = getattr(sym, "value", 0) or 0
            if not value:
                continue
            address = int(value) + imagebase
            with contextlib.suppress(AttributeError, TypeError):
                if sym.is_function:
                    ref.local_syms.add(address)
                    if name and not name.startswith(("$", ".")):
                        pretty = name
                        with contextlib.suppress(Exception):
                            from blint.lib.utils import demangle_symbolic_name

                            pretty = demangle_symbolic_name(name) or name
                        ref.local_names.setdefault(address, pretty)
            if name == "_gp" and ref.gp_value is None:
                ref.gp_value = int(value)
            if name == ".TOC." and ref.toc_base is None:
                ref.toc_base = int(value)
            ref.local_by_name.setdefault(name, address)


def _read_elf_reloc_slots(obj, ref: Reference) -> None:
    """Dynamic relocation slots that bind imports."""
    import contextlib

    for reloc_list in (obj.pltgot_relocations, obj.dynamic_relocations):
        with contextlib.suppress(TypeError):
            for reloc in reloc_list:
                with contextlib.suppress(AttributeError, TypeError, ValueError):
                    if not reloc.has_symbol or not reloc.symbol.name:
                        continue
                    op = str(reloc.type).rsplit(".", 1)[-1]
                    if not _is_import_reloc(op):
                        continue
                    sym = reloc.symbol
                    version = ""
                    if sym.has_version:
                        aux = sym.symbol_version.symbol_version_auxiliary
                        version = aux.name if aux else ""
                    ref.slots.setdefault(
                        int(reloc.address),
                        SlotRef(sym.name.strip(), version, "relocation"),
                    )


# MIPS dynamic tags the GOT layout is derived from.
DT_MIPS_LOCAL_GOTNO = 0x7000000A
DT_MIPS_GOTSYM = 0x70000013


def _mips_got_slots(obj, ref: Reference, is_64bit: bool, little_endian: bool) -> None:
    """MIPS binds no JUMP_SLOT relocations for its GOT: one GOT entry per
    dynamic symbol, ordered by the DT_MIPS_LOCAL_GOTNO and DT_MIPS_GOTSYM
    tags, filled by the loader. Read the `.dynamic` words directly (16-byte
    entries on N64, 8-byte on o32)."""
    import contextlib
    import struct as _struct

    section = None
    data = b""
    with contextlib.suppress(Exception):
        section = obj.get_section(".dynamic")
        data = bytes(section.content)
    if not data:
        return
    entry_size = 16 if is_64bit else 8
    fmt = ">QQ" if not little_endian else "<QQ"
    if entry_size == 8:
        fmt = fmt.replace("QQ", "II")
    tags = {}
    for offset in range(0, len(data) - entry_size + 1, entry_size):
        tag, value = _struct.unpack(fmt, data[offset : offset + entry_size])
        tags[tag] = value
        if tag == 0:
            break
    local_gotno = tags.get(DT_MIPS_LOCAL_GOTNO)
    gotsym = tags.get(DT_MIPS_GOTSYM)
    got_base = None
    for name, start, _end in ref.section_order:
        if name == ".got":
            got_base = start
            break
    if not local_gotno or gotsym is None or got_base is None:
        return
    entry_size = 8 if is_64bit else 4
    with contextlib.suppress(AttributeError, TypeError):
        for index, symbol in enumerate(obj.dynamic_symbols):
            if index < gotsym:
                continue
            name = (symbol.name or "").strip()
            if not name:
                continue
            version = ""
            if symbol.has_version:
                aux = symbol.symbol_version.symbol_version_auxiliary
                version = aux.name if aux else ""
            ref.slots.setdefault(
                got_base + entry_size * (local_gotno + (index - gotsym)),
                SlotRef(name, version, "got_layout"),
            )


def _elf_section_ranges(obj, ref: Reference) -> None:
    import contextlib

    with contextlib.suppress(AttributeError, TypeError):
        for section in obj.sections:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                start = int(section.virtual_address)
                size = int(section.size)
                if start and size:
                    ref.section_order.append((section.name, start, start + size))


def build_reference_elf(path: Path, ref: Reference) -> None:
    import lief

    obj = lief.parse(str(path))
    machine, is_64bit, little_endian = elf_machine(path)
    ref.machine = machine
    _elf_section_ranges(obj, ref)
    _read_symbols(obj, ref)
    _read_elf_reloc_slots(obj, ref)
    if machine == "mips":
        _mips_got_slots(obj, ref, is_64bit, little_endian)
    if ref.toc_base is None and any(name == ".got" for name, _s, _e in ref.section_order):
        # The PPC64 TOC base is the `.got` section address; r2 holds base+0x8000.
        for name, start, _end in ref.section_order:
            if name == ".got":
                ref.toc_base = start
                break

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
    if decoder:
        decoder(ref, obj)
    if ref.gp_value is None and machine == "mips":
        # The linkers' convention: _gp sits at .got + 0x7ff0.
        for name, start, _end in ref.section_order:
            if name == ".got":
                ref.gp_value = start + 0x7FF0
                break


def _section_bytes(obj, name: str) -> tuple[int, bytes] | None:
    import contextlib

    with contextlib.suppress(Exception):
        section = obj.get_section(name)
        data = bytes(section.content)
        base = int(section.virtual_address)
        if data and base:
            return base, data
    return None


def _decode_x86_jumps(data: bytes, offset: int, machine: str) -> tuple[str, int, int] | None:
    """(kind, disp_offset, insn_len) for a GOT-indirect jmp at this offset.

    Kinds: ``rip`` (jmp *disp(%rip)), ``ebx`` (jmp *disp(%ebx)), ``abs``
    (jmp *disp). Returns None when the bytes are not such a jump.
    """
    n = len(data)
    if offset + 2 > n:
        return None
    if data[offset] == 0xF2:
        # Bound-prefixed jmp, the .plt.sec form.
        if offset + 3 <= n and data[offset + 1] == 0xFF and data[offset + 2] == 0x25:
            return "rip", offset + 3, 7
        return None
    if data[offset] != 0xFF:
        return None
    modrm = data[offset + 1]
    if modrm == 0x25:
        return ("abs" if machine == "i386" else "rip"), offset + 2, 6
    if machine == "i386" and modrm == 0xA3:
        return "ebx", offset + 2, 6
    return None


def _elf_stubs_x86(ref: Reference, obj) -> None:
    """Decode x86 and x86-64 stub sections: every jmp through a GOT slot.

    The stub entry address is the 16-byte-aligned entry base plus the jump
    address itself, which covers the plain, endbr64 and bound-prefixed
    layouts without assuming an entry size.
    """
    gotplt_base = 0
    for name, start, _end in ref.section_order:
        if name == ".got.plt":
            gotplt_base = start
            break
    for name, start, end in ref.section_order:
        if name not in ELF_STUB_SECTIONS:
            continue
        section = _section_bytes(obj, name)
        if not section:
            continue
        base, data = section
        offset = 0
        while offset < len(data) - 5:
            if data[offset : offset + 4] == b"\xf3\x0f\x1e\xfa":
                offset += 4
                continue
            decoded = _decode_x86_jumps(data, offset, ref.machine)
            if not decoded:
                offset += 1
                continue
            kind, disp_at, insn_len = decoded
            disp = int.from_bytes(data[disp_at : disp_at + 4], "little", signed=True)
            if kind == "rip":
                slot = base + offset + insn_len + disp
            elif kind == "ebx":
                slot = gotplt_base + disp
            else:
                slot = disp & 0xFFFFFFFF
            slot_ref = ref.slots.get(slot)
            if slot_ref:
                entry_base = base + offset - ((offset) % 16)
                ref.stubs.setdefault(entry_base, slot_ref)
                ref.stubs.setdefault(base + offset, slot_ref)
            offset += insn_len


def _decode_aarch64_stub_pairs(data: bytes, base: int):
    """Yield (stub_start, slot) for adrp x16 / ldr x17 pairs in a section."""
    page = None
    stub_start = None
    for offset in range(0, len(data) - 3, 4):
        word = int.from_bytes(data[offset : offset + 4], "little")
        address = base + offset
        if (word & 0x9F000000) == 0x90000000 and (word & 0x1F) == 16:
            immlo = (word >> 29) & 0x3
            immhi = (word >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (address & ~0xFFF) + (imm << 12)
            stub_start = address
        elif (word & 0xFFC00000) == 0xF9400000 and (word & 0x1F) == 17 and page is not None:
            slot = page + ((word >> 10) & 0xFFF) * 8
            yield (stub_start if stub_start is not None else address), slot
            page = None
            stub_start = None


def _elf_stubs_aarch64(ref: Reference, obj) -> None:
    for name, start, _end in ref.section_order:
        if name not in ELF_STUB_SECTIONS:
            continue
        section = _section_bytes(obj, name)
        if not section:
            continue
        base, data = section
        for stub_start, slot in _decode_aarch64_stub_pairs(data, base):
            slot_ref = ref.slots.get(slot)
            if slot_ref:
                ref.stubs.setdefault(stub_start, slot_ref)


def _elf_stubs_arm32(ref: Reference, obj) -> None:
    """Decode ARM32 stubs: the ``add ip, pc`` / ``ldr pc, [ip]`` triple."""

    def _rotated(imm12: int) -> int:
        amount = ((imm12 >> 8) & 0xF) * 2
        imm8 = imm12 & 0xFF
        if not amount:
            return imm8
        return ((imm8 >> amount) | (imm8 << (32 - amount))) & 0xFFFFFFFF

    for name, start, _end in ref.section_order:
        if name not in ELF_STUB_SECTIONS:
            continue
        section = _section_bytes(obj, name)
        if not section:
            continue
        base, data = section
        for offset in range(0, len(data) - 12, 4):
            w0 = int.from_bytes(data[offset : offset + 4], "little")
            w1 = int.from_bytes(data[offset + 4 : offset + 8], "little")
            w2 = int.from_bytes(data[offset + 8 : offset + 12], "little")
            if (w0 & 0xFFFFF000) != 0xE28FC000:
                continue
            if (w1 & 0xFFFFF000) != 0xE28CC000:
                continue
            if (w2 & 0xFFFFF000) != 0xE5BCF000:
                continue
            slot = (
                base
                + offset
                + 8
                + _rotated(w0 & 0xFFF)
                + _rotated(w1 & 0xFFF)
                + (w2 & 0xFFF)
            )
            slot_ref = ref.slots.get(slot)
            if slot_ref:
                ref.stubs.setdefault(base + offset, slot_ref)


def _elf_stubs_riscv(ref: Reference, obj) -> None:
    """Decode RISC-V stubs: ``auipc t3, hi`` then ``ld t3, lo(t3)``."""
    for name, start, _end in ref.section_order:
        if name not in ELF_STUB_SECTIONS:
            continue
        section = _section_bytes(obj, name)
        if not section:
            continue
        base, data = section
        auipc_addr = None
        auipc_hi = None
        auipc_rd = None
        for offset in range(0, len(data) - 3, 4):
            word = int.from_bytes(data[offset : offset + 4].ljust(4, b"\x00"), "little")
            address = base + offset
            # auipc rd, imm: opcode 0x17
            if (word & 0x7F) == 0x17:
                auipc_rd = (word >> 7) & 0x1F
                imm20 = (word >> 12) & 0xFFFFF
                if imm20 & (1 << 19):
                    imm20 -= 1 << 20
                auipc_addr = address
                auipc_hi = imm20 << 12
                continue
            # ld rd, off(rs): opcode 0x03, width 3
            if (word & 0x7F) == 0x03 and auipc_addr is not None:
                rd = (word >> 7) & 0x1F
                rs1 = (word >> 15) & 0x1F
                if rd == rs1 and rs1 == auipc_rd:
                    imm11_0 = (word >> 20) & 0xFFF
                    if imm11_0 & (1 << 11):
                        imm11_0 -= 1 << 12
                    slot = auipc_addr + auipc_hi + imm11_0
                    slot_ref = ref.slots.get(slot)
                    if slot_ref:
                        ref.stubs.setdefault(auipc_addr, slot_ref)
            auipc_addr = None
            auipc_hi = None
            auipc_rd = None


def _elf_stubs_mips(ref: Reference, obj) -> None:
    """Decode `.MIPS.stubs`: each entry loads its GOT slot off ``$gp``.

    ``$gp`` holds the module's ``_gp`` value at run time, so the slot is
    ``_gp + disp``. When the static ``_gp`` symbol is missing (stripped), the
    linker's convention puts ``_gp`` at ``.got + 0x7ff0``.
    """
    section = _section_bytes(obj, ".MIPS.stubs")
    if not section:
        return
    gp = ref.gp_value
    if gp is None:
        for name, start, _end in ref.section_order:
            if name == ".got":
                gp = start + 0x7FF0
                break
    if gp is None:
        return
    base, data = section
    for offset in range(0, len(data) - 3, 4):
        word = int.from_bytes(data[offset : offset + 4], "little")
        op = word >> 26
        rs = (word >> 21) & 0x1F
        rt = (word >> 16) & 0x1F
        # ld $t9, disp($gp): opcode 0x37 on MIPS64 (0x23 lw, 0x1D ld as well)
        if rs == 28 and rt == 25 and op in (0x37, 0x23, 0x1D):
            disp = word & 0xFFFF
            if disp & 0x8000:
                disp -= 0x10000
            slot_ref = ref.slots.get(gp + disp)
            if slot_ref:
                ref.stubs.setdefault(base + offset, slot_ref)


def _elf_stubs_ppc64(ref: Reference, obj) -> None:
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
    toc = ref.toc_base
    if toc is None:
        return
    for name in (".glink", ".text", ".init"):
        section = _section_bytes(obj, name)
        if not section:
            continue
        base, data = section
        offset = 0
        n = len(data)
        while offset + 4 <= n:
            word = int.from_bytes(data[offset : offset + 4], "little")
            operation = word >> 26
            rt = (word >> 21) & 0x1F
            ra = (word >> 16) & 0x1F
            low = word & 0xFFFF
            if low & 0x8000:
                low -= 0x10000

            def _record(offset, slot, base=base, data=data):
                slot_ref = ref.slots.get(slot)
                if slot_ref:
                    ref.stubs.setdefault(base + offset, slot_ref)
                    # The thunk opens with the TOC save one word earlier
                    # (std r2, 24(r1)); the call lands there.
                    if offset >= 4:
                        w0 = int.from_bytes(data[offset - 4 : offset], "little")
                        if (
                            (w0 >> 26) == 62
                            and ((w0 >> 21) & 0x1F) == 2
                            and (w0 & 0xFFFF) == 24
                            and ((w0 >> 16) & 0x1F) == 1
                        ):
                            ref.stubs.setdefault(base + offset - 4, slot_ref)
                    return 12  # the load plus mtctr and bctr
                return 4

            if operation == 15 and rt == 12 and ra == 2:
                # addis r12, 2, ha
                if offset + 8 <= n:
                    w2 = int.from_bytes(data[offset + 4 : offset + 8], "little")
                    if (
                        (w2 >> 26) == 58
                        and ((w2 >> 21) & 0x1F) == 12
                        and ((w2 >> 16) & 0x1F) == 12
                    ):
                        lo2 = w2 & 0xFFFF
                        if lo2 & 0x8000:
                            lo2 -= 0x10000
                        offset += _record(offset, toc + 0x8000 + (low << 16) + lo2)
                        continue
            elif operation == 58 and rt == 12 and ra == 2:
                # GNU ld's short form: ld r12, disp(2), no addis.
                offset += _record(offset, toc + 0x8000 + low)
                continue
            offset += 4


def _elf_stubs_s390x(ref: Reference, obj) -> None:
    """Decode s390x `.plt` entries: ``larl %r1, target`` then ``lg %r1, dl``.

    The slot is the load's effective address, ``larl_target + dl`` with r1
    supplying the base or index register. The 20-bit displacement is split
    across the instruction: its top four bits sit under r1, its middle byte
    after the register byte, its low byte last before the opcode."""
    section = _section_bytes(obj, ".plt")
    if not section:
        return
    base, data = section
    offset = 0
    n = len(data)
    while offset < n - 12:
        # larl %r1, disp32: c0 10 <disp32>; the PC-relative distance is
        # disp*2 (the hardware halves the halfword offset).
        if data[offset] == 0xC0 and data[offset + 1] == 0x10:
            disp = int.from_bytes(data[offset + 2 : offset + 6], "big", signed=True) * 2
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
                    slot_ref = ref.slots.get(target + distance)
                    if slot_ref:
                        ref.stubs.setdefault(base + offset, slot_ref)
                break
            # The resolver's larl sits mid-entry, so the next larl may lie at
            # any word: walk on rather than assume a stride.
            offset += 2
            continue
        offset += 2


def build_reference_macho(path: Path, ref: Reference) -> None:
    import contextlib

    import lief

    obj = lief.parse(str(path))
    with contextlib.suppress(AttributeError, TypeError):
        for section in obj.sections:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                start = int(section.virtual_address)
                size = int(section.size)
                if start and size:
                    ref.section_order.append((section.name, start, start + size))
    _read_symbols(obj, ref)
    # Binding slots: dyld's table maps slot address to imported symbol.
    with contextlib.suppress(AttributeError, TypeError):
        for binding in obj.bindings:
            sym = binding.symbol
            if sym is None or not sym.name:
                continue
            library = ""
            with contextlib.suppress(AttributeError, TypeError):
                lib = binding.library
                if lib is not None:
                    library = (lib.name or "").rsplit("/", 1)[-1]
            ref.slots.setdefault(
                int(binding.address),
                SlotRef(sym.name.strip(), "", "binding", library),
            )
    # Stub sections via the indirect symbol table.
    with contextlib.suppress(AttributeError, TypeError):
        indirect = list(obj.dynamic_symbol_command.indirect_symbols)
        for section in obj.sections:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if section.type != lief.MachO.Section.TYPE.SYMBOL_STUBS:
                    continue
                entry_size = section.reserved2 or 0
                if entry_size <= 0:
                    continue
                base_index = section.reserved1
                for i in range(int(section.size) // entry_size):
                    idx = base_index + i
                    if idx >= len(indirect):
                        break
                    name = (indirect[idx].name or "").strip()
                    if not name:
                        continue
                    ref.stubs.setdefault(
                        int(section.virtual_address) + i * entry_size,
                        SlotRef(name.strip(), "", "indirect_symbols"),
                    )


def build_reference_pe(path: Path, ref: Reference) -> None:
    import contextlib

    import lief

    obj = lief.parse(str(path))
    with contextlib.suppress(AttributeError, TypeError):
        imagebase = int(obj.optional_header.imagebase)
    ref.imagebase = imagebase
    with contextlib.suppress(AttributeError, TypeError):
        for section in obj.sections:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                start = int(section.virtual_address) + imagebase
                size = int(section.size)
                if start and size:
                    ref.section_order.append((section.name, start, start + size))
    for table, kind in ((obj.imports, "pe_iat"), (obj.delay_imports, "delay_load")):
        with contextlib.suppress(AttributeError, TypeError):
            for import_ in table or []:
                dll = (getattr(import_, "name", "") or "").rsplit("/", 1)[-1]
                with contextlib.suppress(AttributeError, TypeError):
                    for entry in import_.entries or []:
                        with contextlib.suppress(AttributeError, TypeError, ValueError):
                            name = entry.name or ""
                            if not name and getattr(entry, "is_ordinal", False):
                                name = f"#{int(entry.data) & 0xFFFF}"
                            if not name:
                                continue
                            iat = getattr(entry, "iat_address", None)
                            if iat is None:
                                continue
                            ref.slots.setdefault(
                                int(iat) + imagebase, SlotRef(name.strip(), "", kind, dll)
                            )
    _read_symbols(obj, ref, imagebase)
    _pe_thunks(obj, ref, imagebase)


def _pe_thunks(obj, ref: Reference, imagebase: int) -> None:
    """Decode the PE import thunks in `.text`.

    x64 and i386 thunks are a six-byte ``jmp [rip + disp32]`` (or absolute)
    onto an IAT entry; AArch64 thunks are the ``adrp x17``/``ldr x17``/
    ``br x17`` triple. A jump counts only when its slot is an import the
    tables name.
    """
    import contextlib
    import struct as _struct

    text = None
    with contextlib.suppress(Exception):
        text = obj.get_section(".text")
        data = bytes(text.content)
    if not data:
        return
    base = int(text.virtual_address)
    machine = 0
    with contextlib.suppress(AttributeError, TypeError):
        machine = int(obj.header.machine)
    if machine in (0xAA64, 0x01C4):  # ARM64, ARMNT
        page = None
        for offset in range(0, len(data) - 3, 4):
            word = _struct.unpack_from("<I", data, offset)[0]
            address = base + offset
            if (word & 0x9F000000) == 0x90000000 and (word & 0x1F) == 17:
                immlo = (word >> 29) & 0x3
                immhi = (word >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (address & ~0xFFF) + (imm << 12)
            elif (word & 0xFFC00000) == 0xF9400000 and (word & 0x1F) == 17 and page is not None:
                slot_ref = ref.slots.get(page + ((word >> 10) & 0xFFF) * 8 + imagebase)
                if slot_ref:
                    ref.stubs.setdefault(address + imagebase - 4, slot_ref)
                page = None
        return
    for offset in range(len(data) - 6):
        if data[offset] != 0xFF or data[offset + 1] != 0x25:
            continue
        disp = _struct.unpack_from("<i", data, offset + 2)[0]
        if machine == 0x14C:  # i386 names the slot absolutely
            slot = disp + imagebase
        else:
            slot = base + offset + 6 + disp + imagebase
        slot_ref = ref.slots.get(slot)
        if slot_ref:
            ref.stubs.setdefault(base + offset + imagebase, slot_ref)


def build_reference(path: Path) -> Reference:
    ref = Reference()
    fmt = detect_format(path)
    ref.fmt = fmt
    if fmt == "elf":
        _machine, is64, _le = elf_machine(path)
        ref.is_64bit = is64
        build_reference_elf(path, ref)
    elif fmt == "macho":
        with path.open("rb") as handle:
            cpu = struct.unpack("<I", handle.read(8)[4:8])[0]
        ref.is_64bit = cpu not in (7, 12)
        build_reference_macho(path, ref)
    elif fmt == "pe":
        with path.open("rb") as handle:
            handle.seek(0x3C)
            pe_offset = struct.unpack("<I", handle.read(4))[0]
            handle.seek(pe_offset + 4)
            machine = struct.unpack("<H", handle.read(2))[0]
        ref.is_64bit = machine not in (0x14C, 0x01C4)
        build_reference_pe(path, ref)
    return ref


# --- call-site extraction ----------------------------------------------------


def arch_family(fmt: str, path: Path) -> str:
    if fmt == "macho":
        import contextlib

        cpu = 0
        with path.open("rb") as handle:
            magic = handle.read(8)
            with contextlib.suppress(struct.error):
                if magic[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
                    cpu = struct.unpack(">I", magic[4:8])[0]
                else:
                    cpu = struct.unpack("<I", magic[4:8])[0]
        return {7: "x86", 0x01000007: "x86", 12: "arm32", 0x0100000C: "aarch64"}.get(cpu, "")
    if fmt == "pe":
        import contextlib

        # The COFF machine field sits behind the DOS header's PE offset.
        with path.open("rb") as handle:
            handle.seek(0x3C)
            pe_offset = struct.unpack("<I", handle.read(4))[0]
            handle.seek(pe_offset + 4)
            machine = struct.unpack("<H", handle.read(2))[0]
        with contextlib.suppress(ValueError):
            return {
                0x14C: "x86",
                0x8664: "x86",
                0x01C4: "arm32",
                0xAA64: "aarch64",
            }.get(machine, "")
        return ""
    machine, _is64, _le = elf_machine(path)
    if machine in ("x86_64", "i386"):
        return "x86"
    return machine


def classify_target_address(target: int, ref: Reference) -> dict | None:
    """Name a direct call target from the reference model."""
    section = ref.section_of(target)
    slot_ref = ref.stubs.get(target)
    if slot_ref is not None:
        if ref.fmt == "macho" or slot_ref.source == "indirect_symbols":
            form = "macho_stubs"
        elif section == ".MIPS.stubs":
            form = "mips_stubs"
        elif section in (".glink", ".text") or slot_ref.source == "pe_iat":
            form = "ppc_glink" if ref.machine == "ppc64" else "pe_iat_thunk"
        elif section == ".plt.sec":
            form = "plt_sec"
        else:
            form = "plt"
        return {"form": form, "target": f"0x{target:x}", "ref": slot_ref}
    if section in ELF_STUB_SECTIONS:
        # A stub the reference could not decode: counted, never named.
        return {"form": "reference_gap", "target": f"0x{target:x}"}
    if target in ref.local_syms:
        return {
            "form": "local",
            "target": f"0x{target:x}",
            "local_name": ref.local_names.get(target, ""),
        }
    return None


def _x86_mem_slot(mem: str, rip_after: int, ref: Reference) -> int | None:
    """The memory address an x86 indirect operand reads."""
    mem = mem.strip()
    if "(%rip)" in mem:
        head = mem.split("(%rip)")[0].strip()
        try:
            return rip_after + int(head, 16)
        except ValueError:
            return None
    if "(%ebx)" in mem and not ref.is_64bit:
        # i386 PIC keeps the GOT base in %ebx, so disp(%ebx) names a slot.
        head = mem.split("(")[0].strip()
        try:
            disp = int(head, 16)
        except ValueError:
            return None
        for name, start, _end in ref.section_order:
            if name == ".got.plt":
                return start + disp
        return None
    # x86-64 %rbx is an ordinary base register: a call like *0x18(%rbx)
    # reads a function pointer from a struct the model cannot place, so no
    # slot is computed for it.
    if "(" not in mem and mem.startswith("0x"):
        try:
            return int(mem, 16)
        except ValueError:
            return None
    return None


def classify_call(
    address: int,
    mnemonic: str,
    operand: str,
    ref: Reference,
    family: str,
    auipc_pages: dict[str, int],
    gp_slots: dict[str, int],
) -> dict | None:
    """Classify one call instruction and name its target from the reference.

    Returns a dict with ``form``, the reference ``SlotRef`` when the call
    reaches an import, and ``{"form": "local"}`` for a local call. None when
    the call cannot be classified at all.
    """
    if family == "x86":
        target = operand_target(operand)
        if target is not None:
            return classify_target_address(target, ref)
        stripped = operand.split("#")[0].strip()
        if "*" in stripped:
            mem = stripped.split("*", 1)[1].strip()
            # The x86-64 call is 6 bytes (opcode + modrm + disp32); i386
            # absolute calls are 6 as well, ebx-relative 6.
            slot = _x86_mem_slot(mem, address + 6, ref)
            if slot is not None:
                slot_ref = ref.slots.get(slot)
                if slot_ref:
                    form = {
                        "relocation": "got_no_plt",
                        "pe_iat": "imp_call",
                        "delay_load": "delay_load",
                    }.get(slot_ref.source, slot_ref.source)
                    return {"form": form, "target": f"0x{slot:x}", "ref": slot_ref}
        return None

    if family == "aarch64":
        target = operand_target(operand)
        if target is not None:
            return classify_target_address(target, ref)
        token = operand.split()[0] if operand.split() else ""
        if token.startswith("_"):
            local = ref.local_by_name.get(token)
            if local is not None:
                return {"form": "local", "target": f"0x{local:x}"}
        return None

    if family == "arm32":
        target = operand_target(operand)
        if target is not None:
            return classify_target_address(target & ~1, ref)
        return None

    if family == "riscv64":
        # Drop the annotation before parsing: `0x61e(ra) <memcpy@plt>`.
        operand = operand.split("<")[0].strip()
        parts = operand.replace(" ", "").split("(")
        if len(parts) == 2:
            base = parts[1].rstrip(")")
            try:
                off = int(parts[0], 16)
            except ValueError:
                return None
            auipc = auipc_pages.get(base)
            if auipc is not None:
                return classify_target_address(auipc + off, ref)
        return None

    if family == "mips":
        reg = operand.strip().lstrip("$")
        slot = gp_slots.get(reg)
        if slot is not None:
            slot_ref = ref.slots.get(slot)
            if slot_ref:
                return {"form": "got_no_plt", "target": f"0x{slot:x}", "ref": slot_ref}
        return None

    if family in ("ppc64", "s390x"):
        target = operand_target(operand)
        if target is not None:
            return classify_target_address(target, ref)
        return None

    return None


# --- blint side --------------------------------------------------------------


def normalize_name(name, macho: bool = False) -> str:
    """Reduce a name to the bare imported symbol."""
    if isinstance(name, bytes):
        name = name.decode("utf-8", "replace")
    name = (name or "").strip()
    if "::" in name:
        prefix, _, rest = name.partition("::")
        if "/" in prefix or prefix.endswith((".dll", ".dylib")) or ".so" in prefix:
            name = rest
    for prefix in ("__imp_", "_imp_", "j_", "__plt_", ".plt_call."):
        name = name.removeprefix(prefix)
    if ".plt_call." in name:
        # GNU ld names PowerPC 64 stubs "0000001e.plt_call.strcpy@@GLIBC_2.17".
        name = name.split(".plt_call.", 1)[1]
    for suffix in ("@plt", "@PLT", "@got", "@GOT", "@got.plt"):
        name = name.removesuffix(suffix)
    name = name.split("@")[0].strip()
    return comparable_symbol(name, macho)


def comparable_symbol(name: str, macho: bool) -> str:
    """Demangle where mangled, and drop a Mach-O name's linking underscore.

    blint records demangled names, the binary's tables keep linkage names;
    comparisons meet on the demangled form.
    """
    if name.startswith(("_Z", "__Z", "?")):
        with __import__("contextlib").suppress(Exception):
            from blint.lib.utils import demangle_symbolic_name

            demangled = demangle_symbolic_name(name)
            if demangled and demangled != name:
                return demangled
    # The linking underscore sits in front of the linkage name; a
    # demangled signature already carries the symbol's own spelling, and
    # an `__isctype(int, unsigned long)` must keep its first underscore.
    if macho and name.startswith("_") and "(" not in name:
        name = name[1:]
    return name


def blint_call_sites(metadata: dict) -> dict[int, dict]:
    """Map call-site address to blint's call-target record.

    Site addresses come from the function's virtual address plus the prefix
    sum of ``instruction_lengths`` up to the record's ``site_index``.
    """
    sites: dict[int, dict] = {}
    for key, func in (metadata.get("disassembled_functions") or {}).items():
        try:
            base = int(func.get("address"), 16)
        except (TypeError, ValueError):
            continue
        lengths = func.get("instruction_lengths") or []
        prefix = 0
        offsets = []
        for length in lengths:
            offsets.append(prefix)
            prefix += length
        for record in func.get("direct_call_targets") or []:
            index = record.get("site_index")
            if not isinstance(index, int) or index >= len(offsets):
                continue
            sites[base + offsets[index]] = {
                "function": key,
                "record": record,
                "name": record.get("target_name") or "",
            }
    return sites


# --- per-binary measurement --------------------------------------------------


def measure_binary(path_str: str) -> dict:
    path = Path(path_str)
    result = {
        "binary": str(path),
        "rows": [],
        "error": None,
        "functions_disassembled": 0,
        "blint_sites": 0,
        "target_tuple": "",
    }
    fmt = detect_format(path)
    if fmt not in ("elf", "macho", "pe"):
        result["error"] = f"unsupported format {fmt}"
        return result
    listing = run_objdump(path)
    if listing is None:
        result["error"] = "llvm-objdump produced no disassembly"
        return result
    ref = build_reference(path)
    family = arch_family(fmt, path)
    call_set = set(CALL_MNEMONICS.get(family, set()))
    auipc_pages: dict[str, int] = {}
    gp_slots: dict[str, int] = {}
    instructions = list(parse_objdump_listing(listing))
    calls = []
    for address, mnemonic, operand in instructions:
        if family == "riscv64" and mnemonic == "auipc":
            parts = operand.split(",")
            if len(parts) == 2:
                try:
                    hi = int(parts[1].strip(), 16)
                    auipc_pages[parts[0].strip()] = address + (hi << 12)
                except ValueError:
                    pass
        if family == "aarch64" and mnemonic == "adrp":
            parts = operand.split(",")
            if len(parts) == 2:
                try:
                    auipc_pages[parts[0].strip()] = int(parts[1].strip(), 16)
                except ValueError:
                    pass
        if family == "mips" and mnemonic in ("ld", "lw") and ref.gp_value is not None:
            # ld $t9, disp($gp): the register then holds a GOT slot address.
            parts = operand.split(",")
            if len(parts) == 2:
                rt = parts[0].strip().lstrip("$")
                mem = parts[1].strip()
                if mem.endswith("($gp)"):
                    try:
                        disp = int(mem[: -len("($gp)")].strip(), 0)
                    except ValueError:
                        disp = None
                    if disp is not None:
                        gp_slots[rt] = ref.gp_value + disp
        if mnemonic not in call_set:
            continue
        if family == "riscv64" and mnemonic == "jalr":
            # jalr zero is an indirect jump, not a call.
            reg = operand.split("(")[0].split(",")[-1].strip()
            if reg in ("zero", "x0"):
                continue
        classification = classify_call(
            address, mnemonic, operand, ref, family, auipc_pages, gp_slots
        )
        if classification is None:
            continue
        calls.append(
            {
                "address": f"0x{address:x}",
                "mnemonic": mnemonic,
                "operand": operand,
                **{key: value for key, value in classification.items() if key != "ref"},
                "reference": (
                    classification["ref"].as_dict() if classification.get("ref") else None
                ),
            }
        )

    from blint.lib.binary import parse

    try:
        metadata = parse(str(path), disassemble=True)
    except Exception as exc:
        result["error"] = f"blint parse failed: {exc}"
        result["rows"] = calls
        return result
    sites = blint_call_sites(metadata)
    macho = fmt == "macho"
    binary_name = path.name
    import_names = {
        normalize_name(slot.name, macho) for slot in ref.slots.values() if slot.name
    } | {normalize_name(slot.name, macho) for slot in ref.stubs.values() if slot.name}
    rows = []
    spans = []
    for key, func in (metadata.get("disassembled_functions") or {}).items():
        try:
            base = int(func.get("address"), 16)
        except (TypeError, ValueError):
            continue
        end = base + sum(func.get("instruction_lengths") or [])
        spans.append((base, end, key, "disassembled"))
    for bucket in (
        "functions",
        "ctor_functions",
        "dtor_functions",
        "exception_functions",
        "unwind_functions",
        "exports",
        "symtab_symbols",
        "dynamic_symbols",
    ):
        for entry in metadata.get(bucket) or []:
            if not isinstance(entry, dict) or not entry.get("is_function", True):
                continue
            try:
                base = int(entry.get("address") or entry.get("value") or "0", 16)
            except (TypeError, ValueError):
                continue
            size = entry.get("size") or 0
            if isinstance(size, str):
                with __import__("contextlib").suppress(ValueError):
                    size = int(size, 16)
            spans.append((base, base + (size or 4), f"{bucket}:{entry.get('name')}", bucket))
    spans.sort()

    def _covering(address: int) -> str:
        for base, end, key, kind in spans:
            if base <= address < end:
                return f"{kind}:{key}"
        return ""

    for call in calls:
        site = sites.get(int(call["address"], 16))
        row = dict(call)
        row["binary"] = binary_name
        if site is None:
            row["status"] = "unseen"
            row["blint"] = ""
            row["covering_function"] = _covering(int(call["address"], 16))
        else:
            blint_name = normalize_name(site["name"], macho)
            row["blint"] = site["name"]
            ref_name = (call.get("reference") or {}).get("name") or ""
            if call["form"] == "local":
                # Negative control: the site must keep the local symbol's
                # name (or an alias), or stay unnamed. An import's name
                # here is the failure the control looks for.
                local_name = normalize_name(call.get("local_name") or "", macho)
                row["status"] = (
                    "clean"
                    if not blint_name
                    or blint_name == local_name
                    or blint_name not in import_names
                    else "wrong"
                )
            elif not blint_name:
                row["status"] = "unnamed"
            elif ref_name and blint_name != normalize_name(ref_name, macho):
                row["status"] = "wrong"
            else:
                row["status"] = "named"
            row["function"] = site["function"]
        rows.append(row)
    result["rows"] = rows
    result["functions_disassembled"] = len(metadata.get("disassembled_functions") or {})
    result["blint_sites"] = len(sites)
    result["target_tuple"] = metadata.get("llvm_target_tuple") or ""
    return result


def aggregate(results: list[dict], details: int) -> dict:
    """Fold per-binary rows into per-form and per-target counts."""
    by_form: dict[str, Counter] = defaultdict(Counter)
    by_target: dict[str, Counter] = defaultdict(Counter)
    wrongs = []
    for result in results:
        binary = Path(result["binary"]).name
        for row in result.get("rows") or []:
            form = row.get("form") or ""
            if not form:
                continue
            ref = row.get("reference") or {}
            ref_name = ref.get("name") or ""
            counts = by_form[form]
            counts["found"] += 1
            if form == "local":
                target_key = row.get("local_name") or "<local unnamed>"
            else:
                target_key = ref_name or f"<{form} unnamed>"
            target_counts = by_target[target_key]
            target_counts["found"] += 1
            if form == "local":
                if row.get("status") == "wrong":
                    counts["wrong"] += 1
                    target_counts["wrong"] += 1
                    wrongs.append(
                        {"binary": binary, "address": row["address"], "form": form,
                         "blint": row.get("blint", ""), "reference": ref_name,
                         "function": row.get("function", "")}
                    )
                else:
                    counts["clean"] += 1
                continue
            status = row.get("status")
            counts[status] += 1
            target_counts[status] += 1
            if status == "wrong":
                wrongs.append(
                    {"binary": binary, "address": row["address"], "form": form,
                     "blint": row.get("blint", ""), "reference": ref_name,
                     "function": row.get("function", "")}
                )
    return {
        "by_form": {form: dict(counts) for form, counts in sorted(by_form.items())},
        "by_target": {name: dict(c) for name, c in sorted(by_target.items())},
        "wrong_details": wrongs[:details],
        "wrong_total": len(wrongs),
        "rows": [row for result in results for row in result.get("rows") or []],
    }


def collect_paths(args: argparse.Namespace) -> list[Path]:
    paths = [Path(p) for p in args.binaries]
    for directory in args.dir:
        for candidate in sorted(Path(directory).rglob("*")):
            if not candidate.is_file():
                continue
            # Debug bundles and databases hold Mach-O and PDB files that are
            # not analysed binaries.
            if ".dSYM" in candidate.parts or candidate.suffix in (".pdb", ".dwarf"):
                continue
            if detect_format(candidate) in ("elf", "macho", "pe"):
                paths.append(candidate)
    seen = set()
    unique = []
    for path in paths:
        resolved = str(path.resolve())
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure blint's call-name coverage against llvm-objdump and the binary's own tables"
    )
    parser.add_argument("binaries", nargs="*", help="Binary files to measure")
    parser.add_argument(
        "--dir", action="append", default=[], help="Directory to scan recursively"
    )
    parser.add_argument("--json", help="Write the full report JSON here")
    parser.add_argument("--details", type=int, default=20, help="Wrong-name details to include")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args(argv)

    paths = collect_paths(args)
    if not paths:
        print("ERROR: no binaries to measure", file=sys.stderr)
        return 2
    probe = subprocess.run([OBJDUMP, "--version"], capture_output=True)
    if probe.returncode != 0:
        print(f"ERROR: {OBJDUMP} not usable", file=sys.stderr)
        return 2

    results = []
    workers = max(1, args.workers)
    if workers == 1:
        results = [measure_binary(str(p)) for p in paths]
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(measure_binary, [str(p) for p in paths]))

    for result in results:
        if result.get("error"):
            print(f"WARN: {Path(result['binary']).name}: {result['error']}")
    summary = aggregate(results, args.details)
    report = {
        "binaries": len(results),
        "errors": [r["error"] for r in results if r.get("error")],
        **summary,
    }
    print(json.dumps(summary["by_form"], indent=2, sort_keys=True))
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(f"report: {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

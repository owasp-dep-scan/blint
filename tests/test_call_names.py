"""Names for every call that reaches an imported function, per call form.

Each form the memory-safety engine reads is asserted on a committed binary
at a call site whose expected name was read by hand from llvm-objdump (or,
where objdump prints no name, from the binary's own relocation and import
tables): the x86-64 `.plt.sec` entries, the i386 and Thumb `blx` PLT
forms, the RISC-V `auipc`/`jalr` pair, the MIPS GOT-indirect `jalr $t9`,
the PowerPC 64 TOC thunks, the s390x `larl` entries, the Mach-O
`__stubs` and arm64e `__auth_stubs`, and the PE import thunks and direct
IAT calls. Stripped twins must name the same imports as their unstripped
builds, a call to a local function must keep its local name, and an
indirect call through a register loaded from a non-import address must
stay unnamed.
"""

import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import lief
import pytest

from blint.lib import call_names
from blint.lib.binary import parse
from blint.lib.call_names import ImportName, call_name_lookup, lookup_address
from blint.lib.disassembler import (
    PPC64_CONDITIONAL_JMP_INST,
    RISCV_CONDITIONAL_JMP_INST,
    S390X_CALL_INST,
    S390X_CONDITIONAL_JMP_INST,
    _branch_family_target,
    _extract_symbol_from_operand,
    _is_family_indirect_transfer,
    _parse_instruction_text,
    _resolve_direct_calls,
    get_arch_reg_set,
)

DATA = Path(__file__).parent / "data"
CALL_FORMS = DATA / "call-forms"
MEMSAFE_BIN = DATA / "memory-safety" / "bin"

ARCH_REG_SET_X86 = get_arch_reg_set("x86_64")


def call_sites(metadata: dict) -> dict[int, tuple[str, str]]:
    """Map each recorded call site's address to its (kind, target name).

    Site addresses come from the function's virtual address plus the prefix
    sum of the per-instruction lengths up to the record's site index.
    """
    sites: dict[int, tuple[str, str]] = {}
    for func in (metadata.get("disassembled_functions") or {}).values():
        try:
            base = int(func.get("address"), 16)
        except (TypeError, ValueError):
            continue
        prefix = 0
        offsets = []
        for length in func.get("instruction_lengths") or []:
            offsets.append(prefix)
            prefix += length
        for record in func.get("direct_call_targets") or []:
            index = record.get("site_index")
            if isinstance(index, int) and index < len(offsets):
                sites[base + offsets[index]] = (
                    record.get("kind") or "",
                    record.get("target_name") or "",
                )
    return sites


def named_imports(metadata: dict) -> dict[int, str]:
    """The import names blint recorded, keyed by call-site address.

    Mach-O import names keep their linking underscore, so the name is
    compared with it stripped, the way the callgraph normalizes targets.
    """
    return {
        address: name.removeprefix("_")
        for address, (_kind, name) in call_sites(metadata).items()
        if name
    }


def import_site_names(metadata: dict, path: Path) -> dict[int, str]:
    """The call-site names that name an import of this binary.

    Local symbols disappear with the static symbol table (a stripped twin
    names those sites `sub_<addr>` from function discovery), so the
    stripped-twin comparison covers the import names only: those are the
    ones stripping must not change.
    """
    import lief

    from blint.lib.call_names import call_name_lookup

    lookup = call_name_lookup(lief.parse(str(path.resolve())))
    import_names = {ref.name for ref in lookup.values()}
    normalized = {}
    for address, name in named_imports(metadata).items():
        # A PE record carries the DLL as "KERNEL32.dll::VirtualProtect";
        # the import tables name the bare symbol.
        bare = name.partition("::")[2] if "::" in name else name
        if bare in import_names:
            normalized[address] = bare
    return normalized


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("fixture", "site", "expected"),
    [
        # .plt.sec: objdump prints no name for these entries; the expected
        # names come from the entries' own GOT references and .rela.plt.
        ("x86-64-plt-sec", 0x1180, "strlen"),
        ("x86-64-plt-sec", 0x1442, "strcpy"),
        ("x86-64-plt-sec", 0x1459, "sprintf"),
        # .plt on the committed x86-64 fixture (objdump names the entries).
        ("../memory-safety/bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so", 0x1EE8, "memcpy"),
        ("../memory-safety/bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so", 0x1EF0, "consume"),
        # i386 .plt: jmp *disp(%ebx) against the .got.plt base.
        ("i386-plt.so", 0x1C13, "memcpy"),
        ("i386-plt.so", 0x1C1C, "consume"),
        # Thumb blx onto the ARM32 PLT (NDK armeabi-v7a).
        ("arm32-thumb-plt.so", 0x192A, "consume"),
        ("arm32-thumb-plt.so", 0x197E, "strcpy"),
        # RISC-V: the auipc ra, hi / jalr lo(ra) pair, objdump's annotation
        # names the PLT entry.
        ("riscv64-plt.so", 0x1F66, "memcpy"),
        ("riscv64-plt.so", 0x1F72, "consume"),
        # MIPS64 has no PLT: the call reads a GOT slot laid out from the
        # dynamic tags; the slot order is the dynamic symbol table order.
        ("mips64el-got.so", 0x10EC4, "memcpy"),
        ("mips64el-got.so", 0x10ED0, "consume"),
        # PowerPC 64: lld's TOC-loading thunk in .text; the call lands on
        # the thunk's TOC save, and the thunk's ld names the import.
        ("ppc64le-thunks.so", 0x10F00, "memcpy"),
        ("ppc64le-thunks.so", 0x10F0C, "consume"),
        # s390x .plt: larl %r1, target then lg %r1, 0(%r1); the JUMP_SLOT
        # at 0x3020 names consume, the one at 0x3000 __cxa_finalize.
        ("s390x-plt.so", 0xCF2, "consume"),
        # Mach-O arm64e __auth_stubs: the indirect symbol table orders the
        # entries; objdump prints `symbol stub for: _strcpy` and friends.
        ("arm64e-auth-stubs.dylib", 0x58C, "strcpy"),
        ("arm64e-auth-stubs.dylib", 0x60C, "strcat"),
        ("arm64e-auth-stubs.dylib", 0x644, "sprintf"),
        # Mach-O __stubs on the committed arm64 fixture.
        ("../memory-safety/bin/apple/macos-arm64/plain-O2/binary__bin01_libc_call_sizes.dylib", 0xE70, "strcpy"),
    ],
)
def test_call_form_named(fixture, site, expected):
    metadata = parse(str((CALL_FORMS / fixture).resolve()), disassemble=True)
    names = named_imports(metadata)
    assert names.get(site) == expected, f"site {site:#x} names {names.get(site)!r}"


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("fixture", "site", "expected"),
    [
        # A direct IAT read (the __imp_ call form) carries the DLL name
        # blint's import table records; the symbol is the suffix.
        (
            "../memory-safety/bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll",
            0x180001BEA,
            "KERNEL32.dll::VirtualProtect",
        ),
        (
            "../memory-safety/bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll",
            0x180001E94,
            "KERNEL32.dll::VirtualProtect",
        ),
    ],
)
def test_pe_iat_call_named(fixture, site, expected):
    metadata = parse(str((CALL_FORMS / fixture).resolve()), disassemble=True)
    sites = call_sites(metadata)
    assert sites.get(site) == ("indirect_hint", expected)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("unstripped", "stripped"),
    [
        ("i386-plt.so", "i386-plt-stripped.so"),
        ("arm32-thumb-plt.so", "arm32-thumb-plt-stripped.so"),
        ("riscv64-plt.so", "riscv64-plt-stripped.so"),
        ("mips64el-got.so", "mips64el-got-stripped.so"),
        ("ppc64le-thunks.so", "ppc64le-thunks-stripped.so"),
        ("s390x-plt.so", "s390x-plt-stripped.so"),
        ("arm64e-auth-stubs.dylib", "arm64e-auth-stubs-stripped.dylib"),
    ],
)
def test_stripped_twin_names_the_same_imports(unstripped, stripped):
    """Stripping removes the static symbol table, not the imports.

    Both builds must name the same set of imports at the same call sites.
    The MIPS twin is the sharpest check: its `_gp` anchor symbol is gone,
    so the GOT slots are laid out from the dynamic tags alone.
    """
    unstripped_meta = parse(str((CALL_FORMS / unstripped).resolve()), disassemble=True)
    stripped_meta = parse(str((CALL_FORMS / stripped).resolve()), disassemble=True)
    unstripped_names = import_site_names(unstripped_meta, CALL_FORMS / unstripped)
    stripped_names = import_site_names(stripped_meta, CALL_FORMS / stripped)
    assert unstripped_names, "the unstripped build named no imports"
    assert unstripped_names == stripped_names


@pytest.mark.needs_disassembler
def test_stripped_pe_twin_names_the_same_imports():
    base = (
        MEMSAFE_BIN / "zig" / "windows-x86_64-gnu" / "plain-O2"
        / "binary__bin01_libc_call_sizes.dll"
    )
    stripped = (
        DATA / "memory-safety" / "stripped" / "zig" / "windows-x86_64-gnu" / "plain-O2"
        / "binary__bin01_libc_call_sizes.dll"
    )
    unstripped_meta = parse(str(base.resolve()), disassemble=True)
    stripped_meta = parse(str(stripped.resolve()), disassemble=True)
    unstripped_names = import_site_names(unstripped_meta, base)
    stripped_names = import_site_names(stripped_meta, stripped)
    assert unstripped_names, "the unstripped DLL named no imports"
    assert unstripped_names == stripped_names


@pytest.mark.needs_disassembler
def test_local_call_keeps_local_name():
    """A call to a local function is never given an import's name."""
    metadata = parse(str((CALL_FORMS / "x86-64-plt-sec").resolve()), disassemble=True)
    sites = call_sites(metadata)
    # main calling probe_stack_buffer (objdump: `callq 0x1360 <probe_stack_buffer>`).
    assert sites[0x118E] == ("direct", "probe_stack_buffer")
    assert sites[0x11A2] == ("direct", "probe_large_frame")


@pytest.mark.needs_disassembler
def test_indirect_call_through_non_import_address_stays_unnamed():
    """An indirect call whose register holds no import address names no callee.

    The CET probe's jump-table dispatch (`call *(%rax,%rcx,8)`) resolves to
    a local label, so the slot register is not an import and the record
    must stay unnamed rather than borrow one.
    """
    metadata = parse(str((CALL_FORMS / "x86-64-plt-sec").resolve()), disassemble=True)
    sites = call_sites(metadata)
    kind, name = sites[0x13A6]
    assert kind == "indirect_hint"
    assert name == ""


def test_extract_symbol_rejects_immediates_and_operand_text():
    """A displacement is not a callee name; neither is unresolved operand text."""
    assert _extract_symbol_from_operand("-149", ARCH_REG_SET_X86) == ""
    assert _extract_symbol_from_operand("0x2d5f", ARCH_REG_SET_X86) == ""
    assert _extract_symbol_from_operand("#50", ARCH_REG_SET_X86) == ""
    assert _extract_symbol_from_operand("%r14, 0xac8", ARCH_REG_SET_X86) == ""
    # A symbol-looking operand still passes.
    assert _extract_symbol_from_operand("helper", ARCH_REG_SET_X86) == "helper"


def test_lookup_address_covers_stub_and_slot_addresses():
    """The engine's lookup answers for stub, slot and Thumb-bit addresses."""
    stub = ImportName(name="memcpy", version="GLIBC_2.14", library="libc.so.6")
    lookup = {0x1000: stub, 0x2000: ImportName(name="free")}
    assert lookup_address(lookup, 0x1000) is stub
    assert lookup_address(lookup, 0x1001, thumb=True) == stub  # Thumb interworking bit
    assert lookup_address(lookup, 0x1001) is None
    assert lookup_address(lookup, 0x2000).name == "free"
    assert lookup_address(lookup, 0x9999) is None
    assert lookup_address({}, 0x1000) is None


@pytest.mark.needs_disassembler
def test_call_name_lookup_carries_version_and_library():
    """The lookup keeps the symbol version and the supplying library."""
    metadata = parse(
        str(
            (MEMSAFE_BIN / "zig" / "linux-x86_64-gnu" / "plain-O2"
             / "binary__bin01_libc_call_sizes.so").resolve()
        ),
        disassemble=False,
    )
    import lief

    obj = lief.parse(
        str(
            (MEMSAFE_BIN / "zig" / "linux-x86_64-gnu" / "plain-O2"
             / "binary__bin01_libc_call_sizes.so").resolve()
        )
    )
    lookup = call_name_lookup(obj, metadata)
    memcpy_refs = [ref for ref in lookup.values() if ref.name == "memcpy"]
    assert memcpy_refs, "the lookup missed memcpy"
    ref = memcpy_refs[0]
    assert ref.version.startswith("GLIBC_2.")
    assert ref.name == "memcpy"
    # The provider map resolves through the dependency closure; a fixture
    # with no closure still carries the name and version.
    lookup_no_metadata = call_name_lookup(obj)
    assert any(
        ref.name == "memcpy" and ref.version.startswith("GLIBC_2.")
        for ref in lookup_no_metadata.values()
    )


# Per-function control-flow metrics on the targets whose branch spellings
# differ from x86: calls, conditional branches, loops and indirect transfers.


@pytest.mark.parametrize(
    ("family", "address", "operands", "expected"),
    [
        ("riscv", 0x1004, "a0, -4", 0x1000),
        ("riscv", 0x1F66, "a0, 14", 0x1F74),
        ("mips", 0x1004, "$2, -4", 0x1000),
        ("ppc64", 0x1008, "2, .-8", 0x1000),
        ("ppc64", 0x1008, ".+16", 0x1018),
        # A conditional return names a CR bit, not a target.
        ("ppc64", 0x1014, "12, 2", None),
        ("s390x", 0x1004, "%r2, 0, 0x1000", 0x1000),
        ("s390x", 0x1014, "%r14, 0(%r1)", None),
    ],
)
def test_branch_family_targets(family, address, operands, expected):
    assert _branch_family_target(family, address, operands) == expected


def _parsed(text):
    return _parse_instruction_text(text) if text else None


@pytest.mark.parametrize(
    ("family", "previous", "current", "expected"),
    [
        # The auipc ra / jalr off(ra) pair is a PC-relative call.
        ("riscv", "auipc ra, 0", "jalr 1566(ra)", False),
        ("riscv", "auipc t1, 2", "jr 984(t1)", False),
        # A register loaded from memory (-fno-plt) is a real indirect call.
        ("riscv", "ld a5, 8(a5)", "jalr a5", True),
        ("riscv", "auipc t1, 2", "jalr a5", True),
        ("riscv", None, "jal 12", False),
        ("ppc64", None, "bctrl", True),
        ("ppc64", None, "bctr", True),
        ("ppc64", None, "bl .+2304", False),
        ("s390x", None, "basr %r14, %r1", True),
        ("s390x", None, "brasl %r14, 0xac8", False),
    ],
)
def test_family_indirect_transfers(family, previous, current, expected):
    parsed = _parse_instruction_text(current)
    assert (
        _is_family_indirect_transfer(
            family, parsed.mnemonic, parsed.operand_text, _parsed(previous)
        )
        is expected
    )


def test_branch_family_sets_keep_their_spellings():
    # s390x `jg` is the long unconditional jump, not x86's "jump if greater".
    assert "jg" not in S390X_CONDITIONAL_JMP_INST
    assert {"jne", "jgne", "ber", "cijlh", "clgrjh", "brctg"} <= S390X_CONDITIONAL_JMP_INST
    assert {"bt", "bf+", "bdnz", "bclr", "bcctrl"} <= PPC64_CONDITIONAL_JMP_INST
    assert not {"bctr", "bctrl", "blr", "bl"} & PPC64_CONDITIONAL_JMP_INST
    assert {"beqz", "bltu", "bgez"} <= RISCV_CONDITIONAL_JMP_INST


def _metrics(fixture: str) -> tuple[dict, int]:
    metadata = parse(str((CALL_FORMS / fixture).resolve()), disassemble=True)
    functions = list((metadata.get("disassembled_functions") or {}).values())
    totals: dict = {}
    for func in functions:
        for key, value in func["instruction_metrics"].items():
            totals[key] = totals.get(key, 0) + value
    return totals, sum(1 for func in functions if func["has_indirect_call"])


def _mnemonic_count(fixture: str, mnemonics: set[str]) -> int:
    metadata = parse(str((CALL_FORMS / fixture).resolve()), disassemble=True)
    count = 0
    for func in (metadata.get("disassembled_functions") or {}).values():
        for line in (func.get("assembly") or "").splitlines():
            if line.split(None, 1)[0] in mnemonics:
                count += 1
    return count


@pytest.mark.needs_disassembler
def test_riscv_calls_are_the_auipc_jalr_pairs():
    totals, indirect = _metrics("riscv64-plt.so")
    assert totals["call_count"] == _mnemonic_count("riscv64-plt.so", {"jal", "jalr"}) > 0
    assert totals["conditional_jump_count"] == 7
    # Every call in this build is an auipc pair: none is indirect.
    assert indirect == 0


@pytest.mark.needs_disassembler
def test_s390x_direct_calls_are_not_indirect():
    totals, indirect = _metrics("s390x-plt.so")
    assert totals["call_count"] == _mnemonic_count("s390x-plt.so", S390X_CALL_INST) > 0
    # One function calls through basr; brasl %r14 names no register target.
    assert indirect == _mnemonic_count("s390x-plt.so", {"basr"}) == 1


@pytest.mark.needs_disassembler
def test_ppc64_branches_and_ctr_transfers():
    totals, indirect = _metrics("ppc64le-thunks.so")
    assert totals["conditional_jump_count"] == _mnemonic_count("ppc64le-thunks.so", {"bt", "bf"})
    assert totals["jump_count"] >= _mnemonic_count("ppc64le-thunks.so", {"bctr"}) > 0
    assert indirect > 0


@pytest.mark.needs_disassembler
def test_mips_register_calls_count_as_calls():
    totals, _indirect = _metrics("mips64el-got.so")
    assert totals["call_count"] == _mnemonic_count("mips64el-got.so", {"jalr"}) > 0
    assert totals["conditional_jump_count"] == 7


# Stub decoders over hand-built section bytes. Each case is an encoding from
# the architecture's ABI or a linker's PLT template; the fake object exposes
# only what the decoders read.


class _Section:
    def __init__(self, base, data):
        self.virtual_address = base
        self.content = list(data)


class _FakeElf:
    def __init__(self, sections, symbols=(), big_endian=False, elf64=True):
        self._sections = {name: _Section(*value) for name, value in sections.items()}
        self.dynamic_symbols = [SimpleNamespace(name=name, has_version=False) for name in symbols]
        self.header = SimpleNamespace(
            identity_data="ELF_DATA.MSB" if big_endian else "ELF_DATA.LSB",
            identity_class="ELF_CLASS.ELF64" if elf64 else "ELF_CLASS.ELF32",
        )

    def get_section(self, name):
        return self._sections.get(name)


def _names(stubs):
    return {address: ref.name for address, ref in stubs.items()}


def test_x86_truncated_bnd_jump_is_not_read_past_the_section():
    plt = b"\x90" * 10 + b"\xf2\xff\x25\x00\x00\x00"
    fake = _FakeElf({".plt": (0x1000, plt)})
    assert call_names._elf_stubs_x86(fake, {0x2000: ImportName("x")}, "x86_64") == {}


def test_i386_absolute_and_ebx_relative_plt_jumps():
    gotplt = 0x804C000
    # Non-PIC: jmp *abs32 names the slot's address itself.
    absolute = b"\xff\x25" + struct.pack("<I", gotplt + 0xC) + b"\x68\0\0\0\0\xe9\0\0\0\0"
    fake = _FakeElf({".plt": (0x8049000, absolute), ".got.plt": (gotplt, b"\0" * 16)})
    stubs = call_names._elf_stubs_x86(fake, {gotplt + 0xC: ImportName("puts")}, "i386")
    assert _names(stubs) == {0x8049000: "puts"}
    # PIC: jmp *disp(%ebx) is relative to .got.plt.
    pic = b"\xff\xa3" + struct.pack("<i", 0x10) + b"\x68\0\0\0\0\xe9\0\0\0\0"
    fake = _FakeElf({".plt": (0x1000, pic), ".got.plt": (0x3000, b"\0" * 32)})
    stubs = call_names._elf_stubs_x86(fake, {0x3010: ImportName("strcpy")}, "i386")
    assert _names(stubs) == {0x1000: "strcpy"}


def _arm(*words):
    return b"".join(struct.pack("<I", word) for word in words)


def test_arm32_plt_forms():
    base = 0x1000
    # GNU ld's 12-byte entry, the last one in the section:
    # add ip, pc, #0, #0x10 rotated; add ip, ip, #0x1000; ldr pc, [ip, #0x8]!
    entry = _arm(0xE28FC600, 0xE28CCA01, 0xE5BCF008)
    slot = base + 8 + 0x00000000 + 0x1000 + 0x8
    fake = _FakeElf({".plt": (base, entry)})
    assert _names(call_names._elf_stubs_arm32(fake, {slot: ImportName("memcpy")})) == {
        base: "memcpy"
    }
    # --long-plt: three adds before the load.
    long_entry = _arm(0xE28FC600, 0xE28CC600, 0xE28CCA01, 0xE5BCF00C)
    fake = _FakeElf({".plt": (base, long_entry)})
    slot = base + 8 + 0x1000 + 0xC
    assert _names(call_names._elf_stubs_arm32(fake, {slot: ImportName("strcpy")})) == {
        base: "strcpy"
    }
    # A Thumb caller enters through the `bx pc; nop` veneer in front.
    veneer = b"\x78\x47\xc0\x46" + entry
    fake = _FakeElf({".plt": (base, veneer)})
    slot = base + 4 + 8 + 0x1000 + 0x8
    assert _names(call_names._elf_stubs_arm32(fake, {slot: ImportName("puts")})) == {
        base: "puts",
        base + 4: "puts",
    }


def test_s390x_lg_reads_the_rxy_displacement():
    base = 0x1000
    # larl %r1, +0x1000 (halfwords); lg %r1, 0x1234(%r1): e3 10 12 34 00 04.
    entry = b"\xc0\x10" + struct.pack(">i", 0x800) + b"\xe3\x10\x12\x34\x00\x04" + b"\x07\x01" * 4
    fake = _FakeElf({".plt": (base, entry)})
    slot = base + 0x1000 + 0x234
    assert _names(call_names._elf_stubs_s390x(fake, {slot: ImportName("memcpy")})) == {
        base: "memcpy"
    }
    # The same load with DH = 1 reaches 0x1000 further.
    far = entry[:6] + b"\xe3\x10\x12\x34\x01\x04" + entry[12:]
    fake = _FakeElf({".plt": (base, far)})
    assert _names(call_names._elf_stubs_s390x(fake, {slot + 0x1000: ImportName("puts")})) == {
        base: "puts"
    }


@pytest.mark.parametrize("big_endian", [False, True])
def test_mips_stubs_are_named_by_their_symbol_index(big_endian):
    fmt = ">I" if big_endian else "<I"
    # lw $t9, -0x7ff0($gp); move $t7, $ra; jalr $t9; li $t8, 2 (ori $t8, $0, 2)
    words = [0x8F998010, 0x03E07825, 0x0320F809, 0x34180002]
    words += [0x8F998010, 0x03E07825, 0x0320F809, 0x34180001]
    data = b"".join(struct.pack(fmt, word) for word in words)
    fake = _FakeElf(
        {".MIPS.stubs": (0x4000, data)},
        symbols=("", "strcpy", "memcpy"),
        big_endian=big_endian,
        elf64=False,
    )
    assert _names(call_names._elf_stubs_mips(fake, {})) == {0x4000: "memcpy", 0x4010: "strcpy"}


def _ppc(words, big_endian):
    return b"".join(struct.pack(">I" if big_endian else "<I", word) for word in words)


@pytest.mark.parametrize("big_endian", [False, True])
def test_ppc64_thunks_need_the_ctr_branch(big_endian):
    toc = 0x20000
    # ELFv2: std 2, 24(1); addis 12, 2, 0; ld 12, 0x10(12); mtctr 12; bctr
    thunk = [0xF8410018, 0x3D820000, 0xE98C0010, 0x7D8903A6, 0x4E800420]
    # ELFv1: std 2, 40(1); addis 11, 2, 0; ld 12, 0x18(11); mtctr 12;
    # ld 2, 8(11); bctr
    v1 = [0xF8410028, 0x3D620000, 0xE98B0018, 0x7D8903A6, 0xE84B0008, 0x4E800420]
    # A local function opening with a TOC load and no CTR branch.
    local = [0x3D820000, 0xE98C0010, 0x38600000, 0x4E800020]
    data = _ppc(thunk + v1 + local, big_endian)
    fake = _FakeElf({".text": (0x1000, data), ".got": (toc, b"\0" * 8)}, big_endian=big_endian)
    slots = {
        toc + 0x8000 + 0x10: ImportName("memcpy"),
        toc + 0x8000 + 0x18: ImportName("strcpy"),
    }
    assert _names(call_names._elf_stubs_ppc64(fake, slots)) == {
        0x1000: "memcpy",
        0x1004: "memcpy",
        0x1014: "strcpy",
        0x1018: "strcpy",
    }


def test_aarch64_bti_plt_entry_is_keyed_at_the_bti():
    # bti c; adrp x16, 0x10000 page +1; ldr x17, [x16, #0x8]; add; br x17
    words = [0xD503245F, 0xB0000010, 0xF9400611, 0x91002210, 0xD61F0220]
    fake = _FakeElf({".plt": (0x1000, _arm(*words))})
    stubs = call_names._elf_stubs_aarch64(fake, {0x2008: ImportName("free")})
    assert _names(stubs) == {0x1000: "free"}


def test_macho_stub_names_without_a_dysymtab():
    section = SimpleNamespace(type=lief.MachO.Section.TYPE.SYMBOL_STUBS)
    fake = SimpleNamespace(bindings=[], sections=[section], dynamic_symbol_command=None)
    assert call_names.macho_stub_names(fake) == {}


def test_riscv_fno_plt_call_is_named_from_the_loaded_slot():
    def instr(address, text):
        item = MagicMock()
        item.address = address
        item.assembly = text
        item.bytes = b"\0\0\0\0"
        return item

    # auipc a5, 2; ld a5, 16(a5); jalr a5: the GOT slot 0x3010 is called.
    instrs = [instr(0x1000, "auipc a5, 2"), instr(0x1004, "ld a5, 16(a5)"), instr(0x1008, "jalr a5")]
    _calls, targets = _resolve_direct_calls(instrs, {0x3010: "strcpy"}, "riscv64-unknown-linux-gnu")
    assert [(t["kind"], t["target_name"]) for t in targets] == [("indirect_hint", "strcpy")]
    # A negative auipc offset, printed unsigned, reaches back.
    instrs = [instr(0x5000, "auipc ra, 1048575"), instr(0x5004, "jalr 16(ra)")]
    _calls, targets = _resolve_direct_calls(instrs, {0x4010: "memcpy"}, "riscv64-unknown-linux-gnu")
    assert [(t["kind"], t["target_name"]) for t in targets] == [("direct", "memcpy")]
    # A store through the register does not change it, an addi does.
    instrs = [
        instr(0x1000, "auipc a5, 2"),
        instr(0x1004, "ld a5, 16(a5)"),
        instr(0x1008, "sd a5, 8(sp)"),
        instr(0x100C, "jalr a5"),
        instr(0x1010, "auipc a4, 2"),
        instr(0x1014, "ld a4, 16(a4)"),
        instr(0x1018, "addi a4, a4, 8"),
        instr(0x101C, "jalr a4"),
    ]
    _calls, targets = _resolve_direct_calls(instrs, {0x3010: "strcpy"}, "riscv64-unknown-linux-gnu")
    assert [t["target_name"] for t in targets] == ["strcpy", ""]


# Real binaries for the forms the review found unnamed or misnamed.


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        # i386 non-PIE: `jmp *abs32` PLT entries (ld.lld).
        ("i386-nonpie-plt", {"strcpy", "puts", "consume"}),
        # RISC-V `.plt` below `.text`: the auipc offset is negative.
        ("riscv64-backward-plt.so", {"strcpy", "consume"}),
        # MIPS o32 from clang: the GOT pointer is built in $16 from _gp_disp.
        ("mips-o32-gp-disp.so", {"strcpy", "consume"}),
        # PE: a delay-load slot, IAT slots and a lld import thunk.
        ("delay-load-x64.dll", {"MessageBeep", "GetTickCount", "memcpy", "strcmp"}),
        ("delay-load-x86.dll", {"MessageBeep", "GetTickCount", "memcpy", "strcmp"}),
        # Mach-O names keep their own leading underscores.
        ("arm64-dunder-imports.dylib", {"__memcpy_chk", "strcpy", "__error", "printf"}),
    ],
)
def test_review_fixtures_name_every_import_call(fixture, expected):
    metadata = parse(str((CALL_FORMS / fixture).resolve()), disassemble=True)
    names = {
        name.partition("::")[2] if "::" in name else name
        for name in named_imports(metadata).values()
    }
    assert expected <= names


def test_delay_load_slots_reach_the_metadata():
    metadata = parse(str((CALL_FORMS / "delay-load-x86.dll").resolve()))
    assert [(row["short_name"], row["iat_address"]) for row in metadata["delay_imports"]] == [
        ("MessageBeep", 0x10003008)
    ]
    lookup = call_name_lookup(lief.parse(str((CALL_FORMS / "delay-load-x64.dll").resolve())))
    assert lookup[0x180003008] == ImportName("MessageBeep", library="user32.dll", source="delay_load")
    # The lld thunk, and not the REX.W tail call through the delay slot.
    assert lookup[0x180001070].name == "strcmp"
    assert 0x18000104A not in lookup

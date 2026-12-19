"""Platform contracts: Windows, Apple, Android and encrypted slices.

The API-table cells carry the contracts the platform headers define:
the Windows /GS cookie checks, the secure CRT destination sizes, the
per-allocator deallocation families, bionic's FORTIFY object-size
positions (read from bionic's bits/fortify headers, where several differ
from glibc), Swift's runtime allocation family and the Objective-C
selector sends. The decoder test assembles the arm64e PAC forms as raw
instruction words and checks the operand model keeps every target; the
encrypted-slice test patches a copy of the committed arm64 fixture with
LC_ENCRYPTION_INFO_64, the way an App Store binary carries it, and
requires every function not assessed with that reason and no decoding.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

from blint.lib.binary import parse
from blint.lib.memsafe import apis, domain
from blint.lib.memsafe import registry as registry_module
from blint.lib.memsafe.detectors import common as detector_common
from blint.lib.memsafe.effects import CallSite
from blint.lib.memsafe.engine import analyze_function
from blint.lib.memsafe.isa import decode_function_bytes
from blint.lib.memsafe.model import Finding, RuleMetadata, TraceStep
from blint.lib.memsafe.registry import register_rule
from blint.lib.memsafe.runner import analyze_binary

SUBSET = Path(__file__).resolve().parent / "data" / "memory-safety"
ARM64_DYLIB = SUBSET / "bin/apple/macos-arm64/plain-O2/binary__bin01_libc_call_sizes.dylib"
X86_ELF = SUBSET / "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.so"
PE_DLL = SUBSET / "bin/zig/windows-x86_64-gnu/plain-O2/binary__bin01_libc_call_sizes.dll"
DRIVER = SUBSET / "driver/ioctl_driver.sys"
WIDE_BRANCH = SUBSET / "large-function/wide_branch.so"
NAMED_MID_SYMBOL = SUBSET / "guard-after-access/named_mid_symbol.so"


def lookup(name: str, family: str):
    entry = apis.load().lookup(name, (family,), "")
    assert entry is not None, f"{name} missing from the {family} family"
    return entry


def test_windows_security_cookie_and_gs_entries():
    check = lookup("__security_check_cookie", "ucrt")
    assert check.writes_only_arguments is True and check.never_returns is False
    init = lookup("__security_init_cookie", "ucrt")
    assert init.effect == "conservative"
    handler = lookup("__GSHandlerCheck", "ucrt")
    assert handler.effect == "conservative"
    report = lookup("__report_gsfailure", "ucrt")
    assert report.never_returns is True
    for name in ("__GSHandlerCheck_EH", "__GSHandlerCheck_SEH"):
        assert apis.load().lookup(name, ("ucrt",), "") is handler
    for name in ("__report_gsfailure_fatal", "__report_rangecheckfailure"):
        assert apis.load().lookup(name, ("ucrt",), "") is report
    for family in ("msvcrt", "mingw"):
        assert apis.load().lookup("__security_check_cookie", (family,), "") is check


def test_windows_allocation_families_are_their_own_deallocations():
    pairs = [
        ("malloc", "free", "malloc", "free"),
        ("HeapAlloc", "HeapFree", "heap", "HeapFree"),
        ("LocalAlloc", "LocalFree", "local", "LocalFree"),
        # Microsoft Learn, "Global and Local Functions": the two families
        # are equivalent and either free releases either allocation.
        ("GlobalAlloc", "GlobalFree", "local", "GlobalFree"),
        ("VirtualAlloc", "VirtualFree", "virtual", "VirtualFree"),
        ("CoTaskMemAlloc", "CoTaskMemFree", "cotaskmem", "CoTaskMemFree"),
        ("SysAllocString", "SysFreeString", "olestring", "SysFreeString"),
        ("_aligned_malloc", "_aligned_free", "aligned_malloc", "_aligned_free"),
    ]
    families = set()
    for alloc_name, free_name, expected, free_entry_name in pairs:
        alloc = lookup(alloc_name, "ucrt")
        assert alloc.returns.kind == "allocation"
        assert alloc.returns.family == expected, alloc_name
        free = lookup(free_entry_name, "ucrt")
        assert free.deallocation is not None, free_name
        assert free.deallocation.family == expected, (free_entry_name, free.deallocation)
        families.add(expected)
        # The same contracts serve the legacy msvcrt DLL and mingw.
        for family in ("msvcrt", "mingw"):
            assert apis.load().lookup(alloc_name, (family,), "") is not None
            assert apis.load().lookup(free_entry_name, (family,), "") is not None
    assert len(families) == len(pairs) - 1


SECURE_CRT = [
    ("memcpy_s", 0, 3, 1),
    ("memmove_s", 0, 3, 1),
    ("memset_s", 0, 3, 1),
    ("strcpy_s", 0, None, 1),
    ("strncpy_s", 0, 3, 1),
    ("strcat_s", 0, None, 1),
    ("strncat_s", 0, None, 1),
    ("sprintf_s", 0, None, 1),
    ("vsprintf_s", 0, None, 1),
    ("snprintf_s", 0, None, 1),
    ("vsnprintf_s", 0, None, 1),
    ("wcscpy_s", 0, None, 1),
    ("wcsncpy_s", 0, None, 1),
    ("wcscat_s", 0, None, 1),
    ("wcsncat_s", 0, None, 1),
    ("swprintf_s", 0, None, 1),
    ("_snwprintf_s", 0, None, 1),
    ("wmemcpy_s", 0, None, 1),
    ("wmemmove_s", 0, None, 1),
    ("gets_s", 0, None, 1),
]


@pytest.mark.parametrize(("name", "dest", "length", "limit"), SECURE_CRT)
def test_secure_crt_destination_size_contracts(name, dest, length, limit):
    entry = apis.load().lookup(name, ("ucrt",), "")
    assert entry is not None, name
    writes = {spec.position: spec for spec in entry.writes}
    assert dest in writes, name
    spec = writes[dest]
    assert spec.limit is not None, name
    assert spec.limit.argument == limit, (name, spec.limit)
    if length is not None:
        assert spec.length.argument == length, (name, spec.length)
    else:
        assert spec.length.argument is None or spec.length.is_unknown, (name, spec.length)
    assert entry.roles.get(dest) == "destination"
    if name == "memset_s":
        assert entry.roles[1] == "length" and entry.roles[2] == "value" and entry.roles[3] == "length"
    for family in ("msvcrt", "mingw"):
        assert apis.load().lookup(name, (family,), "") is entry


def test_secure_crt_limit_blocks_a_refused_length():
    spec = {s.position: s for s in lookup("memcpy_s", "ucrt").writes}[0]
    refused = {
        1: (None, domain.constant(16, 64)),
        3: (None, domain.constant(256, 64)),
    }
    assert detector_common.write_limit_allows(refused, spec) is False
    allowed = {
        1: (None, domain.constant(512, 64)),
        3: (None, domain.constant(64, 64)),
    }
    assert detector_common.write_limit_allows(allowed, spec) is True
    unknown = {1: (None, domain.unknown(64)), 3: (None, domain.constant(64, 64))}
    assert detector_common.write_limit_allows(unknown, spec) is False


BIONIC_OBJECT_SIZE = [
    ("__memcpy_chk", 2, 3),
    ("__memmove_chk", 2, 3),
    ("__memset_chk", 2, 3),
    ("__strcpy_chk", None, 2),
    ("__strncpy_chk", 2, 3),
    ("__strcat_chk", None, 2),
    ("__strncat_chk", 2, 3),
    ("__strlen_chk", None, 1),
    ("__read_chk", 2, 3),
    ("__recvfrom_chk", 2, 3),
    ("__sendto_chk", 2, 3),
    ("__fgets_chk", 1, 3),
    ("__fread_chk", None, 4),
    ("__fwrite_chk", None, 4),
    ("__vsnprintf_chk", 1, 3),
    ("__getcwd_chk", 1, 2),
    ("__pread_chk", 2, 4),
    ("__pwrite_chk", 2, 4),
    ("__readlink_chk", 2, 3),
    ("__readlinkat_chk", 3, 4),
    ("__poll_chk", None, 3),
    ("__ppoll_chk", None, 4),
    ("__memchr_chk", 2, 3),
    ("__memrchr_chk", 2, 3),
    ("__strrchr_chk", None, 2),
    ("__stpcpy_chk", None, 2),
    ("__stpncpy_chk", 2, 3),
    ("__strlcpy_chk", 2, 3),
    ("__strlcat_chk", 2, 3),
    ("__FD_SET_chk", None, 2),
    ("__FD_CLR_chk", None, 2),
    ("__FD_ISSET_chk", None, 2),
]


@pytest.mark.parametrize(("name", "length_arg", "object_size"), BIONIC_OBJECT_SIZE)
def test_bionic_fortify_object_size_positions(name, length_arg, object_size):
    entry = lookup(name, "bionic")
    assert entry.fortify is not None, name
    assert entry.fortify.object_size_argument == object_size, (name, entry.fortify)
    assert entry.roles.get(object_size) == "length"
    if length_arg is not None:
        assert entry.roles.get(length_arg) == "length"


def test_bionic_overrides_differ_from_glibc_only_where_headers_do():
    table = apis.load()
    # bionic's __fgets_chk(dst, size, stream, bos) puts the stream before
    # the object size; glibc's (s, size, n, stream) puts the object size at 1.
    bionic_fgets = table.lookup("__fgets_chk", ("bionic",), "")
    glibc_fgets = table.lookup("__fgets_chk", ("glibc",), "")
    assert bionic_fgets.fortify.object_size_argument == 3
    assert glibc_fgets.fortify.object_size_argument == 1
    assert bionic_fgets.roles[2] == "stream" and glibc_fgets.roles[3] == "stream"
    # bionic's __fread_chk(dst, size, count, stream, bos) puts the object
    # size last; glibc's second argument is the object size.
    bionic_fread = table.lookup("__fread_chk", ("bionic",), "")
    glibc_fread = table.lookup("__fread_chk", ("glibc",), "")
    assert bionic_fread.fortify.object_size_argument == 4
    assert glibc_fread.fortify.object_size_argument == 1
    assert bionic_fread.roles[3] == "stream"


def test_swift_runtime_allocation_family_is_its_own():
    alloc = lookup("swift_allocObject", "darwin")
    slow = lookup("swift_slowAlloc", "darwin")
    slow_free = lookup("swift_slowDealloc", "darwin")
    assert alloc.returns.kind == "allocation" and alloc.returns.family == "swift"
    assert slow.returns.kind == "allocation" and slow.returns.family == "swift"
    assert slow_free.deallocation is not None and slow_free.deallocation.family == "swift"
    assert tuple(slow_free.frees) == (0,)
    # swift_release drops a reference; it is not a deallocation.
    assert lookup("swift_release", "darwin").deallocation is None
    assert "swift" != lookup("malloc", "darwin").returns.family


def test_objc_selector_names_resolve_and_unknown_stays_conservative():
    from blint.lib.memsafe.apis import _objc_selector_entry

    assert _objc_selector_entry(CallSite(address=1, name="_objc_msgSend$copy"), {}) == (
        "objc_msgSend$copy"
    )
    selector_strings = {0x840: "alloc", 0x850: "release", 0x860: "custom"}
    call = CallSite(
        address=1,
        name="_objc_msgSend",
        import_name="objc_msgSend",
        argument_addresses=(None, 0x840),
    )
    assert _objc_selector_entry(call, selector_strings) == "objc_msgSend$alloc"
    unknown = CallSite(
        address=1,
        name="_objc_msgSend",
        import_name="objc_msgSend",
        argument_addresses=(None, 0x860),
    )
    # A selector the table does not know resolves to no entry name and the
    # call keeps the conservative summary.
    assert _objc_selector_entry(unknown, selector_strings) == "objc_msgSend$custom"
    assert apis.load().lookup("objc_msgSend$custom", ("darwin",), "") is None
    # The receiver of objc_msgSendSuper2 is an objc_super struct, so the
    # receiver-taking selectors are not summarised for it.
    super2 = CallSite(
        address=1,
        name="_objc_msgSendSuper2",
        import_name="objc_msgSendSuper2",
        argument_addresses=(None, 0x850),
    )
    assert _objc_selector_entry(super2, selector_strings) is None
    # objc_msgSend_stret's selector is not argument 1.
    stret = CallSite(
        address=1,
        name="_objc_msgSend_stret",
        import_name="objc_msgSend_stret",
        argument_addresses=(None, 0x840),
    )
    assert _objc_selector_entry(stret, selector_strings) is None
    for selector in ("alloc", "release", "dealloc", "autorelease", "copy"):
        assert apis.load().lookup(f"objc_msgSend${selector}", ("darwin",), "") is not None


PAC_WORDS = [
    0xD503237F,  # pacibsp
    0xD50323FF,  # autibsp
    0xD503233F,  # paciasp
    0xD50323BF,  # autiasp
    0xD65F0FFF,  # retab
    0xD73F0A11,  # blraa x16, x17
    0xD63F0A1F,  # blraaz x16
    0xD71F0A11,  # braa x16, x17
    0xD61F0A1F,  # braaz x16
    0xDAC10820,  # pacda x0, x1
    0xDAC11820,  # autda x0, x1
    0xDAC123E0,  # paciza x0
    0xD65F03C0,  # ret
]


@pytest.mark.parametrize("arch", ["arm64e-apple-macos11", "arm64e-apple-darwin"])
def test_arm64e_pac_forms_decode_with_their_targets(arch):
    raw = b"".join(struct.pack("<I", word) for word in PAC_WORDS)
    decoded = decode_function_bytes(raw, address=0x1000, arch_target=arch)
    assert len(decoded) == len(PAC_WORDS)
    by_mnemonic = {ins.mnemonic: ins for ins in decoded}
    for ins in decoded:
        assert ins.parsed, ins
    for mnemonic in ("pacibsp", "autibsp", "paciasp", "autiasp"):
        ins = by_mnemonic[mnemonic]
        assert ins.kind.value == "other"
        assert "x30" in {r.family for r in ins.regs_written}
    assert by_mnemonic["retab"].kind.value == "return"
    for mnemonic in ("blraa", "braa"):
        ins = by_mnemonic[mnemonic]
        assert {r.family for r in ins.regs_read} == {"x16", "x17"}
    assert by_mnemonic["blraa"].kind.value == "indirect-call"
    assert by_mnemonic["braa"].kind.value == "indirect-jump"
    for mnemonic in ("blraaz", "braaz"):
        ins = by_mnemonic[mnemonic]
        assert {r.family for r in ins.regs_read} == {"x16"}
    assert by_mnemonic["blraaz"].kind.value == "indirect-call"
    assert by_mnemonic["braaz"].kind.value == "indirect-jump"
    for mnemonic in ("pacda", "autda"):
        ins = by_mnemonic[mnemonic]
        assert {r.family for r in ins.regs_read} == {"x0", "x1"}
        assert {r.family for r in ins.regs_written} == {"x0"}
    assert {r.family for r in by_mnemonic["paciza"].regs_written} == {"x0"}


def test_macho_stub_and_slot_names_carry_no_linker_underscore():
    """The Mach-O import tables name __stubs and GOT slots alike.

    The arm64e build's __auth_stubs and __auth_got use the same
    SYMBOL_STUBS and dyld-binding tables; the corpus parity test checks
    the arm64e binary itself for the same names as its arm64 twin.
    """
    tables = _macho_import_tables(ARM64_DYLIB)
    assert tables.stubs
    assert tables.slots
    assert all(not name.startswith("_") for name in tables.stubs.values())
    assert all(not name.startswith("_") for name in tables.slots.values())
    assert "strcpy" in tables.stubs.values()


class _MachoTables:
    def __init__(self, stubs: dict[int, str], slots: dict[int, str]):
        self.stubs = stubs
        self.slots = slots


def _macho_import_tables(path: Path) -> _MachoTables:
    import lief

    from blint.lib.call_names import macho_import_slots, macho_stub_names

    parsed = lief.parse(str(path))
    stubs = {addr: imp.name for addr, imp in macho_stub_names(parsed).items()}
    slots = {addr: imp.name for addr, imp in macho_import_slots(parsed).items()}
    return _MachoTables(stubs, slots)


def test_encrypted_macho_slice_is_not_assessed(tmp_path):
    patched = _patch_encryption(ARM64_DYLIB, tmp_path / "encrypted.dylib")
    metadata = parse(str(patched), True)
    assert metadata.get("is_encrypted") is True
    assert metadata.get("disassembly_skipped") == "fairplay_encrypted"
    assert not metadata.get("disassembled_functions")
    report = analyze_binary(str(patched), metadata)
    assert report.findings == ()
    (record,) = report.coverage
    assert record.functions_analysed == 0
    assert record.functions_known > 0
    assert record.not_assessed_counts["encrypted-text"] == record.functions_known
    assert record.not_assessed_counts["not-disassembled"] == 0
    for entry in record.not_assessed:
        assert entry.scope == "function"
        assert entry.reason.value == "encrypted-text"


def test_encrypted_second_slice_of_universal_binary_is_not_assessed(tmp_path):
    clean = ARM64_DYLIB.read_bytes()
    encrypted = _patch_encryption(ARM64_DYLIB, tmp_path / "encrypted.dylib").read_bytes()
    align = 0x1000
    first_offset = align
    second_offset = (first_offset + len(clean) + align - 1) // align * align
    header = struct.pack(">II", 0xCAFEBABE, 2)
    header += struct.pack(">iiIII", 0x0100000C, 0, first_offset, len(clean), 12)
    header += struct.pack(">iiIII", 0x0100000C, 0, second_offset, len(encrypted), 12)
    fat = (
        header
        + b"\0" * (first_offset - len(header))
        + clean
        + b"\0" * (second_offset - first_offset - len(clean))
        + encrypted
    )
    path = tmp_path / "universal-encrypted.dylib"
    path.write_bytes(fat)
    metadata = parse(str(path), True)
    assert metadata.get("is_universal") is True
    block = (metadata.get("slice_disassembly") or {}).get("1") or {}
    assert block.get("disassembly_skipped") == "fairplay_encrypted"
    assert block.get("is_encrypted") is True
    assert not block.get("disassembled_functions")
    assert block.get("functions")
    report = analyze_binary(str(path), metadata)
    assert all(
        finding.binary.slice is None or finding.binary.slice.index == 0
        for finding in report.findings
    )
    assert len(report.coverage) == 2
    second = report.coverage[1]
    assert second.binary.slice is not None and second.binary.slice.index == 1
    assert second.functions_analysed == 0
    assert second.functions_known > 0
    assert second.not_assessed_counts["encrypted-text"] == second.functions_known
    assert second.not_assessed_counts["not-disassembled"] == 0
    assert all(entry.reason.value == "encrypted-text" for entry in second.not_assessed)


def _patch_encryption(source: Path, dest: Path) -> Path:
    """A copy of the fixture whose 24-byte LC_UUID command is an
    LC_ENCRYPTION_INFO_64 with cryptid 1 (the App Store encryption shape)."""
    data = bytearray(source.read_bytes())
    magic, _cputype, _cpusub, _filetype, ncmds, _sizeofcmds = struct.unpack_from("<IiiIII", data, 0)
    assert magic == 0xFEEDFACF
    offset = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmd == 0x1B and cmdsize == 24:  # LC_UUID
            struct.pack_into("<IIIIII", data, offset, 0x2C, 24, 0x1000, 0x4000, 1, 0)
            dest.write_bytes(data)
            return dest
        offset += cmdsize
    raise AssertionError("fixture has no LC_UUID load command to patch")


def _clean_registry(monkeypatch):
    monkeypatch.setattr(registry_module, "_RULES", {})


def test_rule_without_a_format_claim_is_not_assessed_there(monkeypatch, tmp_path):
    _clean_registry(monkeypatch)
    calls = {"count": 0}

    def detector(ctx):
        calls["count"] += 1
        start = ctx.function.start
        step = TraceStep(start, start, "sink", ctx.record["assembly"].split("\n")[0])
        return [
            Finding(
                "BLINT-MS-TOY-001", 121, "Toy finding", "high", "high",
                ctx.binary, ctx.function, start, [step],
            )
        ]

    meta = RuleMetadata("BLINT-MS-TOY-001", (121,), "TOY", "Toy rule", True)
    register_rule(meta, detector, formats={"elf"})
    elf_meta = parse(str(X86_ELF), True)
    assert analyze_binary(str(X86_ELF), elf_meta).findings
    calls["count"] = 0
    pe_meta = parse(str(PE_DLL), True)
    report = analyze_binary(str(PE_DLL), pe_meta)
    assert calls["count"] == 0
    assert report.findings == ()
    (record,) = report.coverage
    assert record.functions_analysed == 0
    assert record.not_assessed_counts["platform-not-claimed"] > 0
    assert record.not_assessed_counts["unknown-architecture"] == 0
    assert sum(record.not_assessed_counts.values()) == record.functions_known


def test_production_rules_claim_the_measured_formats():
    """Every registered production rule names the formats it was measured on."""
    from blint.lib.memsafe.registry import registered_rules

    rules = registered_rules()
    assert rules
    for rule_id, rule in rules.items():
        assert rule.formats == frozenset({"elf", "pe", "macho"}), rule_id
        # Default-on rules add ARM32, measured on the armhf corpus cells;
        # no rule claims RISC-V 64, MIPS64 or i386.
        allowed = {"x86_64", "aarch64", "arm32"} if rule.metadata.default_enabled else {"x86_64", "aarch64"}
        assert rule.architectures and rule.architectures <= allowed, rule_id


def test_driver_irp_input_buffer_appears_in_a_finding_trace():
    metadata = parse(str(DRIVER), True)
    assert metadata["driver_ioctls"]["ioctls"]
    report = analyze_binary(str(DRIVER), metadata, rules="all", min_confidence="low")
    hits = [f for f in report.findings if f.rule_id == "BLINT-MS-PTR-001"]
    assert hits
    for finding in hits:
        roles = [step.role.value for step in finding.trace]
        assert "input" in roles, roles
        input_step = next(step for step in finding.trace if step.role.value == "input")
        assert input_step.address == finding.address
        assert input_step.instruction

@pytest.mark.memsafe_corpus
def test_windows_pe_unwind_recovers_frames_and_findings():
    """The PE .pdata unwind rows drive frame recovery on Windows x86-64.

    The fixture's bad_read_count_too_big and bad_fgets_size_too_big take
    their buffer addresses through a frame pointer set up with
    ``lea rbp, [rsp + N]``; the unwind rows describe the 72-byte frame,
    so the copy-size rules see the buffer bound. bad_memcpy_small_const
    is an inlined 48-byte copy whose vector stores the inlined-copy path
    catches once the frame extent is known.
    """
    import lief

    from blint.lib.memsafe.cfa import read_call_frame_info

    parsed = lief.PE.parse(str(PE_DLL), lief.PE.ParserConfig.all)
    cfi = read_call_frame_info(parsed)
    assert cfi.fdes
    assert all(fde.source == "pe_unwind" for fde in cfi.fdes)
    by_start = {fde.start: fde for fde in cfi.fdes}
    assert by_start[0x180001000].rows[-1].saved == {6: -16}
    assert by_start[0x180001020].rows[-1].saved == {6: -16, 4: -24}
    metadata = parse(str(PE_DLL), True)
    report = analyze_binary(str(PE_DLL), metadata, rules="default", min_confidence="medium")
    hits = {(f.rule_id, f.function.name): f for f in report.findings}
    assert ("BLINT-MS-COPY-001", "sub_1050") in hits
    assert ("BLINT-MS-COPY-002", "sub_1220") in hits
    assert ("BLINT-MS-COPY-002", "sub_1280") in hits


def test_apple_arm64_variadic_output_pointer_is_on_the_stack():
    """Darwin arm64 passes variadic arguments on the stack.

    sscanf's first two arguments (text and format) travel in x0 and x1;
    its output pointer is the third, variadic argument, at [sp]. The
    fixture's bad_sscanf_unchecked passes ``&value`` there and returns
    the value without testing the call, so UNINIT-002 must report it.
    """
    fixture = SUBSET / "bin/apple/macos-arm64/plain-O2/binary__bin12_contracts_and_input.dylib"
    metadata = parse(str(fixture), True)
    report = analyze_binary(str(fixture), metadata, rules=["BLINT-MS-UNINIT-002"], min_confidence="medium")
    hits = [f for f in report.findings if f.rule_id == "BLINT-MS-UNINIT-002"]
    assert [f.function.name for f in hits] == ["_bad_sscanf_unchecked"]


def test_bionic_scudo_allocations_share_the_malloc_family():
    malloc = lookup("malloc", "bionic")
    free = lookup("free", "bionic")
    assert malloc.returns.kind == "allocation" and malloc.returns.family == "malloc"
    assert free.deallocation is not None and free.deallocation.family == "malloc"

def test_objc_selrefs_table_resolves_a_compiled_library():
    import lief

    from blint.lib.memsafe.apis import _objc_selector_entry
    from blint.lib.memsafe.objc import selector_tables

    fixture = SUBSET / "objc/selectors.dylib"
    slots, strings = selector_tables(lief.parse(str(fixture)))
    assert {"alloc", "release", "dealloc", "autorelease", "copy"} <= set(strings.values())
    string_va = next(addr for slot, addr in slots.items() if strings.get(addr) == "alloc")
    call = CallSite(
        address=1,
        name="_objc_msgSend",
        import_name="objc_msgSend",
        argument_addresses=(None, string_va),
    )
    assert _objc_selector_entry(call, strings) == "objc_msgSend$alloc"
    unknown = CallSite(
        address=2,
        name="_objc_msgSend",
        import_name="objc_msgSend",
        argument_addresses=(None, 0xDEADBEEF),
    )
    assert _objc_selector_entry(unknown, strings) is None
    super_call = CallSite(
        address=3,
        name="_objc_msgSendSuper2",
        import_name="objc_msgSendSuper2",
        argument_addresses=(None, string_va),
    )
    assert _objc_selector_entry(super_call, strings) == "objc_msgSend$alloc"

def test_a_branch_past_a_truncated_window_is_not_a_tail_call():
    """A 7703-byte function decoded for the first 4096 bytes has a branch at
    0x135d whose target 0x3162 lies past the window; the caller's function
    span marks the target as the same function, so no call observation is
    recorded at the branch."""
    import lief

    parsed = lief.parse(str(WIDE_BRANCH))
    symbol = next(s for s in parsed.symbols if s.name == "wide_branch")
    assert symbol.size == 7703
    truncated = analyze_function(
        parsed,
        address=symbol.value,
        size=4096,
        arch_target="x86_64-linux-gnu",
        name="wide_branch",
    )
    assert truncated.converged
    assert [(o.address, o.call_target) for o in truncated.observations] == [(0x135D, 0x3162)]
    bounded = analyze_function(
        parsed,
        address=symbol.value,
        size=4096,
        arch_target="x86_64-linux-gnu",
        name="wide_branch",
        function_end=symbol.value + symbol.size,
    )
    # The branch target lies inside the function but past the decoded
    # window, so the graph is incomplete and the function is not assessed.
    assert not bounded.converged
    assert bounded.reason.startswith("truncated decode")
    assert bounded.observations == []


def test_a_named_mid_function_symbol_is_still_a_fragment():
    from types import SimpleNamespace

    from blint.lib.memsafe.detectors.intidx_rules import _is_fragment

    metadata = parse(str(NAMED_MID_SYMBOL), False)
    mid = next(item for item in metadata["symtab_symbols"] if item.get("name") == "mid_symbol")
    start = int(mid["value"], 16)
    context = SimpleNamespace(
        function=SimpleNamespace(start=start),
        metadata=metadata,
        record={},
    )
    assert _is_fragment(context) is True


def test_a_call_through_a_loaded_pointer_does_not_take_a_symbol_name():
    import lief

    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary

    for opt in ("plain-O0", "plain-O2"):
        path = (
            SUBSET
            / "bin/zig/linux-x86_64-gnu"
            / opt
            / "binary__bin16_summary_soundness.so"
        )
        parsed = lief.parse(str(path))
        metadata = parse(str(path), True)
        symbol = next(entry for entry in parsed.symbols if entry.name == "halt_through_hook")
        analysis = analyze_function(
            parsed,
            address=symbol.value,
            size=symbol.size,
            arch_target="x86_64-linux-gnu",
            call_names=call_names_for_binary(metadata, parsed),
            name=symbol.name,
        )
        assert analysis.converged
        assert analysis.observations
        assert all(observation.call_name is None for observation in analysis.observations)

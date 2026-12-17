"""The memory-safe-language gate on compiled bounds checks and C shims.

``review-p21/libpanic_guards.so`` is a Rust cdylib built unoptimised
(``panic_guards.rs``) with a C file (``marker_shim.c``) linked in; its debug
information was removed, so the Rust functions are named by their v0
mangling and the C function only by its ``rust_`` prefix.
``review-p21/bounds_guards.so`` is assembled from ``bounds_guards.s``. The
store addresses below were read from ``llvm-objdump -d`` of each build.

A store in Rust or Go code is held back only when a bounds check of that
store's own index runs on every path to it. A check of another index, a
check on one branch only, an overflow or shift check, or a check whose
register is overwritten before the store leaves the store reported.
"""

from __future__ import annotations

import copy
from functools import cache
from pathlib import Path

import pytest

pytestmark = pytest.mark.needs_disassembler

from blint.lib.binary import parse
from blint.lib.memsafe.runner import analyze_binary

DATA = Path(__file__).resolve().parent / "data" / "memory-safety" / "review-p21"
RUST = DATA / "libpanic_guards.so"
ASM = DATA / "bounds_guards.so"

# (module, function, store instruction address, covered by a bounds check).
# The ``rust_abi`` functions may unwind out of a panic; the ``c_abi`` ones
# end every panic path in ``ud2``.
RUST_STORES = [
    ("rust_abi", "real_check", 0x1533F, True),
    ("rust_abi", "wrong_index_check", 0x15448, False),
    ("rust_abi", "check_on_other_path", 0x1555F, False),
    ("rust_abi", "overflow_check_only", 0x155FF, False),
    ("rust_abi", "no_check", 0x1572B, False),
    ("c_abi", "real_check", 0x14E9F, True),
    ("c_abi", "wrong_index_check", 0x14FC7, False),
    ("c_abi", "check_on_other_path", 0x150F6, False),
    ("c_abi", "overflow_check_only", 0x151A0, False),
    ("c_abi", "no_check", 0x152D0, False),
]
ASM_STORES = [
    ("index_guard", 0x130E, True),
    ("shift_guard", 0x1320, False),
    ("other_length_guard", 0x1332, False),
    ("test_guard", 0x1347, False),
    ("clobbered_guard", 0x1354, False),
]


@cache
def _binary(path: Path):
    import lief

    from blint.lib.debuginfo.reader import read_debug_info
    from blint.lib.memsafe.cfa import read_call_frame_info
    from blint.lib.memsafe.engine import call_names_for_binary

    parsed = lief.parse(str(path))
    metadata = parse(str(path), True)
    return (
        parsed,
        read_debug_info(str(path), lief_obj=parsed),
        read_call_frame_info(parsed),
        call_names_for_binary(metadata, parsed),
    )


def _symbol(parsed, function: str, module: str | None = None):
    """The symbol of a plain name, or of a Rust v0 name ending in module::function."""
    if module is None:
        return next(s for s in parsed.symbols if s.name == function)
    suffix = f"{len(module)}{module}{len(function)}{function}"
    return next(s for s in parsed.symbols if s.name.startswith("_R") and s.name.endswith(suffix))


def _analysis(path: Path, function: str, module: str | None = None):
    from blint.lib.memsafe.engine import analyze_function

    parsed, debug, cfi, call_names = _binary(path)
    symbol = _symbol(parsed, function, module)
    analysis = analyze_function(
        parsed,
        address=symbol.value,
        size=symbol.size,
        arch_target="x86_64-linux-gnu",
        call_names=call_names,
        name=function,
        debug_info=debug,
        cfi=cfi,
    )
    assert analysis.fixed_point is not None
    return analysis, call_names


def _covered(path: Path, function: str, store: int, module: str | None = None) -> bool:
    from blint.lib.memsafe.safe_language import dominates_panic_check, panic_functions_of

    analysis, call_names = _analysis(path, function, module)
    assert store in analysis.fixed_point.index_of
    return dominates_panic_check(store, analysis, panic_functions_of(analysis, call_names, {}))


@pytest.mark.parametrize(("module", "function", "store", "covered"), RUST_STORES)
def test_rust_bounds_check_covers_only_its_own_index(module, function, store, covered):
    assert _covered(RUST, function, store, module) is covered


@pytest.mark.parametrize(("function", "store", "covered"), ASM_STORES)
def test_go_named_panics_and_compared_registers(function, store, covered):
    assert _covered(ASM, function, store) is covered


def test_panics_reached_through_the_got_are_named():
    """The unoptimised cdylib calls its own panic functions through GOT
    slots; the slot's relocation names them, so the overflow and alignment
    panics count as other panics and the bounds panic as a bounds sink."""
    from blint.lib.memsafe.safe_language import panic_functions_of

    analysis, call_names = _analysis(RUST, "overflow_check_only", "c_abi")
    sinks = panic_functions_of(analysis, call_names, {})
    # ``callq *%rax`` at 0x15153 calls panic_const_add_overflow through the
    # register its GOT slot (0x53328) was loaded into; the GOT calls at
    # 0x15157, 0x15192 and 0x151ae reach panic_cannot_unwind,
    # panic_misaligned_pointer_dereference and
    # panic_null_pointer_dereference. None of them is a bounds check.
    others = {0x15153, 0x15157, 0x15192, 0x151AE}
    assert others <= sinks.other
    assert not (others & set(sinks))


@cache
def _report():
    metadata = copy.deepcopy(parse(str(RUST), True))
    metadata["disassembled_functions"] = {
        key: record
        for key, record in metadata.get("disassembled_functions", {}).items()
        if "panic_guards::" in str(record.get("name") or "") or record.get("name") == "rust_shim_local"
    }
    return analyze_binary(str(RUST), metadata, rules="all", min_confidence="low")


def test_c_shim_named_like_a_rust_runtime_function_is_reported():
    """``rust_shim_local`` is C returning a local's address; a name prefix
    is not evidence that the code is Rust, so its finding is reported."""
    report = _report()
    assert [
        (f.rule_id, f.address) for f in report.findings if f.function.name == "rust_shim_local"
    ] == [("BLINT-MS-STACK-002", 0x15764)]
    assert not [s for s in report.suppressed if s.function_name == "rust_shim_local"]


def test_gate_keeps_unchecked_stores_and_holds_back_the_checked_one():
    """The C-ABI stores the detector reports stay reported unless a bounds
    check of their own index covers them; the two safe-indexing stores are
    held back with the reason recorded."""
    report = _report()
    kept = {(f.rule_id, f.address) for f in report.findings}
    held = {(s.rule_id, s.address) for s in report.suppressed}
    for store in (0x14FC7, 0x150F6, 0x151A0, 0x152D0, 0x1572B):
        assert ("BLINT-MS-IDX-004", store) in kept
    for store in (0x14E9F, 0x1533F):
        assert ("BLINT-MS-IDX-004", store) in held
        assert ("BLINT-MS-IDX-004", store) not in kept


SWIFT = DATA / "liberr.dylib"


def test_swift_error_register_is_not_preserved_across_a_throwing_call():
    """``err.caller`` zeroes x21 before ``bl mayThrow`` (0x880) and branches
    on it with ``cbz x21`` at 0x884 (``xcrun swiftc -O -emit-library``,
    Swift 6.4.4). The callee leaves the thrown error in x21, so the value
    at the branch is whatever the call returned, not the zero written
    before it."""
    import lief

    from blint.lib import languages
    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary
    from blint.lib.memsafe.replay import state_before
    from blint.lib.memsafe.summaries import language_convention_override

    parsed = lief.parse(str(SWIFT))
    metadata = parse(str(SWIFT), True)
    symbol = next(s for s in parsed.symbols if s.name == "_$s3err6calleryS2i_Spys5UInt8VGtF")
    attribution = languages.attribute_functions(metadata, parsed_obj=parsed)
    language_map = {address: record.language for address, record in attribution.by_address.items()}
    assert language_map.get(symbol.value) == languages.SWIFT
    convention = language_convention_override(language_map, symbol.value, symbol.name, "aarch64-apple-darwin")
    assert convention == "swift-arm64"
    analysis = analyze_function(
        parsed,
        address=symbol.value,
        size=0x8B0 - 0x860,
        arch_target="aarch64-apple-darwin",
        call_names=call_names_for_binary(metadata, parsed),
        name=symbol.name,
        convention_override=convention,
    )
    state = state_before(analysis.fixed_point, 0x884)
    assert state is not None
    assert state.registers["x21"].as_constant() is None


def test_go_and_swift_register_tables_follow_their_abi_documents():
    """Go's internal ABI: nine integer result registers on amd64 (RAX, RBX,
    RCX, RDI, RSI, R8-R11) and RBP preserved as the frame pointer. Swift:
    four integer results (rax, rdx, rcx, r8 / x0-x3) and the error register
    (r12 / x21) not preserved by a call."""
    from blint.lib.abi import BY_NAME

    go = BY_NAME["go-abiinternal-amd64"]
    assert go.integer_return_registers == ("rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11")
    assert "rbp" in go.callee_saved and "rbp" not in go.caller_saved
    swift = BY_NAME["swift-x86_64"]
    assert swift.integer_return_registers == ("rax", "rdx", "rcx", "r8")
    assert "r12" in swift.caller_saved and "r12" not in swift.callee_saved
    assert {"r13", "r14"} <= swift.callee_saved
    swift64 = BY_NAME["swift-arm64"]
    assert swift64.integer_return_registers == ("x0", "x1", "x2", "x3")
    assert "x21" in swift64.caller_saved and "x21" not in swift64.callee_saved
    assert {"x20", "x22"} <= swift64.callee_saved


GO = Path(__file__).resolve().parent / "data" / "memory-safety" / "bin" / "go" / "linux-amd64" / "default" / "gofixtures"


@pytest.mark.parametrize(
    ("function", "store", "covered"),
    [
        # runtime.printint: ``callq RuntimeFormatBase10`` returns the index in
        # rax, ``leaq -0x1(%rax), %rcx; cmpq $0x14, %rcx; jae`` reaches
        # runtime.panicBounds at 0x1118a97, then ``movb $0x2d,
        # 0x23(%rsp,%rax)`` at 0x1118a5b stores through the checked index.
        ("runtime.printint", 0x1118A5B, True),
        # runtime.moveSliceNoCapNoScan: the SizeToSizeClass128 read at
        # 0x112e129 follows only ``cmpq $0x3f8, %rcx; ja`` to a non-panic
        # block; the compiler proved the index in range and emitted no check.
        ("runtime.moveSliceNoCapNoScan", 0x112E129, False),
        # internal/strconv.formatBase10: the digit-table read at 0x10dd681
        # comes before the ``cmpq %r9, %rcx; jbe`` check at 0x10dd68b, which
        # guards the later stores, not this read.
        ("internal/strconv.formatBase10", 0x10DD681, False),
    ],
)
def test_go_bounds_check_on_a_call_result(function, store, covered):
    """A call writes its return register, so a check of the returned
    index and the store through it share the call as their source."""
    assert _covered(GO, function, store) is covered


CROSSING = DATA / "libcrossing.dylib"


@cache
def _macho_attribution():
    import lief

    from blint.lib import languages

    parsed = lief.parse(str(CROSSING))
    return languages.attribute_functions(parse(str(CROSSING), True), parsed_obj=parsed)


def test_macho_strcpy_from_rust_is_a_crossing():
    """``crossing::copy_name`` (``crossing.rs``) calls ``_strcpy`` from
    libSystem with ``bl`` at 0x4d0; the finding there carries the crossing
    step and the call site is recorded from Rust into C."""
    report = analyze_binary(str(CROSSING), parse(str(CROSSING), True), rules="all", min_confidence="low")
    at_call = [f for f in report.findings if f.address == 0x4D0]
    assert at_call
    assert all(f.function.name == "crossing::copy_name" for f in at_call)
    assert all(any(step.role.value == "crossing" for step in f.trace) for f in at_call)


def test_macho_callee_names_are_read_without_the_format_underscore():
    """Mach-O prefixes every C-level name with ``_``, so an imported
    ``__ZN...17h<hash>E`` is a Rust legacy name and ``__ZNSt3__1...`` an
    Itanium C++ one. Read without removing the prefix, the Rust name's
    ``17h<hash>E`` tail was not seen and the callee was taken for C++,
    which made a Rust-to-Rust call a crossing."""
    from blint.lib.languages import CPP, RUST
    from blint.lib.memsafe.safe_language import _callee_language

    attribution = _macho_attribution()
    rust = "__ZN4core3ptr13drop_in_place17h0123456789abcdefE"
    cpp = "__ZNSt3__16vectorIiE9push_backEv"
    imported = {rust.lstrip("_"), cpp.lstrip("_"), "strcpy"}
    assert _callee_language(0, rust, attribution, imported) == RUST
    assert _callee_language(0, cpp, attribution, imported) == CPP
    assert _callee_language(0, "_strcpy", attribution, imported) == "C"


TAIL_FREE = [
    # (fixture, double-free tail jump): ``review-p21/tail_free.c``; the
    # addresses are the final ``jmpq *%rax`` and ``br x1`` of bad_tail_df
    # in ``llvm-objdump -d`` of each build.
    ("tail_free_x86_64.so", 0x142C),
    ("tail_free_aarch64.so", 0x1043C),
]


@pytest.mark.parametrize(("fixture", "jump"), TAIL_FREE)
def test_double_free_through_a_register_tail_jump(fixture, jump):
    """The second free leaves through a register that holds free's GOT
    slot; that jump is a call to free followed by a return, so it is the
    second free of the same pointer. good_tail_free frees two blocks and
    stays silent."""
    path = DATA / fixture
    metadata = copy.deepcopy(parse(str(path), True))
    metadata["disassembled_functions"] = {
        key: record
        for key, record in metadata.get("disassembled_functions", {}).items()
        if record.get("name") in ("bad_tail_df", "good_tail_free")
    }
    report = analyze_binary(str(path), metadata, rules="all", min_confidence="low")
    heap = [(f.rule_id, f.address, f.function.name) for f in report.findings if f.rule_id.startswith("BLINT-MS-HEAP")]
    assert heap == [("BLINT-MS-HEAP-002", jump, "bad_tail_df")]


def _engine_crossings(path: Path) -> dict[int, tuple[str, str]]:
    from blint.lib.memsafe import runner

    metadata = parse(str(path), True)
    ref = runner.binary_refs(str(path), metadata)[0]
    engine = runner._run_engine_pass(str(path), ref, metadata, runner._disassembled(metadata, ref.architecture), None)
    assert engine.error is None
    return {address: (cross.callee, cross.callee_language) for address, cross in engine.crossings.sites.items()}


def test_swift_calls_into_swift_are_not_crossings():
    """``liberr.dylib`` calls only into libswiftCore: the protocol
    witnesses reach ``$ss5ErrorPsE5_codeSivg`` and its siblings (Swift
    manglings the import's linkage name keeps), and ``err.mayThrow``
    calls the runtime's ``swift_allocError`` and ``swift_willThrow``. None
    of them is the program reaching into C."""
    assert _engine_crossings(SWIFT) == {}


def test_swift_finding_trace_crosses_only_into_c():
    """``librel.dylib`` (``rel.swift``): ``copyName`` tail-calls
    ``_strcpy`` with ``b`` at 0xa38, a crossing into C that the API-002
    finding's trace names; ``doubleRelease`` calls ``_swift_release``
    at 0xa1c and 0xa34 and ``rel.touch`` at 0xa24, all Swift. The type
    metadata accessor ``rel.Box`` calls libobjc's ``_objc_opt_self`` at
    0xa4c, which is C."""
    path = DATA / "librel.dylib"
    assert _engine_crossings(path) == {0xA38: ("_strcpy", "C"), 0xA4C: ("_objc_opt_self", "C")}
    report = analyze_binary(str(path), parse(str(path), True), rules="all", min_confidence="low")
    at_strcpy = [f for f in report.findings if f.address == 0xA38]
    assert at_strcpy
    for finding in at_strcpy:
        steps = [step for step in finding.trace if step.role.value == "crossing"]
        assert [(step.address, step.callee) for step in steps] == [(0xA38, "_strcpy")]
    for finding in report.findings:
        for step in finding.trace:
            if step.role.value == "crossing":
                assert step.callee == "_strcpy"

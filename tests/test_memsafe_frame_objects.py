"""Frame objects, their extents and bounds, on compiled and assembled code.

``tests/data/memory-safety-frames`` holds small zig cc builds of the
sources under ``src/`` for x86-64 and AArch64 at -O0 and -O2, each with
DWARF (``build.sh`` has the commands). Every case here reads a fact the
layout recovery states about a real function and checks it against
what the source and the DWARF say: an extent is never smaller or larger
than the object, a bound never smaller than it, a call given an
address inside an object may reach all of it, and each of two static
functions with one name sees only its own locals.

The driver cases assemble a small function with the real assembler and
run the analysis over the decoded instructions.
"""

from types import SimpleNamespace

import lief
import pytest

from blint.lib.abi import SYSV_X86_64
from blint.lib.binary import parse
from blint.lib.cfg import build_function_cfg
from blint.lib.debuginfo.reader import read_debug_info
from blint.lib.disassembler import Nyxstone
from blint.lib.memsafe.cfa import CallFrameInfo, read_call_frame_info
from blint.lib.memsafe.detectors import intidx_rules
from blint.lib.memsafe.domain import ValueKind, constant
from blint.lib.memsafe.driver import analyze_cfg
from blint.lib.memsafe.engine import analyze_function, call_names_for_binary
from blint.lib.memsafe.frames import (
    _call_effects,
    data_object_bound,
    data_object_extent,
    data_objects,
    recover_frame_layout,
    track_prologue,
)
from blint.lib.memsafe.isa import decode_function_bytes
from blint.lib.memsafe.isa.structured import decode_binary_function
from blint.lib.memsafe.runner import analyze_binary
from blint.lib.memsafe.state import AbstractState, Pointer, Region, RegionKind
from blint.lib.memsafe.transfer import TransferContext
from tests.memsafe_frame_truth import DwarfFile, frame_locals, short_bounds

pytestmark = pytest.mark.needs_disassembler

FIXTURE_DIR = "tests/data/memory-safety-frames/bin"
BUILDS = ["x86_64-linux-gnu-O0", "x86_64-linux-gnu-O2", "aarch64-linux-gnu-O0", "aarch64-linux-gnu-O2"]
FIRST_ARGUMENT = {"x86_64": "rdi", "aarch64": "x0"}
ENTRY = 0x1000

_LOADED: dict[str, tuple] = {}


def load(build, name):
    path = f"{FIXTURE_DIR}/{build}/{name}.so"
    if path not in _LOADED:
        parsed = lief.parse(path)
        assert parsed is not None
        _LOADED[path] = (
            parsed,
            call_names_for_binary(parse(path, True), parsed),
            read_debug_info(path, lief_obj=parsed),
        )
    return _LOADED[path]


def functions(parsed, name):
    """Every distinct sized function symbol called ``name``."""
    seen = {}
    for symbol in parsed.symbols:
        if symbol.name == name and symbol.size > 0:
            seen[symbol.value] = symbol.size
    return sorted(seen.items())


def analyse(build, library, function):
    parsed, names, debug_info = load(build, library)
    target = build.rsplit("-", 1)[0]
    results = []
    for address, size in functions(parsed, function):
        results.append(
            analyze_function(
                parsed,
                address=address,
                size=size,
                arch_target=target,
                call_names=names,
                name=function,
                debug_info=debug_info,
            )
        )
    assert results, f"{function} not in {build}/{library}.so"
    return results


CASES = [
    ("escape", ("mid_array", "field_addr", "end_ptr")),
    ("halfread", ("half_read", "half_read_use")),
    ("libcall", ("bad_memcpy_pad", "bad_memcpy_pad24", "bad_fgets_pad")),
    ("samename", ("helper",)),
    ("inline", ("outer",)),
    ("endptr", ("end_ptr2",)),
    ("escsaved", ("esc",)),
]


@pytest.mark.parametrize("build", BUILDS)
@pytest.mark.parametrize("library, names", CASES, ids=[c[0] for c in CASES])
def test_extents_match_the_debug_information_and_bounds_are_never_smaller(build, library, names):
    # The locals come from the DWARF itself, not from the layout's own
    # list: an inlined callee's buffer the recovery failed to type
    # would be missing from both sides of a comparison with that list.
    # The alloca fixture keeps no frame locals at -O2 and is left to
    # the sweep over every function in the frame fixture test.
    parsed, _names, _debug = load(build, library)
    path = f"{FIXTURE_DIR}/{build}/{library}.so"
    dwarf_file = DwarfFile(path)
    cfi = read_call_frame_info(parsed)
    arch = build.split("-")[0]
    target = build.rsplit("-", 1)[0]
    placed = 0
    for function in names:
        for (address, size), result in zip(
            functions(parsed, function), analyse(build, library, function)
        ):
            instructions = decode_binary_function(
                parsed, address=address, size=size, arch_target=target
            )
            located = frame_locals(dwarf_file, address, arch, cfi, instructions)
            placed += len(located)
            frame = result.frame
            assert short_bounds(frame, located) == [], function
            for obj in frame.objects:
                if obj.extent is not None:
                    # An extent stands only where the accesses split the
                    # frame at exactly a local the debug information
                    # places there.
                    assert (obj.start, obj.extent) in {(o, n) for o, n, _name in located}, (
                        function,
                        obj,
                    )
    assert placed, library


@pytest.mark.parametrize("build", BUILDS)
def test_a_buffer_read_by_a_shorter_length_is_bounded_by_its_whole_size(build):
    # read(fd, buf, 16) on a 32-byte buffer: the bound from the buffer's
    # start covers all 32 bytes.
    for function in ("half_read", "half_read_use"):
        for result in analyse(build, "halfread", function):
            buf = next(o for o in result.frame.objects if o.name == "buf")
            bound, _source = result.frame.bound_for(buf.start)
            assert bound is not None and bound >= 32


INTERIOR_CASES = [
    ("escape", "mid_array"),
    ("escape", "field_addr"),
    ("escape", "end_ptr"),
    ("endptr", "end_ptr2"),
]


@pytest.mark.parametrize("build", BUILDS)
@pytest.mark.parametrize("library, function", INTERIOR_CASES, ids=[c[1] for c in INTERIOR_CASES])
def test_a_callee_given_an_interior_address_may_change_the_whole_object(build, library, function):
    # g(&a[4]), gs(&s.b) and g(a + 4) may write a[0], s.a and a[3], so
    # the value passed on to use() afterwards is not the constant the
    # function stored before the call. In end_ptr2 the end pointer of
    # b is also the start of a, whose extent the frame verifies; the
    # callee may still write b[0] through it.
    register = FIRST_ARGUMENT[build.split("-")[0]]
    for result in analyse(build, library, function):
        if function == "end_ptr2":
            verified = {(o.name, o.extent) for o in result.frame.objects if o.extent is not None}
            assert verified == {("a", 16), ("b", 16)}
        uses = [o for o in result.observations if o.call_name == "use"]
        assert uses
        for observation in uses:
            assert observation.state.read_register(register).kind is ValueKind.UNKNOWN


@pytest.mark.parametrize("build", ["x86_64-linux-gnu-O2", "aarch64-linux-gnu-O2"])
def test_an_inlined_local_sharing_a_slot_refuses_the_smaller_extent(build):
    # At -O2 the inlined callee's char big[32] takes the slot of the
    # outer block's char small[16]. The debug information describes
    # big through its abstract origin; its 32 bytes refuse small's 16
    # as the object's extent, and a callee given the address may reach
    # all 32.
    (result,) = analyse(build, "inline", "outer")
    frame = result.frame
    small = next(o for o in frame.dwarf_locals if o[2] == "small")
    big = next(o for o in frame.dwarf_locals if o[2] == "big")
    assert small[0] == big[0] and (small[1], big[1]) == (16, 32)
    obj = frame.object_at_offset(small[0])
    assert obj is not None and obj.extent is None
    low, high = AbstractState(frame=frame)._object_range(small[0])
    assert high is None or high - small[0] >= 32


@pytest.mark.parametrize("build", BUILDS)
def test_an_escaped_address_reaches_at_least_what_the_spill_rule_allows(build):
    # Without debug information no extent is verified, and the range a
    # callee may reach from each object start holds at least the range
    # the spill-slot rule gives without any frame layout, even where a
    # saved register sits between the object and the entry stack
    # pointer (rbx in esc at -O2).
    parsed, names, _debug = load(build, "escsaved")
    target = build.rsplit("-", 1)[0]
    ((address, size),) = functions(parsed, "esc")
    result = analyze_function(
        parsed, address=address, size=size, arch_target=target, call_names=names, name="esc"
    )
    frame = result.frame
    assert frame.objects and all(o.extent is None for o in frame.objects)
    for obj in frame.objects:
        low, high = AbstractState(frame=frame)._object_range(obj.start)
        floor_low, floor_high = AbstractState()._object_range(obj.start)
        assert low is None or (floor_low is not None and low <= floor_low), obj
        assert high is None or (floor_high is not None and high >= floor_high), obj


@pytest.mark.parametrize("build", BUILDS)
def test_thread_local_objects_shadow_no_data_object(build):
    # .tbss names the addresses .data.rel.ro also holds, and tbuf's
    # symbol value is an offset into the TLS block. Neither may size
    # ptrs, the 128-byte table at the start of .data.rel.ro.
    parsed, _names, _debug = load(build, "tls")
    symbols = {s.name: s for s in parsed.symbols if s.size > 0}
    ptrs = symbols["ptrs"].value
    assert symbols["ptrs"].size == 128
    assert data_object_extent(parsed, ptrs) == (128, "symbol")
    assert data_objects(parsed)[ptrs] == (128, "symbol")
    assert data_object_bound(parsed, ptrs + 32) == (96, "enclosing-symbol")
    tbuf = symbols["tbuf"].value
    assert data_object_extent(parsed, tbuf)[0] is None or data_object_extent(parsed, tbuf) != (
        16,
        "symbol",
    )


@pytest.mark.parametrize("build", BUILDS)
def test_static_functions_with_one_name_keep_their_own_locals(build):
    # samename.so links two units that each define a static helper.
    # The debug information is picked by the function's address, so
    # each helper's frame names only its own locals.
    results = analyse(build, "samename", "helper")
    assert len(results) == 2
    names = sorted(sorted(name for _start, _size, name, _line in r.frame.dwarf_locals) for r in results)
    assert names == [["big"], ["small", "tag"]]


@pytest.mark.parametrize("build", BUILDS)
def test_dynamic_allocations_name_their_size_register(build):
    sites = {}
    for function in ("vla", "alloca_const", "alloca_loop"):
        (result,) = analyse(build, "alloca", function)
        sites[function] = [(s.size_register is not None) for s in result.frame.alloca_sites]
        assert result.converged
        # An allocation whose size changes on every turn of the loop has
        # no settled extent: at most the range its rounding mask leaves.
        if function == "alloca_loop":
            assert all(v.as_constant() is None for v in result.frame.alloca_extents.values())
    assert sites["vla"] == [True]
    assert sites["alloca_loop"] == [True]
    # alloca(40) is a constant adjustment of the frame, not a dynamic site.
    assert sites["alloca_const"] == []


@pytest.mark.parametrize("build", BUILDS)
def test_data_object_extent_takes_the_largest_symbol_at_an_address(build):
    # big is 64 bytes and head an alias naming its first 4.
    parsed, _names, _debug = load(build, "dataalias")
    symbols = {s.name: s for s in parsed.symbols if s.size > 0}
    big = symbols["big"].value
    assert symbols["head"].value == big
    assert data_object_extent(parsed, big) == (64, "symbol")
    assert data_object_extent(parsed, big + 4) == (None, "interior")
    assert data_object_bound(parsed, big + 4) == (60, "enclosing-symbol")


@pytest.mark.parametrize("build", BUILDS)
def test_a_stripped_object_is_bounded_by_its_section_end(build):
    # tail_obj is a static 24-byte array placed last in .data; the
    # stripped copy has no symbol for it, and the bound that stands is
    # the distance to the end of the section.
    parsed, _names, _debug = load(build, "dataalias")
    tail = next(s for s in parsed.symbols if s.name == "tail_obj")
    stripped = lief.parse(f"{FIXTURE_DIR}/{build}/dataalias-stripped.so")
    assert not any(s.name == "tail_obj" for s in stripped.symbols)
    assert data_object_extent(stripped, tail.value) == (None, "no-symbol")
    assert data_object_bound(stripped, tail.value) == (24, "section-end")


def _x86_analysis(assembly, names):
    raw = Nyxstone("x86_64-linux-gnu").assemble(assembly, address=ENTRY)
    instructions = decode_function_bytes(bytes(raw), address=ENTRY, arch_target="x86_64-linux-gnu")
    calls = [ins.target for ins in instructions if ins.kind.name == "CALL"]
    end = min(calls)
    instructions = [ins for ins in instructions if ins.address < end]
    layout = recover_frame_layout(
        None, instructions, arch="x86_64", convention=SYSV_X86_64, ranges=[(ENTRY, end)], cfi=CallFrameInfo([], [])
    )
    ctx = TransferContext(arch="x86_64", convention=SYSV_X86_64, frame=layout)
    targets = dict(zip(sorted(set(calls)), names))
    return layout, analyze_cfg(instructions, build_function_cfg(instructions, ENTRY), ctx, targets)


def test_driver_settles_a_constant_allocation_extent():
    layout, analysis = _x86_analysis(
        "push rbp\nmov rbp, rsp\nmov ebx, 32\nsub rsp, rbx\nmov rdi, rsp\ncall c\nmov rsp, rbp\npop rbp\nret\nc: ret",
        ["c"],
    )
    assert analysis.converged
    (site,) = layout.alloca_sites
    assert site.size_register == "rbx"
    assert layout.alloca_extents[site.address].as_constant() == 32


def test_driver_leaves_a_loop_varying_allocation_without_an_extent():
    # The first turn allocates 16 bytes, later turns more; the size
    # read from the settled state is not one constant, and the first
    # turn's 16 must not stand for all of them.
    layout, analysis = _x86_analysis(
        "push rbp\nmov rbp, rsp\npush rbx\npush r12\nmov r12, rdi\nmov ebx, 16\nL:\nsub rsp, rbx\n"
        "mov rdi, rsp\ncall c\nimul rbx, r12\ndec r12\njnz L\nlea rsp, [rbp-16]\npop r12\npop rbx\n"
        "pop rbp\nret\nc: ret",
        ["c"],
    )
    assert analysis.converged
    assert [s.size_register for s in layout.alloca_sites] == ["rbx"]
    assert layout.alloca_extents == {}


def test_driver_call_given_an_interior_address_invalidates_the_object():
    # g(&a[4]) with a at rbp-0x20: the store of 5 to a[0] does not
    # survive the call, so use() is passed an unknown value.
    _layout, analysis = _x86_analysis(
        "push rbp\nmov rbp, rsp\nsub rsp, 0x30\nmov dword ptr [rbp-0x20], 5\n"
        "mov dword ptr [rbp-0x10], 1\nlea rdi, [rbp-0x10]\ncall g\nmov edi, dword ptr [rbp-0x20]\n"
        "call use\nadd rsp, 0x30\npop rbp\nret\ng: ret\nuse: ret",
        ["g", "use"],
    )
    (use,) = [o for o in analysis.observations if o.call_name == "use"]
    assert use.state.read_register("rdi").kind is ValueKind.UNKNOWN


def _layout(arch_target, assembly, arch, convention, *, debug_info=None, cfi=None, mode=None):
    raw = Nyxstone(arch_target).assemble(assembly, address=ENTRY)
    instructions = decode_function_bytes(bytes(raw), address=ENTRY, arch_target=arch_target, mode=mode)
    return recover_frame_layout(
        None,
        instructions,
        arch=arch,
        convention=convention,
        ranges=[(ENTRY, ENTRY + len(raw))],
        debug_info=debug_info,
        cfi=cfi if cfi is not None else CallFrameInfo([], []),
    )


def _debug_info(frame_base, locals_):
    from blint.lib.debuginfo.model import (
        DebugInfo,
        FrameLocation,
        LocalVariable,
        Subprogram,
        TypeInfo,
    )

    scope = [(ENTRY, ENTRY + 0x400)]
    return DebugInfo(
        path="probe",
        functions=[Subprogram(name="f", linkage_name=None, ranges=scope, frame_base=frame_base)],
        variables=[
            LocalVariable(
                name=name,
                kind="variable",
                frame=FrameLocation(kind="fbreg", offset=offset),
                type=TypeInfo(kind="array", byte_size=size),
                function="f",
                function_ranges=scope,
            )
            for name, offset, size in locals_
        ],
    )


RBP_FRAME = (
    "push rbp\nmov rbp, rsp\nsub rsp, 0x40\nlea rdi, [rbp-0x28]\ncall f\nlea rdi, [rbp-0x18]\ncall f\n"
    "lea rdi, [rbp-0x8]\ncall f\nleave\nret\nf:\nret"
)


def test_a_base_inside_a_larger_local_gets_no_extent():
    from blint.lib.debuginfo.model import FrameLocation

    rbp = FrameLocation(kind="register", register=6)
    # b alone: the access partition at rbp-0x18 is 16 bytes and b is
    # 16 bytes there, so the extent stands.
    alone = _layout(
        "x86_64-linux-gnu", RBP_FRAME, "x86_64", SYSV_X86_64, debug_info=_debug_info(rbp, [("b", -24, 16)])
    )
    assert [(o.start, o.extent, o.name) for o in alone.objects if o.start == -32] == [(-32, 16, "b")]
    # a is 32 bytes from rbp-0x28 and holds rbp-0x18; the same bytes
    # cannot be both, so neither size is trusted.
    both = _layout(
        "x86_64-linux-gnu",
        RBP_FRAME,
        "x86_64",
        SYSV_X86_64,
        debug_info=_debug_info(rbp, [("a", -40, 32), ("b", -24, 16)]),
    )
    assert [(o.start, o.extent) for o in both.objects] == [(-16, None), (-32, None), (-48, None)]


RSP_FRAME = (
    "push rbx\nsub rsp, 0x20\nlea rdi, [rsp+8]\ncall f\n{middle}lea rdi, [rsp+{second}]\ncall f\n"
    "{after}add rsp, 0x20\npop rbx\nret\nf:\nret"
)


def test_a_stack_pointer_frame_base_resolves_only_when_every_use_agrees():
    from blint.lib.debuginfo.model import FrameLocation

    rsp = FrameLocation(kind="register", register=7)
    info = _debug_info(rsp, [("buf", 8, 16)])
    steady = _layout(
        "x86_64-linux-gnu",
        RSP_FRAME.format(middle="", second=8, after=""),
        "x86_64",
        SYSV_X86_64,
        debug_info=info,
    )
    assert steady.dwarf_locals == [(-32, 16, "buf", None)]
    # A push between the two uses moves the stack pointer; the frame
    # base reads differently at the two, and the local is not placed.
    moved = _layout(
        "x86_64-linux-gnu",
        RSP_FRAME.format(middle="push rax\n", second=16, after="pop rax\n"),
        "x86_64",
        SYSV_X86_64,
        debug_info=info,
    )
    assert moved.dwarf_locals == []


def test_frame_sources_that_disagree_give_no_bound_or_extent():
    from blint.lib.abi import AAPCS32_BASE
    from blint.lib.memsafe.cfa import ExidxFacts

    assembly = "push {r4, lr}\nsub sp, sp, #16\nadd r0, sp, #4\nbl ext\nadd sp, sp, #16\npop {r4, pc}\next:\nmov pc, lr"
    agreeing = _layout(
        "arm-linux-gnueabihf",
        assembly,
        "arm32",
        AAPCS32_BASE,
        mode="arm",
        cfi=CallFrameInfo([], [ExidxFacts(start=ENTRY, saved={14: -4, 4: -8}, frame_bytes=24)]),
    )
    assert agreeing.cfa_agrees is True
    assert [(o.start, o.bound) for o in agreeing.objects] == [(-20, 12)]
    # .ARM.exidx places r4 one slot lower than the prologue pushed it.
    disagreeing = _layout(
        "arm-linux-gnueabihf",
        assembly,
        "arm32",
        AAPCS32_BASE,
        mode="arm",
        cfi=CallFrameInfo([], [ExidxFacts(start=ENTRY, saved={14: -4, 4: -12}, frame_bytes=24)]),
    )
    assert disagreeing.cfa_agrees is False
    assert [(o.start, o.extent, o.bound) for o in disagreeing.objects] == [(-20, None, None)]


def _i386_function(opt, name):
    path = f"{FIXTURE_DIR}/i386-linux-gnu-{opt}/sret.so"
    parsed = lief.parse(path)
    symbol = next(s for s in parsed.symbols if s.name == name and s.size > 0)
    instructions = decode_binary_function(
        parsed, address=symbol.value, size=symbol.size, arch_target="i386-linux-gnu"
    )
    return parsed, symbol, instructions, read_call_frame_info(parsed)


@pytest.mark.parametrize(
    ("opt", "name"), [("O2", "sret"), ("O2", "sret_here"), ("O0", "sret_here")]
)
def test_a_structure_returning_callee_pop_never_drifts_the_stack_offset(opt, name):
    # mk and mk_here return a struct in memory and pop the hidden
    # pointer (ret $4). Wherever the tracker knows the stack offset and
    # the unwind row counts the CFA from esp, the two must give the
    # same offset, apart from the return address of a call whose pop
    # the tracker read from the callee: the producer may leave that one
    # row behind until the next instruction compensates.
    from blint.lib.abi import I386_CDECL

    parsed, symbol, instructions, cfi = _i386_function(opt, name)
    effects = _call_effects(parsed, instructions, "i386", cfi)
    facts = track_prologue(instructions, "i386", I386_CDECL, None, effects)
    fde = cfi.fde_covering(symbol.value)
    compared = 0
    for ins in instructions:
        delta = facts.sp_deltas.get(ins.address)
        row = cfi.row_at(fde, ins.address)
        if (
            delta is None
            or row is None
            or row.cfa.register != 4
            or ins.address in facts.popped_returns
        ):
            continue
        compared += 1
        assert delta == 4 - row.cfa.offset, hex(ins.address)
    assert compared >= 8
    if name == "sret_here":
        # The callee is in the binary: its pop is read, and the offset
        # stays known past every call.
        assert {
            effects[ins.address].callee_pop
            for ins in instructions
            if ins.target
            == min(
                ins.target
                for ins in instructions
                if ins.kind.name == "CALL" and ins.target and ins.target < symbol.value
            )
        } == {4}
        assert facts.sp_deltas[instructions[-1].address] == 0


def test_an_unresolved_callee_pop_shows_as_a_disagreement():
    # At -O0 the producer compensates for mk's pop with `sub esp, 4`
    # and leaves the unwind row unchanged across the call. The tracker
    # cannot read mk's pop, the row at the return address confirms the
    # old offset, and the following `sub` leaves the two sources apart:
    # the frame is not verified and gives no bound.
    parsed, symbol, instructions, cfi = _i386_function("O0", "sret")
    from blint.lib.abi import I386_CDECL

    layout = recover_frame_layout(
        parsed,
        instructions,
        arch="i386",
        convention=I386_CDECL,
        ranges=[(symbol.value, symbol.value + symbol.size)],
        cfi=cfi,
    )
    assert layout.cfa_agrees is False
    assert all(o.bound is None and o.extent is None for o in layout.objects)


def test_a_save_on_one_path_after_a_call_on_another_is_still_a_save():
    # cbp calls g on its early path, laid out before the other path's
    # pushes of rbx and r12. The save phase closes per path, so both
    # pushes are saves, and the unwind tables agree on them, with r12
    # named by its own DWARF register number.
    path = f"{FIXTURE_DIR}/x86_64-linux-gnu-O2/shrinkwrap.so"
    parsed = lief.parse(path)
    symbol = next(s for s in parsed.symbols if s.name == "cbp")
    instructions = decode_binary_function(
        parsed, address=symbol.value, size=symbol.size, arch_target="x86_64-linux-gnu"
    )
    layout = recover_frame_layout(
        parsed,
        instructions,
        arch="x86_64",
        convention=SYSV_X86_64,
        ranges=[(symbol.value, symbol.value + symbol.size)],
        cfi=read_call_frame_info(parsed),
    )
    assert layout.cfa_agrees is True
    saved = sorted((s.family, s.offset) for s in layout.saved_slots if s.kind == "callee-saved")
    assert saved == [("r12", -16), ("rbx", -8)]
    assert [(o.start, o.bound) for o in layout.objects] == [(-40, 24)]


def _x86_analysis_with(assembly, names, debug_info):
    raw = Nyxstone("x86_64-linux-gnu").assemble(assembly, address=ENTRY)
    instructions = decode_function_bytes(bytes(raw), address=ENTRY, arch_target="x86_64-linux-gnu")
    calls = [ins.target for ins in instructions if ins.kind.name == "CALL"]
    end = min(calls)
    instructions = [ins for ins in instructions if ins.address < end]
    layout = recover_frame_layout(
        None,
        instructions,
        arch="x86_64",
        convention=SYSV_X86_64,
        ranges=[(ENTRY, end)],
        cfi=CallFrameInfo([], []),
        debug_info=debug_info,
    )
    ctx = TransferContext(arch="x86_64", convention=SYSV_X86_64, frame=layout)
    targets = dict(zip(sorted(set(calls)), names))
    return layout, analyze_cfg(instructions, build_function_cfg(instructions, ENTRY), ctx, targets)


ENDPTR_FRAME = (
    "push rbp\nmov rbp, rsp\nsub rsp, 0x20\nmov dword ptr [rbp-0x20], 9\nlea rdi, [rbp-0x10]\ncall use2\n"
    "lea rdi, [rbp-0x10]\ncall g\nmov edi, dword ptr [rbp-0x20]\ncall use\nadd rsp, 0x20\npop rbp\nret\n"
    "use2: ret\ng: ret\nuse: ret"
)


def test_driver_end_pointer_at_a_verified_object_reaches_the_object_below():
    # b is 16 bytes at rbp-0x20 and a 16 bytes at rbp-0x10, both
    # verified. g(b + 4) passes rbp-0x10, a's start and b's end pointer:
    # g may write b[0], so use() gets an unknown value.
    from blint.lib.debuginfo.model import FrameLocation

    rbp = FrameLocation(kind="register", register=6)
    layout, analysis = _x86_analysis_with(
        ENDPTR_FRAME, ["use2", "g", "use"], _debug_info(rbp, [("a", -16, 16), ("b", -32, 16)])
    )
    assert {(o.start, o.extent) for o in layout.objects} == {(-24, 16), (-40, 16)}
    (use,) = [o for o in analysis.observations if o.call_name == "use"]
    assert use.state.read_register("rdi").kind is ValueKind.UNKNOWN


SHARED_SLOT_FRAME = (
    "push rbp\nmov rbp, rsp\nsub rsp, 0x30\nmov byte ptr [rbp-0x18], 7\nlea rdi, [rbp-0x30]\ncall use\n"
    "lea rdi, [rbp-0x20]\ncall use\nmovsx edi, byte ptr [rbp-0x18]\ncall use\nadd rsp, 0x30\npop rbp\nret\nuse: ret"
)


def test_driver_a_local_of_unknown_size_sharing_a_slot_keeps_the_object_whole():
    # small is 16 bytes at rbp-0x30 and an inlined big, whose type the
    # debug information does not size, holds the same slot; the store
    # at rbp-0x18 is big[24]. A callee given the slot's address may
    # write it, so the last use() gets an unknown value.
    from blint.lib.debuginfo.model import FrameLocation

    rbp = FrameLocation(kind="register", register=6)
    info = _debug_info(rbp, [("small", -48, 16), ("big", -48, 32)])
    info.variables[1].type = None
    layout, analysis = _x86_analysis_with(SHARED_SLOT_FRAME, ["use"], info)
    assert layout.object_at_offset(-56).extent is None
    uses = [o for o in analysis.observations if o.call_name == "use"]
    assert uses[-1].state.read_register("rdi").kind is ValueKind.UNKNOWN


def test_a_slot_any_location_list_entry_names_counts_for_overlap():
    # tmp lives in a register for part of its life and at rbp-0x18 for
    # the rest, 32 bytes from there; that slot holds b's 16 bytes at
    # rbp-0x18 too, so b's size is not the object's.
    from blint.lib.debuginfo.model import FrameLocation

    rbp = FrameLocation(kind="register", register=6)
    info = _debug_info(rbp, [("b", -24, 16), ("tmp", -24, 32)])
    info.variables[1].frame = FrameLocation(kind="register", register=3)
    info.variables[1].locations = [
        FrameLocation(kind="register", register=3),
        FrameLocation(kind="fbreg", offset=-24),
    ]
    layout = _layout("x86_64-linux-gnu", RBP_FRAME, "x86_64", SYSV_X86_64, debug_info=info)
    assert [(o.start, o.extent) for o in layout.objects if o.start == -32] == [(-32, None)]


def test_an_inlined_local_reads_its_name_type_and_line_through_its_origin():
    # The concrete DIE of inner's big carries only a location and an
    # abstract origin; the name, the 32-byte array type and line 6 sit
    # on the origin. At -O2 big holds the same slot as small.
    from blint.lib.debuginfo import read_debug_info

    info = read_debug_info(f"{FIXTURE_DIR}/x86_64-linux-gnu-O2/inline.so")
    in_outer = {v.name: v for v in info.variables if v.function == "outer" and v.frame is not None}
    big, small = in_outer["big"], in_outer["small"]
    assert (big.type.kind, big.type.byte_size, big.decl_line) == ("array", 32, 6)
    assert big.frame.kind == small.frame.kind == "fbreg"
    assert big.frame.offset == small.frame.offset == -48
    # v moves between registers over its life: every entry of the
    # location list is kept, the first one is the frame location.
    (v,) = [v for v in info.variables if v.function == "outer" and v.name == "v" and v.decl_line == 11]
    assert len(v.locations) == 3 and v.frame == v.locations[0]


def out_of_bounds(path):
    """The functions IDX-001 reports in one file."""
    report = analyze_binary(path, parse(path, True), rules="BLINT-MS-IDX-001", min_confidence="low")
    return {finding.function.name for finding in report.findings}


@pytest.mark.parametrize("build", BUILDS)
def test_an_index_that_only_its_type_limits_is_not_out_of_bounds(build):
    # two_digits and millions reach past the table only if the number they
    # are given does, which nothing in them shows.
    assert not out_of_bounds(f"{FIXTURE_DIR}/{build}/digits.so") & {"two_digits", "millions"}


@pytest.mark.parametrize("build", BUILDS)
def test_an_index_with_a_limit_past_the_table_is_out_of_bounds(build):
    # A mask of 127 and a comparison with 300, for a table of 100.
    assert {"masked", "compared"} <= out_of_bounds(f"{FIXTURE_DIR}/{build}/digits.so")


@pytest.mark.parametrize("build", BUILDS[1:])
def test_an_unchecked_narrow_parameter_is_out_of_bounds(build):
    # Every value of a uint8_t can arrive. The x86-64 build at -O0 keeps the
    # number in a byte slot, which carries no range.
    assert "narrow_parameter" in out_of_bounds(f"{FIXTURE_DIR}/{build}/digits.so")


@pytest.mark.parametrize(
    ("offset", "found"),
    [
        # a[4] of int a[4] at -32, and the four bytes past it.
        (-16, (-32, 16, True)),
        (-12, (-32, 16, True)),
        (-9, (-32, 16, True)),
        # The next aligned slot belongs to a local the debug information
        # does not list.
        (-8, None),
    ],
)
def test_an_address_past_a_local_stepped_out_of_it_only_next_to_it(offset, found):
    local = SimpleNamespace(start=-32, extent=16, name="a")
    frame = SimpleNamespace(
        objects=[local],
        dwarf_locals=[(-32, 16, "a", None)],
        pointer_bytes=8,
        verified_object_containing=lambda _offset: None,
        object_at_offset=lambda _offset: None,
        object_containing=lambda _offset: None,
    )
    ctx = SimpleNamespace(frame=frame)
    ptr = Pointer(Region(RegionKind.FRAME), constant(offset % 2**64, 64))
    assert intidx_rules._object_span(ctx, ptr, offset, computed=True, width=1) == found


def test_an_unlisted_local_is_not_past_the_nearest_listed_one():
    # fmt.(*pp).handleMethods reaches locals 324 to 532 bytes above the one
    # listed below them. badUnsafeAdd writes arr[20] of a [16]byte.
    reported = out_of_bounds("tests/data/memory-safety/bin/go/linux-amd64/noopt/gofixtures")
    assert "main.badUnsafeAdd" in reported
    assert "fmt.(*pp).handleMethods" not in reported

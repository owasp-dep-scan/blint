"""The call-effect step, against instruction sequences the assembler wrote.

Every case assembles a small caller with the real assembler, decodes it
through the structured builder, and runs the driver's fixed point over
it with a call-name map and, where the case needs one, a summary
provider built in this module. Production code ships with no provider:
these tests are where the summaries come from, and they show what a
summary narrows that the conservative rule cannot. Nothing here hands
the driver a hand-built instruction record: the no-return mark comes
from the import-table fill a real binary goes through.

The cases need the disassembler and carry ``needs_disassembler``.
"""

import pytest

from blint.lib.abi import AAPCS64, SYSV_X86_64
from blint.lib.call_names import ImportName
from blint.lib.disassembler import Nyxstone, fill_noreturn_calls
from blint.lib.memsafe.driver import analyze_cfg
from blint.lib.memsafe.effects import CallSite, CallSummary, ReturnSpec, WriteLength
from blint.lib.memsafe.isa import decode_function_bytes
from blint.lib.memsafe.replay import state_after
from blint.lib.memsafe.state import Pointer, Region, RegionKind
from blint.lib.memsafe.transfer import TransferContext

pytestmark = pytest.mark.needs_disassembler

ENTRY = 0x1000


class CannedProvider:
    """The provider the tests use: canned summaries by callee name.

    Production code ships with no provider; this one stands in for the
    API-summary and function-summary layers, and returns None where it
    has nothing to say, like a real one would.
    """

    def __init__(self, summaries: dict[str, CallSummary]) -> None:
        self.summaries = summaries
        self.calls: list[CallSite] = []

    def summary_for(self, call: CallSite) -> CallSummary | None:
        self.calls.append(call)
        if call.name is None:
            return None
        return self.summaries.get(call.name.removeprefix("_"))


def decoded(arch_target: str, assembly: str, labels: dict[str, int]):
    """One assembled sequence, decoded through the structured builder."""
    raw = Nyxstone(arch_target).assemble(assembly, address=ENTRY, labels=labels)
    return decode_function_bytes(bytes(raw), address=ENTRY, arch_target=arch_target)


def _one_block_cfg(instructions) -> dict:
    """One straight-line block covering the whole decoded sequence."""
    start = instructions[0].address
    end = instructions[-1].address + instructions[-1].size
    return {
        "blocks": [{"start": f"{start:#x}", "end": f"{end:#x}"}],
        "edges": [{"src": 0, "dst": 0, "kind": "fallthrough"}],
    }


def _two_block_cfg(instructions, call_end: int) -> dict:
    """A CFG whose first block ends at ``call_end`` and whose second
    block runs after it, so a path past the call would need an exit
    state on the fall-through edge."""
    start = instructions[0].address
    end = instructions[-1].address + instructions[-1].size
    return {
        "blocks": [
            {"start": f"{start:#x}", "end": f"{call_end:#x}"},
            {"start": f"{call_end:#x}", "end": f"{end:#x}"},
        ],
        "edges": [{"src": 0, "dst": 1, "kind": "fallthrough"}],
    }


def run_x86(assembly: str, labels: dict[str, int], call_names: dict[int, str], provider=None) -> object:
    """The fixed point over one assembled x86-64 caller.

    ``labels`` places the branch targets; ``call_names`` is what the
    binary's own tables would resolve, address to name.
    """
    instructions = decoded("x86_64-linux-gnu", assembly, labels)
    ctx = TransferContext(arch="x86_64", convention=SYSV_X86_64)
    ctx.summary_provider = provider
    return analyze_cfg(instructions, _one_block_cfg(instructions), ctx, call_names)


def run_arm(assembly: str, labels: dict[str, int], call_names: dict[int, str], provider=None) -> object:
    """The fixed point over one assembled AArch64 caller."""
    instructions = decoded("aarch64-linux-gnu", assembly, labels)
    ctx = TransferContext(arch="aarch64", convention=AAPCS64)
    ctx.summary_provider = provider
    return analyze_cfg(instructions, _one_block_cfg(instructions), ctx, call_names)


def observations_of(analysis):
    """The settled observations, keyed by their resolved callee name."""
    return {observation.call_name: observation for observation in analysis.observations}


def heap_slot(state, site: int):
    """The first cell of one heap object, or None when the object is gone."""
    for (key, _offset, _width), content in sorted(state.heap_slots.items()):
        if key == site:
            return content
    return None


# Both callers allocate two objects, hand the two pointers to the
# callee, and store the constants after the last call the conservative
# rule runs on: only the callee's own effect is under test. rbx, r12
# and x19, x20 hold the pointers across it, which the ABI promises the
# callee leaves alone.
X86_TWO_OBJECT_CALLER = """push rbp
mov rbp, rsp
push rbx
push r12
sub rsp, 0x18
mov edi, 8
call malloc0
mov rbx, rax
mov edi, 8
call malloc1
mov r12, rax
mov qword ptr [rbx], 42
mov qword ptr [r12], 42
mov rdi, rbx
mov rsi, r12
call callee
mov eax, 0
add rsp, 0x18
pop r12
pop rbx
pop rbp
ret
"""

AARCH64_TWO_OBJECT_CALLER = """stp x29, x30, [sp, #-0x30]!
mov x29, sp
str x19, [sp, #0x18]
str x20, [sp, #0x10]
mov w0, #8
bl malloc0
mov x19, x0
mov w0, #8
bl malloc1
mov x20, x0
mov w8, #42
str w8, [x19]
str w8, [x20]
mov x0, x19
mov x1, x20
bl callee
mov w0, #0
ldp x29, x30, [sp], #0x30
ret
"""

X86_LABELS = {"malloc0": 0x2000, "malloc1": 0x2008, "callee": 0x2010}
AARCH64_LABELS = {"malloc0": 0x2000, "malloc1": 0x2008, "callee": 0x2010}
X86_CALL_NAMES = {0x2000: "malloc", 0x2008: "malloc", 0x2010: "callee"}
AARCH64_CALL_NAMES = {0x2000: "malloc", 0x2008: "malloc", 0x2010: "callee"}


@pytest.mark.parametrize(
    "runner, assembly, labels, call_names",
    [
        (run_x86, X86_TWO_OBJECT_CALLER, X86_LABELS, X86_CALL_NAMES),
        (run_arm, AARCH64_TWO_OBJECT_CALLER, AARCH64_LABELS, AARCH64_CALL_NAMES),
    ],
    ids=["x86_64", "aarch64"],
)
def test_a_summary_that_writes_only_through_argument_0_keeps_argument_1s_object(
    runner, assembly, labels, call_names
):
    """The callee writes eight bytes through argument 0 and the summary
    says so, and promises nothing else: the object argument 1 points at
    keeps the cell the caller stored, where the conservative rule
    forgets both."""
    provider = CannedProvider(
        {"callee": CallSummary(writes={0: WriteLength.of_constant(8)}, writes_only_arguments=True)}
    )
    analysis = runner(assembly, labels, call_names, provider)
    assert analysis.converged, analysis.reason
    call = observations_of(analysis)["callee"]
    first, second = call.arguments[0], call.arguments[1]
    assert isinstance(first, Pointer) and first.region.kind is RegionKind.HEAP
    assert isinstance(second, Pointer) and second.region.kind is RegionKind.HEAP
    assert first.region.key != second.region.key
    after = state_after(analysis.fixed_point, call.address, call_names)
    # The write covers exactly the eight bytes the summary names, so
    # the first object's cell at offset 0 holds what the callee wrote.
    written = heap_slot(after, first.region.key)
    assert written is not None and written.is_unknown
    kept = heap_slot(after, second.region.key)
    assert kept is not None and kept.contains(42)


def test_a_summary_of_unknown_length_keeps_the_conservative_effect():
    """A written length the summary cannot name reaches everything the
    pointer's region allows, which for a heap object is every heap
    cell, the same aliasing rule any store of unknown extent follows."""
    provider = CannedProvider({"callee": CallSummary(writes={0: WriteLength.unknown()})})
    analysis = run_x86(X86_TWO_OBJECT_CALLER, X86_LABELS, X86_CALL_NAMES, provider)
    assert analysis.converged, analysis.reason
    call = observations_of(analysis)["callee"]
    after = state_after(analysis.fixed_point, call.address, X86_CALL_NAMES)
    assert after.heap_slots == {}


@pytest.mark.parametrize(
    "runner, assembly, labels, call_names",
    [
        (run_x86, X86_TWO_OBJECT_CALLER, X86_LABELS, X86_CALL_NAMES),
        (run_arm, AARCH64_TWO_OBJECT_CALLER, AARCH64_LABELS, AARCH64_CALL_NAMES),
    ],
    ids=["x86_64", "aarch64"],
)
def test_without_a_provider_both_objects_go_unknown(runner, assembly, labels, call_names):
    """The conservative rule marks what both pointer arguments reach:
    every heap cell is gone at the next instruction."""
    analysis = runner(assembly, labels, call_names)
    assert analysis.converged, analysis.reason
    call = observations_of(analysis)["callee"]
    after = state_after(analysis.fixed_point, call.address, call_names)
    assert after.heap_slots == {}


def test_a_free_only_summary_leaves_the_contents_alone():
    """A callee that frees argument 0 reads the pointer and writes
    nothing through it, so under the promise of no other write the
    object's cell keeps its value."""
    provider = CannedProvider({"callee": CallSummary(frees=frozenset({0}), writes_only_arguments=True)})
    analysis = run_x86(X86_TWO_OBJECT_CALLER, X86_LABELS, X86_CALL_NAMES, provider)
    assert analysis.converged, analysis.reason
    call = observations_of(analysis)["callee"]
    first = call.arguments[0]
    assert isinstance(first, Pointer)
    after = state_after(analysis.fixed_point, call.address, X86_CALL_NAMES)
    kept = heap_slot(after, first.region.key)
    assert kept is not None and kept.contains(42)


def test_a_summary_return_also_names_the_allocation_site():
    """A summary that says the callee returns a new allocation names the
    heap region by this call site, the way an allocator's return does."""
    assembly = "mov rdi, 8\ncall make\nmov rbx, rax\n"
    labels = {"make": 0x2000}
    call_names = {0x2000: "make"}
    provider = CannedProvider({"make": CallSummary(returns=ReturnSpec.allocation())})
    analysis = run_x86(assembly, labels, call_names, provider)
    assert analysis.converged, analysis.reason
    call = observations_of(analysis)["make"]
    after = state_after(analysis.fixed_point, call.address, call_names)
    returned = after.read_pointer("rax")
    assert returned is not None
    # The region names this call site: the call sits at 0x1007, seven
    # bytes into the sequence, after the seven-byte mov.
    assert returned.region == Region(RegionKind.HEAP, 0x1007)


def test_a_summary_that_says_the_callee_never_returns_ends_the_path():
    """No state flows past the call, and the block after it joins no
    state from it."""
    assembly = "mov rdi, 1\ncall stop\nmov r8d, 7\ncall after\n"
    labels = {"stop": 0x2000, "after": 0x2008}
    call_names = {0x2000: "stop", 0x2008: "after"}
    instructions = decoded("x86_64-linux-gnu", assembly, labels)
    provider = CannedProvider({"stop": CallSummary(never_returns=True)})
    ctx = TransferContext(arch="x86_64", convention=SYSV_X86_64)
    ctx.summary_provider = provider
    cfg = _two_block_cfg(instructions, instructions[2].address)
    analysis = analyze_cfg(instructions, cfg, ctx, call_names)
    assert analysis.converged
    # The path ends at the call: the block after it never runs.
    assert analysis.fixed_point.entry_states.get(1) is None
    assert [o.call_name for o in analysis.observations] == ["stop"]
    # Without the summary the same call comes back and the next block runs.
    plain = TransferContext(arch="x86_64", convention=SYSV_X86_64)
    analysis2 = analyze_cfg(instructions, cfg, plain, call_names)
    assert analysis2.converged
    assert analysis2.fixed_point.entry_states.get(1) is not None
    assert [o.call_name for o in analysis2.observations] == ["stop", "after"]


def test_the_import_tables_no_return_mark_ends_the_path():
    """A call the binary's import tables name as no-return ends the path
    the same way, with no provider at all: the mark comes from the same
    fill the metadata path runs, over an import table naming ``abort``."""
    assembly = "mov rdi, 1\ncall stop\nmov r8d, 7\ncall after\n"
    labels = {"stop": 0x2000, "after": 0x2008}
    call_names = {0x2000: "abort", 0x2008: "after"}
    instructions = decoded("x86_64-linux-gnu", assembly, labels)
    fill_noreturn_calls(instructions, {0x2000: ImportName(name="abort")}, thumb=False)
    assert instructions[1].noreturn
    ctx = TransferContext(arch="x86_64", convention=SYSV_X86_64)
    cfg = _two_block_cfg(instructions, instructions[2].address)
    analysis = analyze_cfg(instructions, cfg, ctx, call_names)
    assert analysis.converged
    assert analysis.fixed_point.entry_states.get(1) is None
    assert [o.call_name for o in analysis.observations] == ["abort"]


def test_an_empty_summary_matches_the_conservative_effect():
    """A summary with nothing in it gives the same states as no provider
    at all, entry states and edge exits alike."""
    plain = run_x86(X86_TWO_OBJECT_CALLER, X86_LABELS, X86_CALL_NAMES)
    empty = run_x86(
        X86_TWO_OBJECT_CALLER, X86_LABELS, X86_CALL_NAMES, CannedProvider({"callee": CallSummary()})
    )
    assert plain.converged and empty.converged
    assert plain.fixed_point.entry_states.keys() == empty.fixed_point.entry_states.keys()
    for block, state in plain.fixed_point.entry_states.items():
        assert state == empty.fixed_point.entry_states[block]
    for src, edges in plain.fixed_point.edge_states.items():
        for dst, state in edges.items():
            assert state == empty.fixed_point.edge_states[src][dst]


def test_an_allocator_summary_return_replaces_the_table():
    """A summary's return spec wins over the allocator-name table: one
    that stays silent about the return leaves the register unknown."""
    assembly = "mov rdi, 8\ncall alloc0\n"
    labels = {"alloc0": 0x2000}
    call_names = {0x2000: "malloc"}
    provider = CannedProvider({"malloc": CallSummary()})
    analysis = run_x86(assembly, labels, call_names, provider)
    assert analysis.converged, analysis.reason
    after = state_after(analysis.fixed_point, analysis.observations[0].address, call_names)
    assert after.read_pointer("rax") is None
    assert after.read_register("rax").is_unknown


# -- frame objects handed to a summarised callee ------------------------------

# A caller with one 16-byte frame object at rbp-0x10, filled with four
# 32-bit constants, whose address goes to the callee in rdi; rsi holds
# the written length. A plain call follows, so the escape the callee's
# address leaves behind shows at the second call.
X86_FRAME_CALLER = """push rbp
mov rbp, rsp
sub rsp, 0x20
mov dword ptr [rbp - 0x10], 1
mov dword ptr [rbp - 0xc], 2
mov dword ptr [rbp - 0x8], 3
mov dword ptr [rbp - 0x4], 4
lea rdi, [rbp - 0x10]
mov esi, {length}
call callee
call later
add rsp, 0x20
pop rbp
ret
"""
FRAME_LABELS = {"callee": 0x2000, "later": 0x2008}
FRAME_CALL_NAMES = {0x2000: "callee", 0x2008: "later"}
# Entry-relative offsets: the push leaves rbp 8 bytes below the entry
# stack pointer, so rbp-0x10 is entry-0x18.
OBJECT_CELLS = {-0x18: 1, -0x14: 2, -0x10: 3, -0xC: 4}


def frame_cells(state) -> dict[int, int | None]:
    """The 32-bit constants the object's cells hold, None when gone."""
    cells = {}
    for offset in OBJECT_CELLS:
        content = state.frame_slots.get((offset, 4))
        cells[offset] = content.as_constant() if content is not None and hasattr(content, "as_constant") else None
    return cells


def run_frame_caller(length: int, summary: CallSummary | None):
    provider = CannedProvider({"callee": summary}) if summary is not None else None
    analysis = run_x86(X86_FRAME_CALLER.format(length=length), FRAME_LABELS, FRAME_CALL_NAMES, provider)
    assert analysis.converged, analysis.reason
    calls = observations_of(analysis)
    return analysis, calls["callee"], calls["later"]


def test_a_bounded_write_through_a_frame_pointer_changes_only_its_bytes():
    """``writes={0: of_argument(1)}`` with rsi holding 4: the callee
    writes the first cell of the object and nothing else, and the
    other three keep their constants at the next call."""
    summary = CallSummary(writes={0: WriteLength.of_argument(1)})
    _analysis, callee, later = run_frame_caller(4, summary)
    assert frame_cells(callee.state) == OBJECT_CELLS
    assert frame_cells(later.state) == {-0x18: None, -0x14: 2, -0x10: 3, -0xC: 4}


def test_a_written_length_from_a_constant_covers_exactly_those_bytes():
    """The constant form of the same write: eight bytes take the first
    two cells and leave the last two."""
    summary = CallSummary(writes={0: WriteLength.of_constant(8)})
    _analysis, _callee, later = run_frame_caller(0, summary)
    assert frame_cells(later.state) == {-0x18: None, -0x14: None, -0x10: 3, -0xC: 4}


def test_the_frame_address_a_summarised_call_received_escapes_for_the_next_call():
    """The callee may keep the address it was handed, so a later call
    that is not summarised may write the whole object: at the call
    after ``later`` nothing of it survives."""
    assembly = X86_FRAME_CALLER.format(length=4).replace("call later\n", "call later\ncall last\n")
    labels = {**FRAME_LABELS, "last": 0x2010}
    names = {**FRAME_CALL_NAMES, 0x2010: "last"}
    provider = CannedProvider({"callee": CallSummary(writes={0: WriteLength.of_argument(1)})})
    analysis = run_x86(assembly, labels, names, provider)
    assert analysis.converged, analysis.reason
    last = observations_of(analysis)["last"]
    assert frame_cells(last.state) == dict.fromkeys(OBJECT_CELLS)


@pytest.mark.parametrize("length", [0, -1, 1 << 20], ids=["zero", "negative", "huge"])
def test_degenerate_lengths(length):
    """A zero length writes nothing; a length that reads as negative or
    one past the bounded-write limit is unknown, and the callee may
    write the whole object."""
    summary = CallSummary(writes={0: WriteLength.of_argument(1)})
    assembly = X86_FRAME_CALLER.format(length=length).replace("mov esi,", "mov rsi,")
    provider = CannedProvider({"callee": summary})
    analysis = run_x86(assembly, FRAME_LABELS, FRAME_CALL_NAMES, provider)
    assert analysis.converged, analysis.reason
    after = state_after(analysis.fixed_point, observations_of(analysis)["callee"].address)
    expected = OBJECT_CELLS if length == 0 else dict.fromkeys(OBJECT_CELLS)
    assert frame_cells(after) == expected
    # No slot wider than the object appears from the length.
    assert all(width <= 16 for _offset, width in after.frame_slots)


def test_a_frame_pointer_the_summary_does_not_write_through_still_escapes():
    """rsi carries a frame address the summary does not list as written:
    this call keeps the object, and the next, plain call forgets it."""
    assembly = """push rbp
mov rbp, rsp
sub rsp, 0x20
mov dword ptr [rbp - 0x10], 9
mov edi, 8
call malloc0
mov rdi, rax
lea rsi, [rbp - 0x10]
call callee
call later
add rsp, 0x20
pop rbp
ret
"""
    labels = {"malloc0": 0x2000, "callee": 0x2008, "later": 0x2010}
    names = {0x2000: "malloc", 0x2008: "callee", 0x2010: "later"}
    provider = CannedProvider({"callee": CallSummary(writes={0: WriteLength.of_constant(8)})})
    analysis = run_x86(assembly, labels, names, provider)
    assert analysis.converged, analysis.reason
    calls = observations_of(analysis)
    after_callee = state_after(analysis.fixed_point, calls["callee"].address)
    after_later = state_after(analysis.fixed_point, calls["later"].address)
    assert after_callee.frame_slots[(-0x18, 4)].as_constant() == 9
    assert (-0x18, 4) not in after_later.frame_slots


# -- globals and the heap -------------------------------------------------------

GLOBAL = 0x4000


def _global_cell(state):
    content = state.data_slots.get((GLOBAL, 4))
    return content.as_constant() if content is not None else None


def test_a_written_argument_that_holds_no_pointer_may_reach_any_global():
    """rdi holds a value the state cannot name as a pointer; a summary
    that writes through it may write the global, so the global's
    constant goes even though the summary promises nothing else."""
    assembly = f"mov dword ptr [{GLOBAL:#x}], 5\nmov rdi, rsi\ncall callee\ncall later\n"
    for length in (WriteLength.of_constant(4), WriteLength.unknown()):
        provider = CannedProvider({"callee": CallSummary(writes={0: length}, writes_only_arguments=True)})
        analysis = run_x86(assembly, FRAME_LABELS, FRAME_CALL_NAMES, provider)
        calls = observations_of(analysis)
        assert _global_cell(calls["callee"].state) == 5
        assert _global_cell(calls["later"].state) is None


def test_a_summary_that_promises_only_its_arguments_keeps_the_globals():
    """The same caller with rdi pointing at a heap object: a summary
    that writes only through it keeps the global, and one that does
    not make the promise drops it as the conservative rule does."""
    assembly = f"""mov edi, 8
call malloc0
mov dword ptr [{GLOBAL:#x}], 5
mov rdi, rax
call callee
call later
"""
    labels = {"malloc0": 0x2000, "callee": 0x2008, "later": 0x2010}
    names = {0x2000: "malloc", 0x2008: "callee", 0x2010: "later"}
    for promise, expected in ((True, 5), (False, None)):
        summary = CallSummary(writes={0: WriteLength.of_constant(8)}, writes_only_arguments=promise)
        analysis = run_x86(assembly, labels, names, CannedProvider({"callee": summary}))
        assert _global_cell(observations_of(analysis)["later"].state) == expected


def test_a_summary_naming_a_stack_argument_takes_the_conservative_effect():
    """Position 6 is SysV's first stack argument, which the engine
    cannot read yet: the summary's memory effect falls back to the
    conservative rule whole, and the heap object goes."""
    provider = CannedProvider(
        {"callee": CallSummary(writes={6: WriteLength.unknown()}, writes_only_arguments=True)}
    )
    analysis = run_x86(X86_TWO_OBJECT_CALLER, X86_LABELS, X86_CALL_NAMES, provider)
    call = observations_of(analysis)["callee"]
    after = state_after(analysis.fixed_point, call.address)
    assert after.heap_slots == {}


def test_a_frees_only_summary_writes_nothing_but_drops_globals_without_the_promise():
    """Freeing reads the pointer: the object keeps its cell. The callee
    could still write a global unless the summary promises otherwise."""
    assembly = f"mov dword ptr [{GLOBAL:#x}], 5\n" + X86_TWO_OBJECT_CALLER
    provider = CannedProvider({"callee": CallSummary(frees=frozenset({0}))})
    analysis = run_x86(assembly, X86_LABELS, X86_CALL_NAMES, provider)
    after = state_after(analysis.fixed_point, observations_of(analysis)["callee"].address)
    assert _global_cell(after) is None


# -- the AArch64 indirect result register ---------------------------------------


def test_the_aarch64_indirect_result_register_is_a_pointer_argument():
    """x8 carries the address of a returned structure (AAPCS64 6.9):
    the callee writes it, so the frame slot it points at goes."""
    assembly = """stp x29, x30, [sp, #-0x20]!
mov x29, sp
mov x9, #7
str x9, [sp, #16]
add x8, sp, #16
bl make
bl probe
ldp x29, x30, [sp], #0x20
ret
"""
    labels = {"make": 0x2000, "probe": 0x2008}
    names = {0x2000: "make", 0x2008: "probe"}
    analysis = run_arm(assembly, labels, names)
    assert analysis.converged, analysis.reason
    calls = observations_of(analysis)
    # The slot sits 16 bytes above the stack pointer the stp moved down
    # by 0x20: entry-0x10.
    assert calls["make"].state.frame_slots[(-0x10, 8)].as_constant() == 7
    assert (-0x10, 8) not in calls["probe"].state.frame_slots


# -- what the provider is told ---------------------------------------------------


def test_the_provider_sees_the_import_name_only_for_an_import():
    """The engine hands the provider the import the binary's tables name
    at a call, and none for a call to a function linked into the
    binary. bin08 x86-64 -O2 links the C++ runtime statically, so
    ``__cxa_begin_catch`` is a local function there, while its libc
    calls go through the PLT."""
    import lief

    from blint.lib.binary import parse
    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary
    from tests.memsafe_fixture_analyses import FIXTURE_ROOT

    path = FIXTURE_ROOT / "linux-x86_64-gnu" / "plain-O2" / "binary__bin08_cpp_families.so"
    parsed = lief.parse(str(path))
    call_names = call_names_for_binary(parse(str(path), True), parsed)
    plt = {entry.address: entry.symbol.name for entry in parsed.pltgot_relocations if entry.has_symbol}
    provider = CannedProvider({})
    functions = sorted(
        (symbol.value, symbol.size, symbol.name)
        for symbol in parsed.symbols
        if symbol.type == lief.ELF.Symbol.TYPE.FUNC and symbol.size
    )
    seen: dict[str, str | None] = {}
    for address, size, name in functions:
        analyze_function(
            parsed,
            address=address,
            size=size,
            arch_target="x86_64-linux-gnu",
            call_names=call_names,
            name=name,
            summary_provider=provider,
        )
        seen.update({call.name: call.import_name for call in provider.calls if call.name})
        if "__cxa_begin_catch" in seen and any(seen.values()):
            break
    assert seen["__cxa_begin_catch"] is None
    imports = {name: import_name for name, import_name in seen.items() if import_name}
    assert imports
    assert set(imports.values()) <= set(plt.values())


@pytest.mark.parametrize(
    "summary",
    [
        CallSummary(writes_only_arguments=True),
        CallSummary(writes={0: WriteLength.of_constant(8)}, writes_only_arguments=True),
    ],
    ids=["no-writes", "bounded-write"],
)
def test_a_frame_object_kept_under_a_summary_escapes_with_the_addresses_it_holds(summary):
    """Object A holds &B and goes to a summarised callee, which may keep
    a copy of &B. The caller then overwrites A's pointer, but a later
    plain call may still write B through the copy: at the call after
    it, B's 9 is gone."""
    assembly = """push rbp
mov rbp, rsp
sub rsp, 0x200
mov qword ptr [rbp - 0x18], rsi
mov qword ptr [rbp - 0x20], 9
lea rax, [rbp - 0x20]
mov qword ptr [rbp - 0x10], rax
lea rdi, [rbp - 0x10]
call callee
mov qword ptr [rbp - 0x10], 0
xor edi, edi
call later
call probe
add rsp, 0x200
pop rbp
ret
"""
    labels = {"callee": 0x2000, "later": 0x2008, "probe": 0x2010}
    names = {0x2000: "callee", 0x2008: "later", 0x2010: "probe"}
    analysis = run_x86(assembly, labels, names, CannedProvider({"callee": summary}))
    assert analysis.converged, analysis.reason
    calls = observations_of(analysis)
    # B sits at rbp-0x20, entry-0x28; the callee itself writes nothing
    # in it, and the plain call after it may.
    assert calls["later"].state.frame_slots[(-0x28, 8)].as_constant() == 9
    assert (-0x28, 8) not in calls["probe"].state.frame_slots


@pytest.mark.parametrize("promise", [False, True])
def test_the_indirect_result_register_under_a_summary(promise):
    """x8 holds an address the state cannot name. A summary that does
    not promise to write only its arguments leaves the callee free to
    write a returned structure there, so no heap cell stands; one that
    makes the promise says the callee returns no structure that way."""
    assembly = """stp x29, x30, [sp, #-0x30]!
mov x29, sp
str x19, [sp, #0x18]
mov w0, #8
bl malloc0
mov x19, x0
mov w9, #42
str w9, [x19]
ldr x8, [x2]
mov x0, #0
bl make
bl probe
ldr x19, [sp, #0x18]
ldp x29, x30, [sp], #0x30
ret
"""
    labels = {"malloc0": 0x2000, "make": 0x2008, "probe": 0x2010}
    names = {0x2000: "malloc", 0x2008: "make", 0x2010: "probe"}
    provider = CannedProvider({"make": CallSummary(frees=frozenset({0}), writes_only_arguments=promise)})
    analysis = run_arm(assembly, labels, names, provider)
    assert analysis.converged, analysis.reason
    calls = observations_of(analysis)
    assert calls["make"].state.heap_slots
    assert bool(calls["probe"].state.heap_slots) is promise


@pytest.mark.parametrize(
    "summary",
    [
        CallSummary(frees=frozenset({6}), writes_only_arguments=True),
        CallSummary(writes={0: WriteLength.of_argument(7)}, writes_only_arguments=True),
    ],
    ids=["frees-a-stack-argument", "length-in-a-stack-argument"],
)
def test_any_stack_position_a_summary_names_takes_the_conservative_effect(summary):
    """A freed position or a length position past the argument registers
    is as unreadable as a written one: the memory effect is the
    conservative rule's, and the heap goes."""
    analysis = run_x86(X86_TWO_OBJECT_CALLER, X86_LABELS, X86_CALL_NAMES, CannedProvider({"callee": summary}))
    after = state_after(analysis.fixed_point, observations_of(analysis)["callee"].address)
    assert after.heap_slots == {}


def test_without_the_promise_a_kept_objects_pointees_go_at_the_call():
    """A holds &B and goes to the callee in rdi; the summary names only
    a bounded write through rsi and makes no promise about other
    memory. The callee may read &B out of A and write B, so B's 9 is
    gone right after this call; with the promise it is kept."""
    assembly = """push rbp
mov rbp, rsp
sub rsp, 0x200
mov qword ptr [rbp - 0x20], 9
lea rax, [rbp - 0x20]
mov qword ptr [rbp - 0x10], rax
mov qword ptr [rbp - 0x40], 7
lea rdi, [rbp - 0x10]
lea rsi, [rbp - 0x40]
call callee
call probe
add rsp, 0x200
pop rbp
ret
"""
    labels = {"callee": 0x2000, "probe": 0x2008}
    names = {0x2000: "callee", 0x2008: "probe"}
    for promise in (False, True):
        summary = CallSummary(writes={1: WriteLength.of_constant(8)}, writes_only_arguments=promise)
        analysis = run_x86(assembly, labels, names, CannedProvider({"callee": summary}))
        state = observations_of(analysis)["probe"].state
        # B at rbp-0x20 is entry-0x28.
        b_cell = state.frame_slots.get((-0x28, 8))
        assert (b_cell is not None and b_cell.as_constant() == 9) is promise

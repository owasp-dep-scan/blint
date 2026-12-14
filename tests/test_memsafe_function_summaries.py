"""Function summaries: the shapes the pass recovers, and the effects they apply.

The pass computes a summary for the binary's own functions bottom-up
over the call graph. Every expected summary here comes from the
fixture's C source and its disassembly, written out as literals: the
positions, the lengths, and the every-path or some-path reading. The
state assertions read the settled fixed point around one call, the way
the detectors will.

The soundness controls keep the conservative effect everywhere: an
interposable twin, a callee that writes a global, one that stores its
argument into a global, a callback, a mutually recursive pair, and a
callee that returns twice. The narrowing cases fail on a revision
without the pass: the bound wrapper's bounded write keeps the global
probe, and the summaries name writes and frees the conservative rule
cannot.
"""

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.debuginfo.reader import read_debug_info
from blint.lib.memsafe.cfa import read_call_frame_info
from blint.lib.memsafe.effects import CallSummary, FormatPass, WriteLength
from blint.lib.memsafe.engine import call_names_for_binary
from blint.lib.memsafe.replay import state_after
from blint.lib.memsafe.state import Pointer, RegionKind
from blint.lib.memsafe.summaries import analyze_binary

pytestmark = pytest.mark.needs_disassembler

FIXTURE_ROOT = "tests/data/memory-safety"

BUILDS = {
    "zig/linux-x86_64-gnu/plain-O0": "x86_64-linux-gnu",
    "zig/linux-x86_64-gnu/plain-O2": "x86_64-linux-gnu",
    "zig/linux-aarch64-gnu/plain-O0": "aarch64-linux-gnu",
    "zig/linux-aarch64-gnu/plain-O2": "aarch64-linux-gnu",
    "zig/linux-armhf-gnu/plain-O0": "arm-linux-gnueabihf",
    "zig/linux-armhf-gnu/plain-O2": "arm-linux-gnueabihf",
    "zig/linux-i386-gnu/plain-O0": "i386-linux-gnu",
    "zig/linux-i386-gnu/plain-O2": "i386-linux-gnu",
}

# The buffer's frame offset in p_bad_helper_overflow, read off each
# build's disassembly, with the call the bounded write applies at.
# The aarch64 -O2 build inlines the wrapper, and the memcpy call it
# leaves carries the same state. The i386 and ARM32 offsets differ
# from the 64-bit ones because the prologue's return-address push and
# register saves move the frame: i386 pushes ebp (buf at -0x14(%ebp),
# ebp 4 below entry), ARM32-O2 pushes r4 and r5 with r11 and lr.
BUF_OFFSET = {
    "zig/linux-x86_64-gnu/plain-O0": -40,
    "zig/linux-x86_64-gnu/plain-O2": -56,
    "zig/linux-aarch64-gnu/plain-O0": -40,
    "zig/linux-aarch64-gnu/plain-O2": -48,
    "zig/linux-armhf-gnu/plain-O0": -28,
    "zig/linux-armhf-gnu/plain-O2": -32,
    "zig/linux-i386-gnu/plain-O0": -24,
    "zig/linux-i386-gnu/plain-O2": -48,
}

# The zig armhf builds name no DT_NEEDED library, so no import's API
# summary is in scope there: every call to a library function keeps
# the conservative effect, and the facts a summary would carry, a
# bounded write or a format, never compose.
NO_LIBRARY_BUILDS = frozenset(
    {"zig/linux-armhf-gnu/plain-O0", "zig/linux-armhf-gnu/plain-O2"}
)

# The fixture set commits the binary__ fixtures only for the 32-bit
# targets, so the tests over the c__ fixtures skip those builds.
NO_C_FIXTURE_BUILDS = frozenset(
    {
        "zig/linux-armhf-gnu/plain-O0",
        "zig/linux-armhf-gnu/plain-O2",
        "zig/linux-i386-gnu/plain-O0",
        "zig/linux-i386-gnu/plain-O2",
    }
)


def _long_width(build: str) -> int:
    """The width of a C long in the build: 4 bytes on i386 and ARM32.

    A store of a long is one cell on the 64-bit targets and one word
    on the 32-bit ones, so the state's keys for a long read
    (address, 4) there.
    """
    return 4 if build.startswith(("zig/linux-armhf", "zig/linux-i386")) else 8


def _path(build: str, fixture: str, stripped: bool) -> str:
    base = "stripped" if stripped else "bin"
    return f"{FIXTURE_ROOT}/{base}/{build}/{fixture}.so"


def _parsed(build: str, fixture: str, stripped: bool):
    path = _path(build, fixture, stripped)
    return lief.parse(path), path


def _fixture_symbols(parsed, name: str) -> int:
    # A symbol appears once per table that holds it (symtab and dynsym).
    found = {s.value for s in parsed.symbols if s.name == name and s.value}
    assert len(found) == 1, name
    return next(iter(found))


def _analysed(build: str, fixture: str, stripped: bool = False):
    """The whole-binary pass over one fixture build, and its name map."""
    parsed, path = _parsed(build, fixture, stripped)
    meta = parse(path, True)
    names = call_names_for_binary(meta, parsed)
    debug = None if stripped else read_debug_info(path, lief_obj=parsed)
    out = analyze_binary(
        parsed,
        arch_target=BUILDS[build],
        call_names=names,
        debug_info=debug,
        cfi=read_call_frame_info(parsed),
    )
    return out, parsed, names


def _summary_of(out, parsed, function: str) -> CallSummary:
    address = _fixture_symbols(parsed, function)
    assert out.summary_status.get(address) == "summarised", (function, out.summary_status.get(address))
    return out.summaries[address]


def _analysis_of(out, parsed, function: str):
    return out.analyses[_fixture_symbols(parsed, function)]


def _observation_of(analysis, target: int):
    found = [obs for obs in analysis.observations if obs.call_target == target]
    assert len(found) == 1, [hex(o.call_target) for o in analysis.observations]
    return found[0]


def _site_of(analysis, name: str) -> int:
    """The one call to the named callee, found by the name the binary
    resolves for the call (a PLT call targets the stub, not the
    definition)."""
    found = [obs for obs in analysis.observations if obs.call_name == name]
    assert len(found) == 1, name
    return found[0].address


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_copy_bytes_writes_its_length_parameter(build):
    """The wrapper's summary names a write of its third parameter's
    length through its first, at the pointer itself, exact."""
    out, parsed, _names = _analysed(build, "binary__bin06_wrappers_alloca")
    summary = _summary_of(out, parsed, "copy_bytes")
    if build in NO_LIBRARY_BUILDS:
        # memcpy's summary is out of scope when the build names no
        # library: the memcpy call keeps the conservative effect, so
        # the wrapper carries no write and may free every parameter on
        # some path.
        assert summary.writes == {} and summary.writes_anywhere
        assert summary.frees == frozenset() and summary.may_frees == frozenset(range(8))
        assert not summary.writes_only_arguments
        assert not summary.never_returns and summary.format is None
        return
    assert dict(summary.writes) == {0: WriteLength.of_argument(2)}
    assert summary.writes[0].bound == "exact"
    assert summary.writes[0].offset == 0
    assert summary.writes[0].constant is None
    assert summary.frees == frozenset() and summary.may_frees == frozenset()
    assert summary.writes_only_arguments
    assert not summary.never_returns and summary.format is None


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_log_message_passes_its_first_parameter_as_a_format(build):
    """The logging wrapper's summary names the parameter it hands to
    vfprintf, with the variadic arguments starting at the second."""
    out, parsed, _names = _analysed(build, "binary__bin02_format_strings")
    summary = _summary_of(out, parsed, "log_message")
    if build in NO_LIBRARY_BUILDS:
        # vfprintf's summary is out of scope when the build names no
        # library: the format goes unnamed and the calls keep the
        # conservative effect.
        assert summary.format is None and summary.writes_anywhere
    else:
        assert summary.format == FormatPass(argument=0, variadic_from=1)
    assert not summary.writes_only_arguments
    assert summary.writes == {} and summary.frees == frozenset()


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_destroy_functions_free_their_argument_on_every_path(build):
    """The destroy functions free their argument on every path, the
    NULL guard included: on the edge the argument is zero there is no
    object, and free of a NULL is a no-op."""
    if build in NO_C_FIXTURE_BUILDS:
        pytest.skip("the fixture set carries no c__ build for the 32-bit targets")
    out, parsed, _names = _analysed(build, "c__cwe416_destroy_function")
    for function in ("obj_destroy_no_guard", "obj_destroy_null_guard", "attr_list_destroy", "config_table_destroy"):
        summary = _summary_of(out, parsed, function)
        assert summary.frees == frozenset({0}), (function, sorted(summary.frees))
        assert 0 not in summary.may_frees, function


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_flag_gated_free_is_some_path_only(build):
    """obj_free_if_owned frees only when its flag is set, so its
    argument is never freed on every path."""
    if build in NO_C_FIXTURE_BUILDS:
        pytest.skip("the fixture set carries no c__ build for the 32-bit targets")
    out, parsed, _names = _analysed(build, "c__cwe416_destroy_function")
    summary = _summary_of(out, parsed, "obj_free_if_owned")
    assert summary.frees == frozenset()
    assert 0 in summary.may_frees


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_counted_release_is_some_path_only(build):
    """obj_unref frees only when the counter reaches zero, which is a
    test of the counter and not of the pointer."""
    if build in NO_C_FIXTURE_BUILDS:
        pytest.skip("the fixture set carries no c__ build for the 32-bit targets")
    out, parsed, _names = _analysed(build, "c__cwe416_reference_release")
    summary = _summary_of(out, parsed, "obj_unref")
    assert summary.frees == frozenset()
    assert 0 in summary.may_frees


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_obj_new_returns_an_allocation_that_may_be_null(build):
    """The allocation wrapper returns the calloc result: a fresh
    allocation of the malloc family, which may fail."""
    if build in NO_C_FIXTURE_BUILDS:
        pytest.skip("the fixture set carries no c__ build for the 32-bit targets")
    out, parsed, _names = _analysed(build, "c__cwe416_destroy_function")
    summary = _summary_of(out, parsed, "obj_new")
    assert summary.returns.kind == "allocation"
    assert summary.returns.family == "malloc"
    assert summary.returns.may_null


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_bound_wrapper_applies_its_summary(build):
    """The protected wrapper is called directly, so its summary applies:
    the 64-byte write covers the buffer's frame slot and nothing beyond
    it, and the global probe the call never sees keeps its value. On
    the 32-bit builds the summary cannot apply at the call, so the
    conservative effect forgets the probe."""
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    analysis = _analysis_of(out, parsed, "p_bad_helper_overflow")
    probe = _fixture_symbols(parsed, "g_probe")
    if build == "zig/linux-aarch64-gnu/plain-O2":
        # The wrapper was inlined: the memcpy call it left carries the
        # same length through the same pointer.
        site = next(o.address for o in analysis.observations if o.call_name == "memcpy")
    else:
        site = _site_of(analysis, "p_copy_bytes")
    from blint.lib.memsafe.replay import state_before

    pre = state_before(analysis.fixed_point, site, names)
    assert pre.frame_slots[(BUF_OFFSET[build], 1)].desc() == "{7}"
    assert pre.data_slots[(probe, _long_width(build))].desc() == "{5}"
    if build in NO_C_FIXTURE_BUILDS:
        # The wrapper's summary cannot apply at its call on the 32-bit
        # builds: on i386 the outgoing stack slots of a local call have
        # no readable positions, and on armhf the wrapper keeps the
        # conservative effect because memcpy's summary is out of scope.
        # The call takes the conservative rule and forgets the probe.
        after = state_after(analysis.fixed_point, site, names)
        assert (BUF_OFFSET[build], 1) not in after.frame_slots
        assert after.data_slots.get((probe, _long_width(build)), "forgotten") != "{5}"
        return
    after = state_after(analysis.fixed_point, site, names)
    # The write's own footprint: one 64-byte slot over the buffer.
    assert after.frame_slots[(BUF_OFFSET[build], 64)].is_unknown
    assert (BUF_OFFSET[build], 1) not in after.frame_slots
    # The probe the call cannot reach keeps its value, which the
    # conservative effect would have forgotten.
    assert after.data_slots[(probe, 8)].desc() == "{5}"


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_interposable_twin_keeps_the_conservative_effect(build):
    """The default-visibility twin is reached through its PLT stub and
    can be replaced at load time, so its call forgets the probe too."""
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    analysis = _analysis_of(out, parsed, "d_bad_helper_overflow")
    probe = _fixture_symbols(parsed, "g_probe")
    site = _site_of(analysis, "d_copy_bytes")
    from blint.lib.memsafe.replay import state_before

    pre = state_before(analysis.fixed_point, site, names)
    assert pre.data_slots[(probe, _long_width(build))].desc() == "{5}"
    after = state_after(analysis.fixed_point, site, names)
    assert after.data_slots.get((probe, _long_width(build)), "forgotten") != "{5}"


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_upper_bound_helper_never_promises_exact(build):
    """A helper that writes its destination on some paths only gives an
    upper bound: its length parameter names what a write covers, not
    that a write happens."""
    out, parsed, _names = _analysed(build, "binary__bin15_function_summaries")
    summary = _summary_of(out, parsed, "copy_if_flagged")
    if build in NO_LIBRARY_BUILDS:
        # memcpy's summary is out of scope when the build names no
        # library: the helper keeps the conservative effect and names
        # no write at all.
        assert summary.writes == {} and summary.writes_anywhere
        return
    assert dict(summary.writes) == {0: WriteLength.of_argument(2, bound="at-most")}


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_global_writer_keeps_its_global_forgotten(build):
    """A callee that writes a global cannot promise writes-only, and the
    call forgets the global's value."""
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    analysis = _analysis_of(out, parsed, "global_writer_caller")
    cell = _fixture_symbols(parsed, "g_cell")
    callee = _fixture_symbols(parsed, "bump_global")
    site = _site_of(analysis, "bump_global")
    from blint.lib.memsafe.replay import state_before

    pre = state_before(analysis.fixed_point, site, names)
    assert pre.data_slots[(cell, _long_width(build))].desc() == "{7}"
    after = state_after(analysis.fixed_point, site, names)
    assert after.data_slots.get((cell, _long_width(build)), "forgotten") != "{7}"
    # bump_global keeps no writes-only promise, but it still tells its
    # callers that it writes nothing beyond its globals and the heap:
    # the caller's frame keeps its contents across the call.
    # The x86_64 build bumps the global with one ``addq $1, g_cell(%rip)``
    # and the i386 build with ``addl $1, %ecx`` between a load and a
    # store, instructions whose value the engine does not model: the
    # listed store still reads as a global write, not a write anywhere.
    # The armhf build loads, adds and stores with modeled instructions,
    # and a store into data memory breaks the writes-only promise
    # without becoming a write anywhere either.
    summary = out.summaries[callee]
    assert not summary.writes_only_arguments
    assert not summary.writes_anywhere
    assert summary.writes == {}


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_argument_stasher_keeps_the_argument_forgotten(build):
    """A callee that stores its argument into a global lets the object
    be written or freed later, so the call forgets the argument's
    object: no frame slot keeps the value the caller stored."""
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    analysis = _analysis_of(out, parsed, "stash_caller")
    site = _site_of(analysis, "stash")
    from blint.lib.memsafe.replay import state_before

    pre = state_before(analysis.fixed_point, site, names)
    assert any(cell.desc() == "{1}" for cell in pre.frame_slots.values())
    after = state_after(analysis.fixed_point, site, names)
    assert not any(cell.desc() == "{1}" for cell in after.frame_slots.values())


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_callback_caller_keeps_the_conservative_effect(build):
    """A callee that calls through a function pointer may write anything
    the program can reach, so the call forgets the caller's buffer."""
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    analysis = _analysis_of(out, parsed, "callback_caller")
    site = _site_of(analysis, "run_callback")
    from blint.lib.memsafe.replay import state_before

    pre = state_before(analysis.fixed_point, site, names)
    assert any(cell.desc() == "{1}" for cell in pre.frame_slots.values())
    after = state_after(analysis.fixed_point, site, names)
    assert not any(cell.desc() == "{1}" for cell in after.frame_slots.values())


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_recursive_pair_keeps_the_conservative_effect(build):
    """The mutually recursive pair starts from no summary, so each call
    to the other member takes the conservative memory effect; the pair
    settles on summaries whose memory effect is the conservative rule,
    and every call to them keeps it."""
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    ping = _fixture_symbols(parsed, "ping")
    pong = _fixture_symbols(parsed, "pong")
    for member in (ping, pong):
        summary = out.summaries[member]
        assert summary.writes_anywhere and not summary.narrows_memory
        assert summary.writes == {} and not summary.writes_only_arguments
        assert summary.frees == frozenset()
    analysis = _analysis_of(out, parsed, "recursion_caller")
    site = _site_of(analysis, "ping")
    from blint.lib.memsafe.replay import state_before

    pre = state_before(analysis.fixed_point, site, names)
    assert any(cell.desc() == "{1}" for cell in pre.frame_slots.values())
    after = state_after(analysis.fixed_point, site, names)
    assert not any(cell.desc() == "{1}" for cell in after.frame_slots.values())


def test_a_component_that_hits_the_bound_keeps_no_summary(monkeypatch):
    """A component whose summaries are still changing when the bound is
    hit hands out nothing, for any member, and its callers keep the
    conservative effect."""
    from blint.lib.memsafe import summaries

    monkeypatch.setattr(summaries, "MAX_COMPONENT_ITERATIONS", 1)
    build = "zig/linux-x86_64-gnu/plain-O2"
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    for name in ("ping", "pong"):
        address = _fixture_symbols(parsed, name)
        assert out.summaries.get(address) is None
        assert out.summary_status[address] == "component bound"
    # A function that calls nothing of its own settles in its one round.
    assert out.summary_status[_fixture_symbols(parsed, "p_copy_bytes")] == "summarised"


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_a_callee_that_returns_twice_leaves_its_caller_conservative(build):
    """No summary flows through setjmp: the second return arrives with
    whatever the frame held then."""
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    if "wasm" in build:
        pytest.skip("WASI's libc has no setjmp; the control is built everywhere else")
    if build in NO_LIBRARY_BUILDS:
        # The armhf build names no library, so the _setjmp import keeps
        # no API summary and the returns-twice fact never composes: the
        # control this test pins does not exist there.
        pytest.skip("no summary names setjmp on a build that names no library")
    catcher = _fixture_symbols(parsed, "catch_once")
    assert out.summary_status[catcher] == "a callee returns twice"
    analysis = _analysis_of(out, parsed, "after_catch")
    site = _site_of(analysis, "catch_once")
    from blint.lib.memsafe.replay import state_before

    pre = state_before(analysis.fixed_point, site, names)
    assert any(cell.desc() == "{1}" for cell in pre.frame_slots.values())
    after = state_after(analysis.fixed_point, site, names)
    assert not any(cell.desc() == "{1}" for cell in after.frame_slots.values())


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_no_return_composes_and_usually_survives_does_not(build):
    """A function whose paths all end in a call that never comes back
    reads as never returning, and so does its caller; a function that
    only usually aborts keeps its path."""
    out, parsed, _names = _analysed(build, "binary__bin15_function_summaries")
    assert _summary_of(out, parsed, "die_now").never_returns
    assert _summary_of(out, parsed, "stop_here").never_returns
    assert _summary_of(out, parsed, "never_reached").never_returns
    if build in NO_LIBRARY_BUILDS:
        # abort's summary is out of scope when the build names no
        # library: maybe_die keeps no summary, and its caller takes the
        # conservative effect at the call while keeping its path.
        assert out.summaries.get(_fixture_symbols(parsed, "maybe_die")) is None
        assert not _summary_of(out, parsed, "usually_survives").never_returns
        return
    # A function that only usually aborts keeps its path: the abort
    # ends one path, which no caller continues, and the path that comes
    # back writes nothing.
    maybe_die = _summary_of(out, parsed, "maybe_die")
    assert not maybe_die.never_returns
    assert maybe_die.writes == {} and maybe_die.writes_only_arguments and not maybe_die.writes_anywhere
    assert not _summary_of(out, parsed, "usually_survives").never_returns


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_tail_call_carries_the_callee_effects(build):
    """At -O2 the wrapper ends in a tail jump, and its summary carries
    what the callee writes and returns."""
    out, parsed, _names = _analysed(build, "binary__bin15_function_summaries")
    summary = _summary_of(out, parsed, "p_copy_bytes")
    if build in NO_LIBRARY_BUILDS:
        # memcpy's summary is out of scope when the build names no
        # library: the wrapper keeps the conservative effect, so the
        # tail call carries no write fact.
        assert summary.writes == {} and summary.writes_anywhere
        assert not summary.writes_only_arguments
        return
    assert dict(summary.writes) == {0: WriteLength.of_argument(2)}
    assert summary.writes_only_arguments
    if build.endswith("plain-O2"):
        # memcpy returns its destination, which is the wrapper's first
        # parameter: the tail call's return is the wrapper's.
        assert summary.returns.kind == "argument" and summary.returns.argument_position == 0


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_summaries_are_keyed_by_address_on_the_stripped_twin(build):
    """The stripped twin gets the same summaries: the pass works from
    addresses, and the only names it reads are the binary's own."""
    out, parsed, _names = _analysed(build, "binary__bin06_wrappers_alloca", stripped=True)
    summary = _summary_of(out, parsed, "copy_bytes")
    if build in NO_LIBRARY_BUILDS:
        # memcpy's summary is out of scope when the build names no
        # library: the stripped twin's wrapper keeps the conservative
        # effect, exactly as the unstripped build does.
        assert summary.writes == {} and summary.writes_anywhere
        out, parsed, _names = _analysed(build, "binary__bin15_function_summaries", stripped=True)
        wrapper = _summary_of(out, parsed, "p_copy_bytes")
        assert wrapper.writes == {} and wrapper.writes_anywhere
    else:
        assert dict(summary.writes) == {0: WriteLength.of_argument(2)}
        assert summary.writes_only_arguments
        out, parsed, _names = _analysed(build, "binary__bin15_function_summaries", stripped=True)
        assert _summary_of(out, parsed, "p_copy_bytes").writes_only_arguments
    if build in NO_C_FIXTURE_BUILDS:
        pytest.skip("the fixture set carries no c__ build for the 32-bit targets")
    destroy, destroy_parsed, _names = _analysed(build, "c__cwe416_destroy_function", stripped=True)
    address = _fixture_symbols(destroy_parsed, "obj_destroy_null_guard")
    assert destroy.summaries[address].frees == frozenset({0})


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_wrapper_parameter_reaches_memcpy_as_a_parameter(build):
    """Inside the bound wrapper, the destination parameter reaches
    memcpy as a pointer into the parameter's own object, at offset
    zero, which is what the composed length attaches to."""
    out, parsed, names = _analysed(build, "binary__bin15_function_summaries")
    analysis = _analysis_of(out, parsed, "p_copy_bytes")
    # memcpy is an import: the call is found by the name the binary gives it.
    site = next(o.address for o in analysis.observations if o.call_name == "memcpy")

    observation = next(o for o in analysis.observations if o.address == site)
    first = observation.arguments.get(0)
    assert isinstance(first, Pointer) and first.region.kind is RegionKind.PARAM and first.region.key == 0


@pytest.mark.parametrize("build", sorted(BUILDS))
def test_the_pass_reports_its_accounting(build):
    """Every function is accounted: summarised, or with the reason its
    summary was withheld, and the recursion's component is the bound."""
    out, _parsed, _names = _analysed(build, "binary__bin15_function_summaries")
    assert out.summary_status
    assert set(out.summary_status) == set(out.analyses)
    reasons = set(out.summary_status.values())
    assert reasons <= {
        "summarised",
        "no narrowing fact",
        "component bound",
        "a callee returns twice",
        "not fully analysed",
    }, reasons


def test_a_stray_symbol_past_a_target_binds_only_on_arm32():
    """A symbol one byte past a call target binds the call only where
    bit 0 means interworking.

    Only ARM32 symbol addresses carry the Thumb bit. On the other
    architectures a symbol table can hold a one-byte ``sub_`` record
    inside a stub or just past a function, and binding the call to
    that record would hide the import the call names, so the callee
    would keep the conservative memory effect instead of its summary.
    """
    from blint.lib.memsafe.effects import CallSite
    from blint.lib.memsafe.summaries import CallTargets

    parsed = lief.parse(
        f"{FIXTURE_ROOT}/bin/zig/linux-x86_64-gnu/plain-O0/binary__bin01_libc_call_sizes.so"
    )
    targets = CallTargets.from_binary(parsed, {0x1001: 16})
    assert not targets.interworking
    assert targets.bound_function(CallSite(address=0x900, target=0x1000)) is None

    thumb_parsed = lief.parse(
        f"{FIXTURE_ROOT}/bin/gcc/linux-armhf-gnu/plain-O0/binary__bin17_arch_i386_arm32.so"
    )
    # The build is Thumb-2: its function symbols carry bit 0, read off
    # the symbol table here rather than assumed.
    address = next(
        symbol.value for symbol in thumb_parsed.symbols if symbol.name == "arm_cond_call"
    )
    assert address & 1
    thumb_targets = CallTargets.from_binary(thumb_parsed, {address: 16})
    assert thumb_targets.interworking
    assert thumb_targets.bound_function(CallSite(address=0x900, target=address & ~1)) == address

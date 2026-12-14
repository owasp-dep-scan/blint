"""Function summaries: the facts a summary must not claim.

Every case comes from ``bin16_summary_soundness.c`` and reads its
expectation off the C source and the disassembly of each build. The
summaries either keep the conservative memory effect (a write the state
cannot place, a callee that runs program code the summary never saw, an
instruction the engine does not model) or keep the some-path reading (a
free or a copy a conditional tail jump makes on one edge only). The
caller-state checks read the settled fixed point around the call, the
way the detectors will: a value the callee overwrites at run time must
not survive the call.
"""

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.debuginfo.reader import read_debug_info
from blint.lib.memsafe.cfa import read_call_frame_info
from blint.lib.memsafe.effects import CallSummary, WriteLength
from blint.lib.memsafe.engine import call_names_for_binary
from blint.lib.memsafe.replay import state_after, state_before
from blint.lib.memsafe.summaries import (
    _elf_is_executable,
    _elf_symbolic_binding,
    _writes_unlisted_memory,
    analyze_binary,
)

pytestmark = pytest.mark.needs_disassembler

FIXTURE = "binary__bin16_summary_soundness"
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

CASES = [(build, stripped) for build in sorted(BUILDS) for stripped in (False, True)]
CASE_IDS = [f"{build}{'-stripped' if stripped else ''}" for build, stripped in CASES]

# bin16 gates the shapes this file reads on the 64-bit ELF targets:
# the one-instruction jcc forms under __ELF__ && (__x86_64__ ||
# __aarch64__), and the syscall reader, the falls-off-the-end pair,
# the low-half free and the loop free under __linux__ && the same
# pair. The 32-bit builds carry the plain wrappers only, and the
# zig armhf builds name no DT_NEEDED library, so every import's API
# summary is out of scope there and the calls keep the conservative
# effect.
X64_AARCH64_BUILDS = frozenset(
    {
        "zig/linux-x86_64-gnu/plain-O0",
        "zig/linux-x86_64-gnu/plain-O2",
        "zig/linux-aarch64-gnu/plain-O0",
        "zig/linux-aarch64-gnu/plain-O2",
    }
)

_CACHE: dict = {}


def _analysed(build: str, stripped: bool = False):
    """The whole-binary pass over one build, with the unstripped twin's symbols."""
    key = (build, stripped)
    if key not in _CACHE:
        base = "stripped" if stripped else "bin"
        path = f"{FIXTURE_ROOT}/{base}/{build}/{FIXTURE}.so"
        parsed = lief.parse(path)
        meta = parse(path, True)
        names = call_names_for_binary(meta, parsed)
        # The stripped twin has the same code at the same addresses, so
        # the unstripped build names the functions the pass finds.
        symbols = lief.parse(f"{FIXTURE_ROOT}/bin/{build}/{FIXTURE}.so")
        functions = None
        if stripped:
            from blint.lib.memsafe.summaries import LocalFunction

            functions = sorted(
                {
                    s.value: LocalFunction(s.value, s.size, "")
                    for s in symbols.symbols
                    if s.type == lief.ELF.Symbol.TYPE.FUNC and s.value and s.size
                }.values(),
                key=lambda fn: fn.address,
            )
        out = analyze_binary(
            parsed,
            arch_target=BUILDS[build],
            functions=functions,
            call_names=names,
            debug_info=None if stripped else read_debug_info(path, lief_obj=parsed),
            cfi=read_call_frame_info(parsed),
        )
        _CACHE[key] = (out, symbols, names)
    return _CACHE[key]


def _address(symbols, name: str) -> int:
    found = {s.value for s in symbols.symbols if s.name == name and s.value}
    assert len(found) == 1, name
    return next(iter(found))


def _summary(out, symbols, name: str) -> CallSummary | None:
    return out.summaries.get(_address(symbols, name))


def _caller_states(out, symbols, names, caller: str, callee: str):
    """The caller's states just before and just after its one call to ``callee``."""
    analysis = out.analyses[_address(symbols, caller)]
    target = _address(symbols, callee)
    sites = [obs.address for obs in analysis.observations if obs.call_target == target or obs.call_name == callee]
    assert len(sites) == 1, (caller, callee)
    fx = analysis.fixed_point
    return state_before(fx, sites[0], names), state_after(fx, sites[0], names)


def _frame_constants(state) -> list[str]:
    """The constants the frame slots hold, as the domain prints them."""
    if state is None:
        return []
    return sorted(cell.desc() for cell in state.frame_slots.values() if cell.desc().startswith("{"))


def _assert_memory_conservative(summary: CallSummary | None) -> None:
    """No summary at all, or one whose memory effect is the conservative rule."""
    if summary is None:
        return
    assert summary.writes_anywhere
    assert not summary.narrows_memory
    assert summary.writes == {}
    assert not summary.writes_only_arguments


# -- writes the state cannot place --------------------------------------------


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_pointer_stored_for_a_callee_keeps_the_caller_conservative(build, stripped):
    """leak_then_call stores its first parameter in g_leaked, and the
    callee writes through g_leaked: the caller's x is 7 after the call,
    although no write in either summary names it."""
    out, symbols, names = _analysed(build, stripped)
    # The callee's own store through g_leaked lands on no object the
    # state names, so it keeps no memory fact.
    _assert_memory_conservative(_summary(out, symbols, "write_param_and_leaked"))
    _assert_memory_conservative(_summary(out, symbols, "leak_then_call"))
    pre, post = _caller_states(out, symbols, names, "leak_caller", "leak_then_call")
    assert "{5}" in _frame_constants(pre)
    assert "{5}" not in _frame_constants(post)
    assert "{6}" not in _frame_constants(post)


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_selected_store_keeps_both_candidates(build, stripped):
    """store_selected writes through whichever pointer the condition
    picks, so neither x nor y keeps its value at the call."""
    out, symbols, names = _analysed(build, stripped)
    _assert_memory_conservative(_summary(out, symbols, "store_selected"))
    pre, post = _caller_states(out, symbols, names, "selected_caller", "store_selected")
    assert {"{5}", "{6}"} <= set(_frame_constants(pre))
    assert not {"{5}", "{6}"} & set(_frame_constants(post))


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_system_call_keeps_the_conservative_effect(build, stripped):
    """read_by_syscall fills the buffer through an instruction the engine
    does not model, so b[0] does not keep 'x' (120)."""
    if build not in X64_AARCH64_BUILDS:
        # The syscall shape is written for the 64-bit Linux targets
        # alone, so this build carries no such function.
        pytest.skip("the syscall shape is written for the 64-bit Linux targets only")
    out, symbols, names = _analysed(build, stripped)
    _assert_memory_conservative(_summary(out, symbols, "read_by_syscall"))
    pre, post = _caller_states(out, symbols, names, "syscall_caller", "read_by_syscall")
    assert "{120}" in _frame_constants(pre)
    assert "{120}" not in _frame_constants(post)


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_path_that_runs_off_the_end_says_nothing(build, stripped):
    """store_then_fall stores pair[0] and runs on into store_second,
    which stores pair[1]: the function returns, and the code it ran is
    not its own, so it neither never-returns nor names its writes."""
    if build not in X64_AARCH64_BUILDS:
        # The falls-off-the-end pair is written for the 64-bit Linux
        # targets alone, so this build carries no such function.
        pytest.skip("the falls-off-the-end shape is written for the 64-bit Linux targets only")
    out, symbols, names = _analysed(build, stripped)
    summary = _summary(out, symbols, "store_then_fall")
    _assert_memory_conservative(summary)
    assert summary is None or not summary.never_returns
    second = _summary(out, symbols, "store_second")
    assert dict(second.writes) == {0: WriteLength.of_constant(8, offset=8)}
    pre, post = _caller_states(out, symbols, names, "fall_caller", "store_then_fall")
    assert post is not None
    assert "{6}" not in _frame_constants(post)
    if "{6}" in _frame_constants(pre):
        assert "{5}" not in _frame_constants(post)


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_call_the_compiler_trusts_not_to_return_keeps_its_path(build, stripped):
    """halt_through_hook calls a hook the analysis cannot prove never
    returns, then nothing: the function may come back, and so may its
    caller."""
    out, symbols, names = _analysed(build, stripped)
    for name in ("halt_through_hook", "halt_caller"):
        summary = _summary(out, symbols, name)
        assert summary is None or not summary.never_returns
        _assert_memory_conservative(summary)
    _pre, post = _caller_states(out, symbols, names, "halt_caller", "halt_through_hook")
    assert post is not None


# -- formats the callers cannot check ------------------------------------------


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_two_format_parameters_keep_the_conservative_effect(build, stripped):
    """two_formats passes both a and b to printf; the gate can check one
    parameter only, so a caller passing a constant a still gets the
    conservative effect, and z does not keep 5."""
    out, symbols, names = _analysed(build, stripped)
    summary = _summary(out, symbols, "two_formats")
    assert summary is not None
    if build.startswith("zig/linux-armhf"):
        # printf's summary is out of scope when the build names no
        # library: no format fact composes, and the summary keeps the
        # conservative effect.
        assert summary.format is None
    else:
        assert summary.format is not None
        assert summary.format.argument == 0
    _assert_memory_conservative(summary)
    pre, post = _caller_states(out, symbols, names, "two_formats_caller", "two_formats")
    assert "{5}" in _frame_constants(pre)
    assert "{5}" not in _frame_constants(post)


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_format_from_a_writable_global_keeps_the_conservative_effect(build, stripped):
    """global_format reads its format from g_format, which nothing proves
    constant, and passes p as a variadic argument a %n could store to."""
    out, symbols, names = _analysed(build, stripped)
    summary = _summary(out, symbols, "global_format")
    _assert_memory_conservative(summary)
    assert summary is None or summary.format is None
    pre, post = _caller_states(out, symbols, names, "global_format_caller", "global_format")
    assert "{5}" in _frame_constants(pre)
    assert "{5}" not in _frame_constants(post)


# -- effects on one edge only ---------------------------------------------------


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_conditional_tail_jump_frees_on_some_path_only(build, stripped):
    """item_release_if_jcc is 'test; jne item_destroy; ret' (cbnz on
    AArch64): the item is freed only when last is set."""
    out, symbols, _names = _analysed(build, stripped)
    if build not in X64_AARCH64_BUILDS:
        # The jcc form is written for the 64-bit ELF targets alone: the
        # plain conditional call carries the shape on this build.
        if build.startswith("zig/linux-armhf"):
            # free's summary is out of scope when the build names no
            # library: both functions keep the conservative effect,
            # which may free every parameter on some path.
            for name in ("item_destroy", "item_release_if"):
                summary = _summary(out, symbols, name)
                assert summary.frees == frozenset(), name
                assert summary.may_frees == frozenset(range(8)), name
                assert summary.writes_anywhere, name
        else:
            # free's summary composes on i386: item_destroy frees its
            # argument on every path, and the conditional call keeps
            # the some-path reading.
            assert 0 in _summary(out, symbols, "item_destroy").frees
            release = _summary(out, symbols, "item_release_if")
            assert 0 not in release.frees
            assert 0 in release.may_frees
        return
    assert 0 in _summary(out, symbols, "item_destroy").frees
    for name in ("item_release_if", "item_release_if_jcc"):
        summary = _summary(out, symbols, name)
        assert 0 not in summary.frees, name
        assert 0 in summary.may_frees, name


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_conditional_tail_jump_copies_at_most(build, stripped):
    """copy_eight writes exactly eight bytes; the wrappers that call it on
    one edge only promise at most eight."""
    out, symbols, _names = _analysed(build, stripped)
    if build not in X64_AARCH64_BUILDS:
        # The jcc form is written for the 64-bit ELF targets alone: the
        # plain conditional call carries the shape on this build.
        copy_eight = _summary(out, symbols, "copy_eight")
        wrapper = _summary(out, symbols, "copy_eight_if")
        if build.startswith("zig/linux-armhf"):
            # The inlined copy is eight one-byte stores at offsets 0
            # through 7 through the spilled destination, and write
            # entries at different offsets join into one entry whose
            # extent nothing names; the wrapper composes that entry
            # through r0.
            assert set(copy_eight.writes) == {0}
            assert copy_eight.writes[0].constant is None
            assert copy_eight.writes[0].argument is None
            assert copy_eight.writes[0].bound == "at-most"
            assert copy_eight.writes_only_arguments
            assert set(wrapper.writes) == {0}
            assert wrapper.writes[0].offset is None
            assert wrapper.writes[0].constant is None
            assert wrapper.writes[0].argument is None
            assert wrapper.writes_only_arguments
        elif build.endswith("plain-O0"):
            # The copy is two movl stores, at offsets 0 and 4: the same
            # unnamed bound. The wrapper's call puts its argument in the
            # outgoing slot at [esp], the place copy_eight reads its
            # first parameter from, so the unnamed write composes onto
            # the wrapper's own first parameter.
            assert dict(copy_eight.writes) == {
                0: WriteLength.unknown(offset=None, bound="at-most")
            }
            assert copy_eight.writes_only_arguments
            assert set(wrapper.writes) == {0}
            assert wrapper.writes[0].constant is None and wrapper.writes[0].argument is None
            assert wrapper.writes_only_arguments and not wrapper.writes_anywhere
        else:
            # The -O2 build copies with one movsd store of 8 bytes. The
            # wrapper reaches it with a conditional tail jump, which
            # leaves the return address at [esp] and the argument one
            # word above, where copy_eight reads it: at most 8 bytes.
            assert dict(copy_eight.writes) == {0: WriteLength.of_constant(8)}
            assert copy_eight.writes_only_arguments
            assert dict(wrapper.writes) == {0: WriteLength.of_constant(8, bound="at-most")}
            assert wrapper.writes_only_arguments and not wrapper.writes_anywhere
        return
    assert dict(_summary(out, symbols, "copy_eight").writes) == {0: WriteLength.of_constant(8)}
    for name in ("copy_eight_if", "copy_eight_if_jcc"):
        summary = _summary(out, symbols, name)
        assert dict(summary.writes) == {0: WriteLength.of_constant(8, bound="at-most")}, name
        assert summary.writes_only_arguments


# -- guards and loops -------------------------------------------------------------


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_test_of_the_low_half_is_no_null_guard(build, stripped):
    """free_if_low_half skips the free when the low 32 bits of p are
    zero, which a non-NULL pointer can have: a some-path free only."""
    if build not in X64_AARCH64_BUILDS:
        # The low-half free is written for the 64-bit Linux targets
        # alone, so this build carries no such function.
        pytest.skip("the low-half free is written for the 64-bit Linux targets only")
    out, symbols, _names = _analysed(build, stripped)
    summary = _summary(out, symbols, "free_if_low_half")
    assert 0 not in summary.frees
    assert 0 in summary.may_frees


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_free_inside_a_loop_through_the_entry_reaches_the_may_facts(build, stripped):
    """free_on_count_five jumps back to its entry and frees p when the
    count passes five: the free comes in over the back edge."""
    if build not in X64_AARCH64_BUILDS:
        # The loop free is written for the 64-bit Linux targets alone,
        # so this build carries no such function.
        pytest.skip("the loop free is written for the 64-bit Linux targets only")
    out, symbols, _names = _analysed(build, stripped)
    summary = _summary(out, symbols, "free_on_count_five")
    assert 0 not in summary.frees
    assert 0 in summary.may_frees


# -- returns ------------------------------------------------------------------


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_pointer_into_the_argument_is_no_argument_return(build, stripped):
    """skip_four returns p + 4: not the pointer the caller passed."""
    out, symbols, _names = _analysed(build, stripped)
    summary = _summary(out, symbols, "skip_four")
    assert summary is None or summary.returns.kind == "unknown"


@pytest.mark.parametrize(("build", "stripped"), CASES, ids=CASE_IDS)
def test_a_freed_allocation_is_no_fresh_allocation(build, stripped):
    """freed_allocation frees what malloc gave it and returns the
    dangling pointer: no fresh allocation."""
    out, symbols, _names = _analysed(build, stripped)
    summary = _summary(out, symbols, "freed_allocation")
    assert summary is None or summary.returns.kind == "unknown"


# -- binding ------------------------------------------------------------------


def _library_with_dynamic(tag, value):
    """A copy of a fixture shared object with one dynamic entry added."""
    parsed = lief.parse(f"{FIXTURE_ROOT}/bin/zig/linux-x86_64-gnu/plain-O2/{FIXTURE}.so")
    parsed.add(lief.ELF.DynamicEntry(tag, value))
    return parsed


def test_the_fixture_library_is_no_executable():
    parsed = lief.parse(f"{FIXTURE_ROOT}/bin/zig/linux-x86_64-gnu/plain-O2/{FIXTURE}.so")
    assert not _elf_is_executable(parsed)
    assert not _elf_symbolic_binding(parsed)


def test_an_interpreter_does_not_make_a_library_an_executable():
    """glibc's libc.so.6 carries PT_INTERP and is still a library whose
    exported functions LD_PRELOAD can replace."""
    from types import SimpleNamespace

    # lief cannot add a PT_INTERP segment to a built library, so the
    # library is described by the three things the reader looks at.
    library = SimpleNamespace(
        header=SimpleNamespace(file_type=lief.ELF.Header.FILE_TYPE.DYN),
        dynamic_entries=[],
        interpreter="/lib64/ld-linux-x86-64.so.2",
        has_interpreter=True,
    )
    assert not _elf_is_executable(library)


def test_a_pie_marked_df_1_pie_is_an_executable():
    parsed = _library_with_dynamic(lief.ELF.DynamicEntry.TAG.FLAGS_1, 0x08000000)
    assert _elf_is_executable(parsed)


def test_df_1_global_is_no_symbolic_binding():
    """DF_1_GLOBAL is bit 1 of DT_FLAGS_1; symbolic binding is DF_SYMBOLIC
    in DT_FLAGS, or DT_SYMBOLIC."""
    assert not _elf_symbolic_binding(_library_with_dynamic(lief.ELF.DynamicEntry.TAG.FLAGS_1, 0x2))
    assert _elf_symbolic_binding(_library_with_dynamic(lief.ELF.DynamicEntry.TAG.FLAGS, 0x2))
    assert _elf_symbolic_binding(_library_with_dynamic(lief.ELF.DynamicEntry.TAG.SYMBOLIC, 0))


def test_only_unread_and_system_call_instructions_write_unlisted_memory():
    """A store the decoder lists is read by the walk whether or not the
    engine models the instruction's value; an unread instruction lists
    nothing reliable, and a system call lists nothing the kernel writes."""
    from types import SimpleNamespace

    assert _writes_unlisted_memory(SimpleNamespace(parsed=False, mnemonic="vmaskmovps"))
    for mnemonic in ("syscall", "sysenter", "int", "svc", "hvc", "smc"):
        assert _writes_unlisted_memory(SimpleNamespace(parsed=True, mnemonic=mnemonic))
    for mnemonic in ("add", "int3", "vmovdqu", "stp"):
        assert not _writes_unlisted_memory(SimpleNamespace(parsed=True, mnemonic=mnemonic))

"""The library-function table and the summaries it hands the engine.

The rows below were read off the bin14_api_summaries source and each
build's disassembly: the probe global's data slot before and after the
call, the frame slots that survive it, and the return register. The
negative controls hold whatever the table says, so they run the same
way without a provider, which is how origin/main reads them. The
narrowing controls hold only where the manual backs them, so they fail
against a build without the summaries: origin/main forgets the probe
at every call, the conservative way.

The cases that decode or analyse instructions carry
``needs_disassembler``; the table, the format parser and the family
lookups do not.
"""

import textwrap
from pathlib import Path

import lief
import pytest

from blint.lib.abi import SYSV_X86_64
from blint.lib.call_names import is_noreturn_call_name, noreturn_calls
from blint.lib.disassembler import Nyxstone
from blint.lib.memsafe.apis import (
    ApiSummaryProvider,
    ApiTableError,
    format_writes_memory,
    load,
    platform_families,
)
from blint.lib.memsafe.driver import analyze_cfg
from blint.lib.memsafe.effects import allocator_names
from blint.lib.memsafe.isa import decode_function_bytes
from blint.lib.memsafe.replay import state_after, state_before
from blint.lib.memsafe.transfer import TransferContext

FIXTURE_ROOT = "tests/data/memory-safety/bin"

# The committed builds the engine models, with the triple each passes
# the engine and the register the ABI returns in.
BUILDS = {
    "zig/linux-x86_64-gnu/plain-O0": ("x86_64-linux-gnu", "rax"),
    "zig/linux-x86_64-gnu/plain-O2": ("x86_64-linux-gnu", "rax"),
    "zig/linux-aarch64-gnu/plain-O0": ("aarch64-linux-gnu", "x0"),
    "zig/linux-aarch64-gnu/plain-O2": ("aarch64-linux-gnu", "x0"),
}

# Each control: the function, the call the control is about, and the
# probe the call must forget (a soundness control) or keep (a
# narrowing control), as (global symbol, byte offset, width, value set
# before the call). The globals come from each build's symbol table.
SOUNDNESS = (
    ("getopt_globals_forgotten", "getopt", ("g_probe", 0, 8, 7)),
    ("printf_variable_format", "printf", ("g_probe", 0, 8, 8)),
    ("printf_constant_format", "printf", ("g_probe", 0, 8, 9)),
    ("printf_constant_format_percent_n", "printf", ("g_probe", 0, 8, 10)),
    ("fgets_stdin_writes_stream", "fgets", ("g_probe", 0, 8, 11)),
    ("strtol_writes_end_pointer", "strtol", ("g_end", 0, 8, 0)),
    ("wmemset_counts_wide_characters", "wmemset", ("g_wide", 8, 4, 9)),
    ("getaddrinfo_writes_result", "getaddrinfo", ("getaddrinfo_writes_result.result", 0, 8, 0)),
    ("puts_writes_the_stream_buffer", "puts", ("puts_writes_the_stream_buffer.buffer", 0, 1, 0)),
    ("madvise_zeroes_the_page", "madvise", ("g_page", 0, 1, 7)),
)

NARROWING = (
    ("strtol_writes_end_pointer", "strtol", ("g_probe", 0, 8, 12)),
    ("snprintf_constant_format", "snprintf", ("g_probe", 0, 8, 13)),
    ("strlen_writes_nothing", "strlen", ("g_probe", 0, 8, 14)),
)


def _global_slot(build: str, symbol: str, offset: int, width: int) -> tuple[int, int]:
    """The data-slot key of a global, from the build's own symbol table.
    A function's static local is named function.local."""
    parsed = lief.parse(f"{FIXTURE_ROOT}/{build}/binary__bin14_api_summaries.so")
    matches = [s.value for s in parsed.symbols if s.name == symbol and s.value]
    assert len(matches) == 1, (build, symbol)
    return (matches[0] + offset, width)


def _around(build: str, function: str, call: str):
    analysis, call_names = fixture_analysis(build, function)
    site = observation(analysis, call).address
    before = state_before(analysis.fixed_point, site, call_names)
    after = state_after(analysis.fixed_point, site, call_names)
    return analysis, call_names, before, after


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("function,call,probe", SOUNDNESS, ids=[row[0] for row in SOUNDNESS])
def test_bin14_soundness_controls_forget_what_the_call_writes(build, function, call, probe):
    """The call writes the probe, so the value stored before it is not
    known after it: getopt writes the library's globals, a printf writes
    its stream (and through %n), fgets the stream it reads, strtol its
    end pointer, wmemset four wide characters, getaddrinfo its fourth
    argument, puts the buffer setvbuf gave stdout, and madvise zeroes
    the page."""
    symbol, offset, width, value = probe
    slot = _global_slot(build, symbol, offset, width)
    _analysis, _names, before, after = _around(build, function, call)
    assert data_slots(before)[slot] == f"{{{value}}}"
    assert data_slots(after).get(slot, "forgotten") != f"{{{value}}}"


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("build", sorted(BUILDS))
@pytest.mark.parametrize("function,call,probe", NARROWING, ids=[row[0] for row in NARROWING])
def test_bin14_narrowing_controls_keep_what_the_call_cannot_write(build, function, call, probe):
    """strtol, snprintf with a constant format and strlen write nothing
    beyond their named arguments, so a global the call never sees keeps
    its value. Without the summaries every global goes at the call."""
    symbol, offset, width, value = probe
    slot = _global_slot(build, symbol, offset, width)
    _analysis, _names, before, after = _around(build, function, call)
    assert data_slots(before)[slot] == f"{{{value}}}"
    assert data_slots(after)[slot] == f"{{{value}}}"


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("build", sorted(BUILDS))
def test_bin14_strncat_forgets_past_the_count(build):
    """strncat appends after the existing string, so the terminator at
    index 8 is overwritten although the count is 4. At -O2 the compiler
    lowers the call to strlen and a store at the string's end, which
    the engine reads as a store at an unknown offset."""
    slot = _global_slot(build, "g_cat", 8, 1)
    analysis, call_names = fixture_analysis(build, "strncat_appends_after_the_string")
    call = "strlen" if build.endswith("plain-O2") else "strncat"
    site = observation(analysis, call).address
    before = state_before(analysis.fixed_point, site, call_names)
    assert data_slots(before)[slot] == "{0}"
    end = _return_state(analysis, call_names)
    assert data_slots(end).get(slot, "forgotten") != "{0}"


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("build", sorted(BUILDS))
def test_bin14_two_mmap_views_are_not_fresh_objects(build):
    """Two shared views of one file are the same bytes: after storing 1
    through the first and 2 through the second, the first reads 2. The
    engine must not treat either view as a fresh heap object and claim
    the first still holds 1."""
    analysis, call_names = fixture_analysis(build, "mmap_views_alias")
    reg = BUILDS[build][1]
    end = _return_state(analysis, call_names)
    assert end.registers.get(reg) is None or end.registers.get(reg).desc() != "{1}"
    for site in (o.address for o in analysis.observations if o.call_name == "mmap"):
        returned = state_after(analysis.fixed_point, site, call_names).registers.get(reg)
        assert returned is None or not returned.desc().startswith("heap(")


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("build", sorted(BUILDS))
def test_bin14_setjmp_forgets_the_frame(build):
    """setjmp returns a second time from the longjmp with whatever the
    frame held then: the marker stored before the call (23130) is not
    known after it, although nothing escaped."""
    _analysis, _names, before, after = _around(build, "setjmp_returns_twice", "setjmp")
    assert "{23130}" in {value.desc() for value in before.frame_slots.values()}
    assert "{23130}" not in {value.desc() for value in after.frame_slots.values()}


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("build", sorted(BUILDS))
def test_bin14_qsort_callback_forgets_its_global(build):
    """qsort calls the comparator, which writes g_cb_probe: the 0 stored
    before the call is not known after it."""
    slot = _global_slot(build, "g_cb_probe", 0, 8)
    _analysis, _names, before, after = _around(build, "qsort_callback_controls", "qsort")
    held = {key: value for key, value in data_slots(before).items() if key[0] == slot[0]}
    assert set(held.values()) == {"{0}"}
    assert not {key: value for key, value in data_slots(after).items() if key[0] == slot[0]}


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("build", sorted(BUILDS))
def test_bin14_allocation_calls_keep_globals(build):
    """malloc and free write nothing the caller can see, so the global
    keeps its value across each. At -O2 the pair is removed."""
    if build.endswith("plain-O2"):
        analysis, _names = fixture_analysis(build, "malloc_free_keep_globals")
        assert analysis.observations == []
        return
    slot = _global_slot(build, "g_probe", 0, 8)
    reg = BUILDS[build][1]
    _analysis, _names, before, after = _around(build, "malloc_free_keep_globals", "malloc")
    assert data_slots(after)[slot] == "{15}"
    assert after.registers.get(reg).desc().startswith("heap(")
    _analysis, _names, before, after = _around(build, "malloc_free_keep_globals", "free")
    assert data_slots(before)[slot] == "{16}"
    assert data_slots(after)[slot] == "{16}"


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("build", sorted(BUILDS))
def test_bin14_copy_and_return_narrowings(build):
    """memcpy of a constant length forgets exactly those bytes, strcpy
    returns its destination, and err ends the path. The copy and the
    string return are inlined at -O2."""
    reg = BUILDS[build][1]
    analysis, call_names = fixture_analysis(build, "err_ends_the_path")
    site = observation(analysis, "err").address
    assert state_after(analysis.fixed_point, site, call_names) is None
    if build.endswith("plain-O2"):
        for name in ("memcpy_constant_length", "strcpy_return_is_destination"):
            analysis, _names = fixture_analysis(build, name)
            assert analysis.observations == []
        return
    probe = _global_slot(build, "g_probe", 0, 8)
    _analysis, _names, _before, after = _around(build, "memcpy_constant_length", "memcpy")
    # The 64 written bytes are one unknown range from dst; the bytes
    # beyond it, the neighbour object and the probe keep their stores.
    assert after.frame_slots[(-120, 64)].desc() == "unknown512"
    assert after.frame_slots[(-56, 1)].desc() == "{2}"
    assert after.frame_slots[(-25, 1)].desc() == "{3}"
    assert after.frame_slots[(-184, 1)].desc() == "{4}"
    assert after.frame_slots[(-121, 1)].desc() == "{5}"
    assert data_slots(after)[probe] == "{6}"
    assert after.registers.get(reg).desc() == "frame@{-120}"
    _analysis, _names, _before, after = _around(build, "strcpy_return_is_destination", "strcpy")
    assert after.registers.get(reg).desc() == "frame@{-56}"


def _return_state(analysis, call_names):
    """The state before the function's last return instruction."""
    returns = [ins for ins in analysis.fixed_point.instructions if ins.mnemonic in ("ret", "retq")]
    assert returns
    return state_before(analysis.fixed_point, returns[-1].address, call_names)


def test_format_writes_memory_reads_the_one_writing_conversion():
    """%n is the one conversion that stores through an argument; %%
    is the literal sign and a positional form ends in n all the same."""
    assert not format_writes_memory(b"value=%d\n")
    assert not format_writes_memory(b"100%%n")
    assert not format_writes_memory(b"%-08.3ld %*d")
    assert not format_writes_memory(b"hello")
    assert format_writes_memory(b"a%n")
    assert format_writes_memory(b"%2$d and %3$n")
    assert format_writes_memory(b"%*d%n")
    # Every length-modifier and positional spelling still ends in n.
    for spelling in (b"%hhn", b"%Zn", b"%I64n", b"%1$*2$n", b"%.*2$n", b"%wf32n", b"%'-+ #0lln"):
        assert format_writes_memory(spelling), spelling
    # A letter outside the standard set may be a registered conversion
    # whose handler is program code, and a trailing '%' has no letter.
    assert format_writes_memory(b"%W")
    assert format_writes_memory(b"%Y")
    assert format_writes_memory(b"value %")
    assert format_writes_memory(b"%-08")
    assert not format_writes_memory(b"%m %C %S %p %a %%")
    assert not format_writes_memory(b"%w32d %wf64u %f")


def test_the_table_loads_with_a_citation_on_every_entry():
    """The table that ships with blint validates, and every entry
    names the manual page or header that defines it."""
    table = load()
    assert table.entry_count() > 100
    for entry in table.entries:
        assert entry.citation, entry.name
        assert entry.families, entry.name
        assert entry.names, entry.name


def test_a_malformed_entry_is_rejected_with_the_entry_named(tmp_path):
    """A broken entry raises ApiTableError, and the message names the
    entry and the field that broke."""
    good = (
        "    - name: good_function\n"
        "      families: [glibc]\n"
        "      roles: {0: source}\n"
        "      citation: \"man 3 good_function\"\n"
    )

    def broken(extra: str) -> str:
        return f"schema: blint.memsafe.apis/1\nfunctions:\n{good}{extra}"

    path = tmp_path / "broken.yml"

    path.write_text(
        broken("    - name: no_citation\n      families: [glibc]\n"), encoding="utf-8"
    )
    with pytest.raises(ApiTableError) as error:
        load(str(path))
    assert "no_citation" in str(error.value)

    path.write_text(
        broken(
            "    - name: unknown_role\n"
            "      families: [glibc]\n"
            "      roles: {0: destinaion}\n"
            "      citation: \"man 3 unknown_role\"\n"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ApiTableError) as error:
        load(str(path))
    assert "unknown_role" in str(error.value)

    path.write_text(
        broken("    - name: no_family\n      citation: \"man 3 no_family\"\n"),
        encoding="utf-8",
    )
    with pytest.raises(ApiTableError) as error:
        load(str(path))
    assert "no_family" in str(error.value)

    path.write_text(
        broken(
            "    - name: writes_and_conservative\n"
            "      families: [glibc]\n"
            "      writes: {0: {length: {constant: 4}}}\n"
            "      effect: conservative\n"
            "      citation: \"man 3 writes_and_conservative\"\n"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ApiTableError) as error:
        load(str(path))
    assert "writes_and_conservative" in str(error.value)

    twice = (
        "schema: blint.memsafe.apis/1\n"
        "functions:\n"
        "    - name: twice\n"
        "      families: [glibc]\n"
        "      citation: \"man 3 twice\"\n"
        "    - name: other_name\n"
        "      families: [glibc]\n"
        "      names: [twice]\n"
        "      citation: \"man 3 twice\"\n"
    )
    path.write_text(twice, encoding="utf-8")
    with pytest.raises(ApiTableError) as error:
        load(str(path))
    assert "twice" in str(error.value)


def test_an_entry_takes_effect_with_no_code_change(tmp_path):
    """A person adds an entry to a copy of the table and the provider
    hands its summary out, with nothing but the file changed."""
    entry = """\
      - name: demo narrow
        families: [glibc]
        names: [demo_fn]
        roles: {0: destination, 1: source}
        writes: {0: {length: {constant: 8}, bound: exact}}
        writes_only_arguments: true
        citation: "test entry for the extension check"
    """
    table_path = tmp_path / "extended.yml"
    table_path.write_text(_extended_table(entry), encoding="utf-8")
    provider = ApiSummaryProvider(load(str(table_path)), ("glibc",), _FakeReader())
    summary = provider.summary_for(_CallSiteStub(import_name="demo_fn"))
    assert summary is not None
    assert summary.writes[0].constant == 8
    assert summary.writes_only_arguments is True
    # A call the extended table does not name gets None, exactly as
    # before the extension.
    assert provider.summary_for(_CallSiteStub(import_name="unnamed_fn")) is None


def test_entries_are_chosen_by_the_binary_platform_family():
    """The same name resolves to the entry its family reads: glibc on
    the committed Linux build, darwin on the dylib, ucrt on the
    Windows DLL, wasi by name, and musl's and bionic's readings from
    the table directly."""
    linux = lief.parse(f"{FIXTURE_ROOT}/zig/linux-x86_64-gnu/plain-O0/binary__bin14_api_summaries.so")
    assert platform_families(linux) == ("glibc",)
    provider = ApiSummaryProvider.for_binary(linux)
    assert provider.summary_for(_CallSiteStub(import_name="memcpy")) is not None
    assert provider.summary_for(_CallSiteStub(import_name="puts")) is not None
    assert provider.summary_for(_CallSiteStub(import_name="__mingw_printf")) is None
    assert provider.summary_for(_CallSiteStub(import_name="proc_exit")) is None

    dylib = lief.parse(f"{FIXTURE_ROOT}/apple/macos-arm64/plain-O0/binary__bin14_api_summaries.dylib")
    assert platform_families(dylib) == ("darwin", "libcxx")
    provider = ApiSummaryProvider.for_binary(dylib)
    assert provider.summary_for(_CallSiteStub(import_name="strlcpy")) is not None
    assert provider.summary_for(_CallSiteStub(import_name="__assert_rtn")) is not None
    assert provider.summary_for(_CallSiteStub(import_name="__assert_fail")) is None
    assert provider.summary_for(_CallSiteStub(import_name="puts")) is not None

    dll = lief.parse(f"{FIXTURE_ROOT}/zig/windows-x86_64-gnu/plain-O2/binary__bin14_api_summaries.dll")
    assert platform_families(dll) == ("ucrt",)
    provider = ApiSummaryProvider.for_binary(dll)
    assert provider.summary_for(_CallSiteStub(import_name="CoTaskMemAlloc")) is not None
    assert provider.summary_for(_CallSiteStub(import_name="memcpy")) is not None
    assert provider.summary_for(_CallSiteStub(import_name="strlcpy")) is None

    # A build for the mingw family reads the mingw helper entries; the
    # helper lookups go through the table, because the helpers are
    # format functions and a call without a provable format keeps the
    # conservative effect.
    assert load().lookup("__mingw_snprintf", ("mingw",)) is not None
    assert load().lookup("__mingw_snprintf", ("glibc",)) is None

    wasi = ApiSummaryProvider(load(), ("wasi",), _FakeReader())
    assert wasi.summary_for(_CallSiteStub(import_name="proc_exit")) is not None
    assert wasi.summary_for(_CallSiteStub(import_name="fd_write")) is not None
    assert wasi.summary_for(_CallSiteStub(import_name="memcpy")) is not None

    musl = ApiSummaryProvider(load(), ("musl",), _FakeReader())
    assert musl.summary_for(_CallSiteStub(import_name="strlcpy")) is not None
    assert musl.summary_for(_CallSiteStub(import_name="_exit")) is not None

    bionic = ApiSummaryProvider(load(), ("bionic",), _FakeReader())
    assert bionic.summary_for(_CallSiteStub(import_name="memcpy")) is not None


def test_qsort_r_reads_the_two_family_orders():
    """glibc and musl (since 1.2.3) share one order, comparator before
    context. Apple's libc takes the BSD order, context first, so the
    entry does not name darwin."""
    table = load()
    for family in ("glibc", "musl"):
        entry = table.lookup("qsort_r", (family,))
        assert entry.callback_arguments == (3,), family
        assert entry.roles[3] == "callback"
        assert entry.roles[4] == "context"
    assert table.lookup("qsort_r", ("darwin",)) is None


def test_realloc_zero_size_differs_by_family():
    """glibc and the Microsoft runtimes free the block and return
    NULL; musl and Apple's libc return a new minimum-size block."""
    table = load()
    for family in ("glibc", "bionic", "msvcrt", "ucrt", "mingw"):
        assert table.lookup("realloc", (family,)).returns.zero_size == "frees_returns_null", family
    for family in ("musl", "darwin"):
        assert table.lookup("realloc", (family,)).returns.zero_size == "new_block", family


def test_the_no_return_and_allocator_sets_come_from_the_table():
    """The call-name layer reads no-return names from the table and the
    effect step reads the allocator names from it too."""
    table = load()
    assert noreturn_calls() == table.noreturn_names
    assert allocator_names() == table.allocator_names
    # The names the old list carried, and the ones this table adds
    # where the tier-1 corpus calls them, all read as no-return.
    for name in (
        "abort",
        "exit",
        "_exit",
        "__stack_chk_fail",
        "__cxa_throw",
        "pthread_exit",
        "err",
        "errx",
        "_ZSt9terminatev",
    ):
        assert is_noreturn_call_name(name), name
    assert is_noreturn_call_name("abort@GLIBC_2.2.5")
    assert is_noreturn_call_name("__ubsan_handle_type_mismatch_v1_abort")
    assert is_noreturn_call_name("__ubsan_handle_type_mismatch_v1") is False
    assert is_noreturn_call_name("some_other_abort") is False
    for name in ("malloc", "calloc", "realloc", "strdup", "aligned_alloc", "_Znwm"):
        assert name in allocator_names()
    # TerminateProcess returns when the handle names another process.
    assert is_noreturn_call_name("TerminateProcess") is False


@pytest.mark.needs_disassembler
def test_a_stack_position_in_a_summary_takes_the_conservative_effect(tmp_path):
    """A summary whose written position the ABI passes on the stack
    cannot be applied: the whole conservative effect runs, and the
    heap objects the caller handed over are forgotten."""
    entry = """\
      - name: stack writer
        families: [glibc]
        names: [stack_writer_fn]
        roles: {6: destination}
        writes: {6: {length: {constant: 4}, bound: exact}}
        writes_only_arguments: true
        citation: "test entry for the stack-position rule"
    """
    table_path = tmp_path / "stack_entry.yml"
    table_path.write_text(_extended_table(entry), encoding="utf-8")
    provider = ApiSummaryProvider(load(str(table_path)), ("glibc",), _FakeReader())
    summary = provider.summary_for(_CallSiteStub(import_name="stack_writer_fn"))
    assert summary is not None and not summary.writes[6].is_unknown

    instructions = _decoded(TWO_OBJECT_CALLER, {"malloc0": 0x2000, "malloc1": 0x2008, "callee": 0x2010})
    ctx = TransferContext(arch="x86_64", convention=SYSV_X86_64)
    ctx.summary_provider = provider
    # The provider answers from the import name the binary's tables
    # carry for each call instruction, so the assembled caller names
    # its calls the same way, keyed by the call's own address.
    calls = [ins.address for ins in instructions if ins.mnemonic == "call"]
    ctx.import_names = dict(zip(calls, ("malloc", "malloc", "stack_writer_fn"), strict=True))
    analysis = analyze_cfg(
        instructions,
        _one_block_cfg(instructions),
        ctx,
        {0x2000: "malloc", 0x2008: "malloc", 0x2010: "stack_writer_fn"},
    )
    sites = [o for o in analysis.observations if o.call_name == "stack_writer_fn"]
    assert len(sites) == 1
    after = state_after(
        analysis.fixed_point,
        sites[0].address,
        {0x2000: "malloc", 0x2008: "malloc", 0x2010: "stack_writer_fn"},
    )
    assert after is not None
    assert after.heap_slots == {}


@pytest.mark.parametrize(
    "entry,message",
    (
        (
            (
                "    - name: missing write\n      families: [glibc]\n      roles: {0: destination}\n"
                "      writes_only_arguments: true\n      citation: c\n"
            ),
            "'writes' does not name it",
        ),
        (
            (
                "    - name: narrow callback\n      families: [glibc]\n      roles: {0: callback}\n"
                "      callback_arguments: [0]\n      writes_only_arguments: true\n      citation: c\n"
            ),
            "callback",
        ),
        (
            (
                "    - name: narrow twice\n      families: [glibc]\n      returns_twice: true\n"
                "      writes_only_arguments: true\n      citation: c\n"
            ),
            "returns twice",
        ),
        (
            (
                "    - name: narrow globals\n      families: [glibc]\n      globals_written: [errno]\n"
                "      writes_only_arguments: true\n      citation: c\n"
            ),
            "globals",
        ),
        (
            (
                "    - name: twice named\n      families: [glibc]\n      effect: conservative\n      citation: c\n"
                "    - name: twice named\n      families: [musl]\n      effect: conservative\n      citation: c\n"
            ),
            "twice named",
        ),
    ),
    ids=("written-role", "callback", "returns-twice", "globals", "duplicate-name"),
)
def test_the_validator_refuses_a_promise_the_entry_cannot_keep(tmp_path, entry, message):
    """A written role with no write, a narrow entry that calls back into
    the program, returns twice or writes library globals, and two
    entries with one canonical name are all refused when the table loads."""
    path = tmp_path / "rules.yml"
    path.write_text(f"schema: blint.memsafe.apis/1\nfunctions:\n{entry}", encoding="utf-8")
    with pytest.raises(ApiTableError) as error:
        load(str(path))
    assert message in str(error.value)


def test_a_hooked_binary_gets_no_writes_only_promise():
    """A binary that imports an allocation hook, or defines an allocator
    the library's own calls reach, runs its code inside malloc: the
    summary keeps its writes but loses the writes-only promise, so the
    caller's globals go at the call."""
    table = load()
    plain = ApiSummaryProvider(table, ("glibc",), _FakeReader())
    hooked = ApiSummaryProvider(table, ("glibc",), _FakeReader(), hooked=True)
    assert plain.summary_for(_CallSiteStub(import_name="malloc")).writes_only_arguments
    summary = hooked.summary_for(_CallSiteStub(import_name="malloc"))
    assert summary is not None and not summary.writes_only_arguments
    assert {"_ZSt15set_new_handlerPFvvE", "_set_new_handler", "__malloc_hook", "__free_hook"} <= table.hook_names
    assert {"malloc", "free", "_Znwm"} <= table.heap_names
    assert not ApiSummaryProvider.for_binary(
        lief.parse(f"{FIXTURE_ROOT}/zig/linux-x86_64-gnu/plain-O0/binary__bin14_api_summaries.so")
    ).hooked


def test_returns_twice_and_aliasing_allocations():
    """setjmp gets the returns-twice summary on every family that has
    it, and mmap's result is not a fresh heap object."""
    table = load()
    provider = ApiSummaryProvider(table, ("glibc",), _FakeReader())
    assert provider.summary_for(_CallSiteStub(import_name="setjmp")).returns_twice
    assert provider.summary_for(_CallSiteStub(import_name="_setjmp")).returns_twice
    for name in ("mmap", "MapViewOfFile", "HeapReAlloc"):
        assert name not in allocator_names(), name
    summary = provider.summary_for(_CallSiteStub(import_name="mmap"))
    assert summary is None or summary.returns.kind != "allocation"


@pytest.mark.parametrize(
    "interpreter,needed,android,expected",
    (
        ("/lib64/ld-linux-x86-64.so.2", ["libc.so.6"], False, ("glibc",)),
        ("", ["libc.so.6", "libstdc++.so.6"], False, ("glibc", "libstdcxx")),
        ("/lib/ld-musl-x86_64.so.1", ["libc.so"], False, ("musl",)),
        ("", ["libc.so"], False, ("musl",)),
        ("/system/bin/linker64", ["libc.so", "libc++_shared.so"], True, ("bionic", "libcxx")),
        ("", ["libc.so", "libdl.so"], True, ("bionic",)),
        ("/libexec/ld-elf.so.1", ["libc.so.7"], False, ()),
        ("/usr/libexec/ld.so", ["libc.so.97.1"], False, ()),
        ("", ["libc++.so.1", "libc.so.6"], False, ("glibc", "libcxx")),
    ),
    ids=("glibc", "glibc-so", "musl", "musl-so", "bionic", "bionic-so", "freebsd", "openbsd", "libcxx"),
)
def test_elf_families_come_from_the_interpreter_and_needed_libraries(monkeypatch, interpreter, needed, android, expected):
    """glibc only for its own loader or libc.so.6, musl for its loader or
    a plain libc.so without the Android note, and no family for the BSDs."""
    from blint.lib.memsafe import apis

    monkeypatch.setattr(apis, "_elf_needed_libraries", lambda _parsed: (interpreter, needed))
    monkeypatch.setattr(apis, "_has_android_note", lambda _parsed: android)
    linux = lief.parse(f"{FIXTURE_ROOT}/zig/linux-x86_64-gnu/plain-O0/binary__bin14_api_summaries.so")
    assert platform_families(linux) == expected


def test_a_ucrt_entry_matches_the_api_set_forwarders():
    """An entry pinned to ucrtbase.dll also answers a call the import
    table names through an api-ms-win-crt set, which forwards there."""
    from blint.lib.memsafe.apis import _library_matches

    assert _library_matches("ucrtbase.dll", "api-ms-win-crt-heap-l1-1-0.dll")
    assert _library_matches("ucrtbase.dll", "UCRTBASE.DLL")
    assert not _library_matches("ucrtbase.dll", "msvcrt.dll")
    assert not _library_matches("msvcrt.dll", "api-ms-win-crt-heap-l1-1-0.dll")


@pytest.mark.parametrize(
    "path,read_only,writable",
    (
        ("zig/linux-x86_64-gnu/plain-O0/binary__bin14_api_summaries.so", ".rodata", ".bss"),
        ("zig/windows-x86_64-gnu/plain-O2/binary__bin14_api_summaries.dll", ".rdata", ".data"),
        ("apple/macos-arm64/plain-O0/binary__bin14_api_summaries.dylib", "__cstring", "__data"),
    ),
    ids=("elf", "pe", "macho"),
)
def test_the_reader_reads_strings_only_from_read_only_memory(path, read_only, writable):
    """Each format answers writability in virtual addresses: ELF from the
    LOAD segments, PE with the image base added, Mach-O from either
    protection. A string in writable memory is never read."""
    from blint.lib.memsafe.apis import MemoryReader

    parsed = lief.parse(f"{FIXTURE_ROOT}/{path}")
    reader = MemoryReader(parsed)
    base = parsed.optional_header.imagebase if isinstance(parsed, lief.PE.Binary) else 0
    sections = {section.name: section for section in parsed.sections}
    constant = base + sections[read_only].virtual_address
    data = base + sections[writable].virtual_address
    assert reader.is_read_only(constant)
    assert not reader.is_read_only(data)
    assert reader.string_at(data) is None
    assert not reader.is_read_only(0x7FFF_FFFF_0000)


def _extended_table(entry: str) -> str:
    """A copy of the table that ships with blint, with one entry
    appended: the extension a test needs, no code changed."""
    source = Path(load().path).read_text(encoding="utf-8")
    return source + textwrap.indent(textwrap.dedent(entry), "  ")


class _FakeReader:
    """The memory reader a provider test needs: no binary behind it."""

    def string_at(self, address, cap=1024):
        return None

    def is_read_only(self, address):
        return False


class _CallSiteStub:
    """A call site a provider test builds by hand."""

    def __init__(self, import_name, import_library="", argument_addresses=()):
        self.address = 0x1000
        self.target = None
        self.name = import_name
        self.import_name = import_name
        self.import_library = import_library
        self.argument_addresses = argument_addresses


# Both callers allocate two objects, hand one to the callee, and hold
# the other across the call: rbx, r12 and x19, x20 keep the pointers,
# which the ABI promises the callee leaves alone.
TWO_OBJECT_CALLER = """push rbp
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


def _decoded(assembly: str, labels: dict[str, int]):
    raw = Nyxstone("x86_64-linux-gnu").assemble(assembly, address=0x1000, labels=labels)
    return decode_function_bytes(bytes(raw), address=0x1000, arch_target="x86_64-linux-gnu")


def _one_block_cfg(instructions) -> dict:
    start = instructions[0].address
    end = instructions[-1].address + instructions[-1].size
    return {
        "blocks": [{"start": f"{start:#x}", "end": f"{end:#x}"}],
        "edges": [{"src": 0, "dst": 0, "kind": "fallthrough"}],
    }


def fixture_analysis(build: str, name: str):
    """One bin14 function analysed with the debug information a
    binary-level caller passes."""
    suffix = {"zig": ".so"}.get(build.split("/")[0], ".dylib")
    path = f"{FIXTURE_ROOT}/{build}/binary__bin14_api_summaries{suffix}"
    parsed = lief.parse(path)
    symbols = {s.name: s for s in parsed.symbols if s.size and s.name and not s.name.startswith("$")}
    symbol = symbols[name]
    from blint.lib.binary import parse as parse_binary
    from blint.lib.debuginfo.reader import read_debug_info
    from blint.lib.memsafe.cfa import read_call_frame_info
    from blint.lib.memsafe.engine import analyze_function, call_names_for_binary

    meta = parse_binary(path, True)
    call_names = call_names_for_binary(meta, parsed)
    analysis = analyze_function(
        parsed,
        address=symbol.value,
        size=symbol.size,
        arch_target=BUILDS[build][0],
        call_names=call_names,
        name=name,
        debug_info=read_debug_info(path, lief_obj=parsed),
        cfi=read_call_frame_info(parsed),
    )
    assert analysis.converged, (build, name, analysis.reason)
    return analysis, call_names


def observation(analysis, call_name: str):
    """The one observation of ``call_name``, and there is exactly one."""
    found = [o for o in analysis.observations if o.call_name == call_name]
    assert len(found) == 1, call_name
    return found[0]


def data_slots(state) -> dict:
    return {k: v.desc() for k, v in sorted(state.data_slots.items())}

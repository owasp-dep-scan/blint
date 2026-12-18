"""The SVE and SME vector-length facts, on both paths and in the engine.

The vector registers of the Scalable Vector Extension and the SME
streaming mode run at a length the binary does not state: each
instruction names element widths and predicate registers, and how many
elements move decides at run time. The model records what the binary
does state, the vector-length facts of a memory access, and keeps the
width unset, because an access whose reach scales with the vector
length has no byte width. The engine reads such an access as
known-unknown, never as a fixed slot, so a vector load cannot claim a
frame pointer it happens to cover.

The tests cover the two builders (nyxstone's structured result and the
printed text) and the engine's step function, plus the two committed
probes the SVE-capable toolchains built: ``zig-aarch64-sve`` compiled
with ``zig cc -target aarch64-linux-gnu -mcpu=a64fx -O2`` (the SVE
configuration of ``-march=armv8-a+sve``) and ``zig-aarch64-sme`` with
``zig cc -target aarch64-linux-gnu -mcpu=grace -O2`` (the SME
configuration of ``-march=armv9-a+sme``), whose mode switches are
inline assembler because the toolchains here predate the
``arm_streaming`` attribute.
"""

from __future__ import annotations

import dataclasses
from functools import cache

import pytest

from blint.lib.abi import AAPCS64
from blint.lib.memsafe import domain
from blint.lib.memsafe.isa import decode_binary_function, decode_function_bytes, parse_instructions
from blint.lib.memsafe.isa.model import MemoryDirection
from blint.lib.memsafe.state import PTR_WIDTH, AbstractState, Pointer, Region, RegionKind
from blint.lib.memsafe.transfer import TransferContext, step
from tests.test_memsafe_facts_probes import PROBES

pytestmark = pytest.mark.needs_disassembler

ARM = TransferContext(arch="aarch64", convention=AAPCS64)
FRAME = Region(RegionKind.FRAME)
ADDRESS = 0x1000


@cache
def _sve_assembler():
    from blint.lib.disassembler import Nyxstone

    return Nyxstone(target_triple="aarch64-linux-gnu", features="+sve")


def _structured(text: str, features: str = "+sve"):
    """Assemble one SVE instruction and build it through the structured result."""
    raw = bytes(_sve_assembler().assemble(text))
    return decode_function_bytes(raw, address=ADDRESS, arch_target="aarch64-linux-gnu", features=features)[0]


def _text(text: str):
    """Build one instruction from its printed form, as the text path sees it."""
    return parse_instructions([(text, ADDRESS, 4, b"")], arch="aarch64")[0]


def _facts(acc):
    """The vector-length facts of a memory access, as a comparable dict."""
    return {
        "vl_scaled": acc.vl_scaled,
        "vl_unit_divisor": acc.vl_unit_divisor,
        "vl_unit_count": acc.vl_unit_count,
        "displacement_in_vl_units": acc.displacement_in_vl_units,
        "element_addressed": acc.element_addressed,
        "base_is_vector": acc.base_is_vector,
        "index_is_vector": acc.index_is_vector,
        "element_container_bytes": acc.element_container_bytes,
        "width": acc.width,
        "displacement": acc.displacement,
    }


# -- both paths ------------------------------------------------------------


@pytest.mark.parametrize(
    "printed",
    (
        "ld1b { z0.b }, p0/z, [x1]",
        "st1b { z1.b }, p0, [x1]",
        "ld1w { z0.s }, p0/z, [x1]",
    ),
)
def test_contiguous_vector_forms_are_vl_scaled_without_a_width(printed: str) -> None:
    """One vector per active element moves, so no byte width is stated."""
    for ins in (_structured(printed), _text(printed)):
        assert ins.parsed is True, (printed, ins.not_parsed_detail)
        (acc,) = ins.memory
        facts = _facts(acc)
        assert facts["vl_scaled"] is True
        assert facts["width"] is None
        assert facts["vl_unit_count"] == 1
        assert facts["vl_unit_divisor"] == 1
        assert facts["displacement_in_vl_units"] is False
        assert facts["element_addressed"] is False
        # The governing predicate gates the access and is read.
        assert any(r.family.startswith("p") for r in ins.regs_read), printed


def test_multi_vector_forms_count_their_units() -> None:
    """``ld2d`` moves two vectors, still at a length the binary does not state."""
    printed = "ld2d { z0.d, z1.d }, p0/z, [x1]"
    for ins in (_structured(printed), _text(printed)):
        assert ins.parsed is True, ins.not_parsed_detail
        (acc,) = ins.memory
        facts = _facts(acc)
        assert facts["vl_scaled"] is True
        assert facts["vl_unit_count"] == 2
        assert facts["width"] is None
        assert sorted(r.name for r in ins.regs_written) == ["z0.d", "z1.d"]


def test_a_gather_addresses_one_access_per_element() -> None:
    """``ld1d { z0.d }, p0/z, [x0, z0.d]``: each active element loads once.

    The per-element width is stated (8 bytes) but the element count is
    the vector length, so the access stays a known-unknown for the
    engine and the vector index shows in the facts.
    """
    printed = "ld1d { z0.d }, p0/z, [x0, z1.d]"
    structured = _structured(printed)
    text = _text(printed)
    for ins in (structured, text):
        assert ins.parsed is True, ins.not_parsed_detail
        (acc,) = ins.memory
        facts = _facts(acc)
        assert facts["element_addressed"] is True
        assert facts["index_is_vector"] is True
        assert facts["element_container_bytes"] == 8
        assert facts["vl_scaled"] is False
        assert facts["width"] == 8
        assert any(r.family.startswith("z") for r in ins.regs_read), printed


def test_a_vector_base_gathers_through_the_vector_itself() -> None:
    printed = "ld1d { z0.d }, p0/z, [z1.d]"
    for ins in (_structured(printed), _text(printed)):
        assert ins.parsed is True, ins.not_parsed_detail
        (acc,) = ins.memory
        facts = _facts(acc)
        assert facts["element_addressed"] is True
        assert facts["base_is_vector"] is True


def test_the_vector_displacement_stays_in_its_units() -> None:
    """``str z8, [sp, #1, mul vl]``: one vector-length step past the base.

    The displacement cannot become a byte offset, so the model keeps
    the count and the engine reads the address as unknown-offset.
    """
    printed = "str z8, [sp, #1, mul vl]"
    for ins in (_structured(printed), _text(printed)):
        assert ins.parsed is True, ins.not_parsed_detail
        (acc,) = ins.memory
        facts = _facts(acc)
        assert facts["vl_scaled"] is True
        assert facts["displacement_in_vl_units"] is True
        assert facts["width"] is None
        # The byte displacement is deliberately not kept.
        assert facts["displacement"] == 0
        assert sorted(r.name for r in ins.regs_read) == ["sp", "z8"]


def test_the_scalar_spill_of_a_vector_register_scales_with_the_length() -> None:
    """``ldr z8, [sp, #1, mul vl]`` loads a whole vector from the frame."""
    printed = "ldr z8, [sp, #1, mul vl]"
    for ins in (_structured(printed), _text(printed)):
        assert ins.parsed is True, ins.not_parsed_detail
        (acc,) = ins.memory
        facts = _facts(acc)
        assert facts["vl_scaled"] is True
        assert facts["displacement_in_vl_units"] is True
        assert facts["width"] is None


def test_the_broadcast_load_reads_one_fixed_element() -> None:
    """``ld1rd`` copies one stated element to every lane: its width is 8."""
    printed = "ld1rd { z0.d }, p0/z, [x1]"
    for ins in (_structured(printed), _text(printed)):
        assert ins.parsed is True, ins.not_parsed_detail
        (acc,) = ins.memory
        facts = _facts(acc)
        assert facts["width"] == 8
        assert facts["vl_scaled"] is False
        assert facts["element_addressed"] is False


def test_the_vector_prefetch_carries_the_scaling_without_an_access() -> None:
    """``prfb`` names an address in vector-length steps and moves no bytes."""
    printed = "prfb pldl1keep, p0, [x1, #1, mul vl]"
    for ins in (_structured(printed), _text(printed)):
        assert ins.parsed is True, ins.not_parsed_detail
        (acc,) = ins.memory
        assert acc.direction is MemoryDirection.PREFETCH
        assert acc.displacement_in_vl_units is True
        assert ins.memory[0].width is None


def test_the_fixed_width_forms_keep_their_old_records() -> None:
    """Nothing about the scalar forms moved: the regression guards."""
    for ins in (_structured("ldr x0, [sp, #-8]!"), _text("ldr x0, [sp, #-8]!")):
        assert ins.parsed is True
        (acc,) = ins.memory
        assert _facts(acc)["width"] == 8
        assert acc.writeback.value == "pre"
    for ins in (_structured("ldrb w1, [x0, #5]"), _text("ldrb w1, [x0, #5]")):
        (acc,) = ins.memory
        assert _facts(acc)["width"] == 1


# -- the engine ------------------------------------------------------------


def _state_with_frame_pointer(slot_offset: int) -> tuple[AbstractState, Pointer]:
    state = AbstractState()
    state.sp_frame_offset = domain.constant(-64, PTR_WIDTH)
    saved = Pointer(FRAME, domain.constant(slot_offset, PTR_WIDTH))
    state.write_frame_slot(slot_offset, 8, saved)
    return state, saved


def test_a_vector_load_from_the_frame_never_returns_a_frame_pointer() -> None:
    """``ld1b z0.b, p0/z, [x1]`` over a frame slot: the pointer escapes.

    The vector may cover the slot that holds a frame pointer, so the
    engine lets it go where it cannot follow it and the destination
    stays the unknown the load read.
    """
    state, saved = _state_with_frame_pointer(-16)
    state.write_register("x1", Pointer(FRAME, domain.constant(-16, PTR_WIDTH)))
    ins = _structured("ld1b { z0.b }, p0/z, [x1]")
    step(state, ins, ARM)
    content = state.read_register("z0")
    assert isinstance(content, domain.Value)
    assert content.is_unknown
    assert state.read_pointer("z0") is None
    assert None in state.escaped_frame


def test_a_gather_is_refused_the_fixed_slot_rules() -> None:
    """``ld1d ... [x1, z2.d]``: a fixed 8-byte read would hand back the pointer.

    The gather states a per-element width of exactly the pointer size,
    which once read the slot's pointer straight out. The engine refuses
    the fixed-slot rules for it instead: the elements spread over the
    vector length, not over one cell.
    """
    state, _saved = _state_with_frame_pointer(-16)
    state.write_register("x1", Pointer(FRAME, domain.constant(-16, PTR_WIDTH)))
    ins = _structured("ld1d { z0.d }, p0/z, [x1, z2.d]")
    step(state, ins, ARM)
    content = state.read_register("z0")
    assert isinstance(content, domain.Value)
    assert content.is_unknown
    assert state.read_pointer("z0") is None
    assert None in state.escaped_frame


def test_a_vector_store_does_not_claim_a_frame_cell() -> None:
    """``str z8, [sp, #1, mul vl]`` covers an extent the engine cannot name.

    The store empties what its region may reach instead of writing one
    slot, so the saved frame pointer beside it does not survive.
    """
    state, _saved = _state_with_frame_pointer(-16)
    state.write_register("z8", domain.unknown(128))
    ins = _structured("str z8, [sp, #1, mul vl]")
    step(state, ins, ARM)
    assert state.read_frame_slot(-16, 8).is_unknown


def test_a_fixed_load_still_reads_its_pointer_whole() -> None:
    """``ldr x0, [sp, #48]`` keeps the exact-slot rules it always had.

    The entry stack pointer sits 48 bytes below the slot that holds the
    saved frame pointer, and a fixed-width read of exactly that slot
    still hands the pointer back whole.
    """
    state, saved = _state_with_frame_pointer(-16)
    ins = _structured("ldr x0, [sp, #48]")
    step(state, ins, ARM)
    assert state.read_pointer("x0") == saved


# -- the committed probes --------------------------------------------------


def _function_records(binary: str, name: str):
    """Decode one probe function and its printed text, both builders."""
    import lief

    parsed_obj = lief.parse(str(PROBES / binary))
    symbols = [
        s for s in getattr(parsed_obj, "symbols", [])
        if s.name == name and s.size
    ]
    assert symbols, name
    symbol = symbols[0]
    records = decode_binary_function(
        parsed_obj,
        address=symbol.value,
        size=symbol.size,
        arch_target="aarch64-linux-gnu",
    )
    return records


def test_the_sve_probe_decodes_on_both_paths() -> None:
    """The compiled SVE kernel: every vector memory form parses.

    The gather function holds the ``[base, z.d]`` gathers; the copy
    loop holds the contiguous ``ld1b``/``st1b`` at ``mul vl`` offsets.
    The predicate-management instructions around them (``ptrue`` and
    kin) stay unmodelled on purpose: they move no bytes, and the
    conservative step covers them.
    """
    records = _function_records("zig-aarch64-sve", "sve_gather")
    vector = [r for r in records if r.mnemonic.startswith(("ld1", "st1", "prf"))]
    assert vector, "the probe carries no SVE memory instructions"
    for rec in vector:
        assert rec.parsed is True, (rec.mnemonic, rec.not_parsed_detail)
    gathers = [r for r in vector if r.memory and r.memory[0].element_addressed]
    assert gathers, "the probe carries no gathers"
    for rec in gathers:
        acc = rec.memory[0]
        assert acc.index_is_vector is True
        assert acc.element_container_bytes == 8

    copy_records = _function_records("zig-aarch64-sve", "sve_copy")
    vector = [r for r in copy_records if r.mnemonic.startswith(("ld1", "st1"))]
    assert vector
    for rec in vector:
        assert rec.parsed is True, (rec.mnemonic, rec.not_parsed_detail)
    scaled = [r for r in vector if r.memory and r.memory[0].vl_scaled]
    assert scaled, "the contiguous forms carry no vl_scaled"
    stepped = [r for r in vector if r.memory and r.memory[0].displacement_in_vl_units]
    assert stepped, "the copy loop carries no mul vl steps"


def test_the_text_path_sees_the_same_facts_in_the_sve_probe() -> None:
    """The printed lines of the probe decode to the same vector facts."""
    import lief

    parsed_obj = lief.parse(str(PROBES / "zig-aarch64-sve"))
    symbol = next(s for s in parsed_obj.symbols if s.name == "sve_gather" and s.size)
    records = decode_binary_function(
        parsed_obj,
        address=symbol.value,
        size=symbol.size,
        arch_target="aarch64-linux-gnu",
    )
    from blint.lib.disassembler import AARCH64_DISASSEMBLY_FEATURES, Nyxstone

    instance = Nyxstone(target_triple="aarch64-linux-gnu", features=AARCH64_DISASSEMBLY_FEATURES)
    content = bytes(parsed_obj.get_content_from_virtual_address(symbol.value, symbol.size))
    lines = [
        line.strip()
        for line in instance.disassemble(list(content), symbol.value).splitlines()
        if line.strip()
    ]
    # Every AArch64 instruction is four bytes, so the line order pairs
    # with the addresses.
    printed = [
        (assembly, symbol.value + 4 * position, 4, b"")
        for position, assembly in enumerate(lines)
    ]
    text_records = parse_instructions(printed, arch="aarch64")
    assert len(text_records) == len(records)
    for text_record, structured_record in zip(text_records, records):
        if not structured_record.memory:
            continue
        assert text_record.parsed is True, (text_record.mnemonic, text_record.not_parsed_detail)
        (text_acc,) = text_record.memory
        (structured_acc,) = structured_record.memory
        assert _facts(text_acc) == _facts(structured_acc), structured_record.mnemonic


def test_the_sme_probe_decodes_its_mode_switches_and_loop() -> None:
    """The SME probe: smstart and smstop parse without a memory access."""
    records = _function_records("zig-aarch64-sme", "sme_stream_copy")
    switches = [r for r in records if r.mnemonic.startswith(("smstart", "smstop"))]
    assert switches, "the probe carries no SME mode switches"
    for rec in switches:
        assert rec.parsed is True, rec.not_parsed_detail
        assert rec.memory == ()
    vector = [r for r in records if r.mnemonic.startswith(("ld1", "st1"))]
    assert vector
    for rec in vector:
        assert rec.parsed is True, (rec.mnemonic, rec.not_parsed_detail)
        assert rec.memory[0].vl_scaled is True


# -- builder agreement -----------------------------------------------------

WIDE_FEATURES = "+sve,+sme,+sme2,+sve2,+sve2p1,+f64mm,+sme-i16i64,+sme-f64f64"

# One entry per spelling of the SVE, SVE2 and SME memory forms: the
# contiguous, first-fault, non-fault, broadcast, non-temporal, gather,
# scatter and structure forms, the register spills, the SME ZA and ZT0
# transfers and the multi-vector forms with a predicate-as-counter.
AGREEMENT_FORMS = (
    "ld1b {z0.b}, p0/z, [x1]",
    "ld1b {z0.h}, p0/z, [x1]",
    "ld1b {z0.s}, p0/z, [x1, #1, mul vl]",
    "ld1b {z0.d}, p0/z, [x1, x2]",
    "ld1h {z0.s}, p0/z, [x1, x2, lsl #1]",
    "ld1h {z0.d}, p0/z, [x1]",
    "ld1w {z0.d}, p0/z, [x1]",
    "ld1w {z0.s}, p0/z, [x1, x2, lsl #2]",
    "ld1sb {z0.h}, p0/z, [x1]",
    "ld1sb {z0.s}, p0/z, [x1, x2]",
    "ld1sb {z0.d}, p0/z, [x1, #2, mul vl]",
    "ld1sh {z0.s}, p0/z, [x1]",
    "ld1sh {z0.d}, p0/z, [x1, x2, lsl #1]",
    "ld1sw {z0.d}, p0/z, [x1]",
    "ldff1b {z0.b}, p0/z, [x1]",
    "ldff1b {z0.s}, p0/z, [x1, x2]",
    "ldff1h {z0.h}, p0/z, [x1, x2, lsl #1]",
    "ldff1w {z0.s}, p0/z, [x1]",
    "ldff1d {z0.d}, p0/z, [x1, x2, lsl #3]",
    "ldff1sb {z0.h}, p0/z, [x1]",
    "ldff1sh {z0.d}, p0/z, [x1, x2, lsl #1]",
    "ldff1sw {z0.d}, p0/z, [x1]",
    "ldff1w {z0.s}, p0/z, [x1, z1.s, uxtw #2]",
    "ldff1d {z0.d}, p0/z, [x1, z1.d]",
    "ldff1b {z0.d}, p0/z, [z1.d, #3]",
    "ldff1sw {z0.d}, p0/z, [z1.d]",
    "ldnf1b {z0.b}, p0/z, [x1]",
    "ldnf1b {z0.s}, p0/z, [x1, #1, mul vl]",
    "ldnf1sh {z0.d}, p0/z, [x1, #1, mul vl]",
    "ldnf1d {z0.d}, p0/z, [x1]",
    "ld1rqb {z0.b}, p0/z, [x1]",
    "ld1rqb {z0.b}, p0/z, [x1, x2]",
    "ld1rqh {z0.h}, p0/z, [x1, #16]",
    "ld1rqw {z0.s}, p0/z, [x1, x2, lsl #2]",
    "ld1rqd {z0.d}, p0/z, [x1]",
    "ld1rob {z0.b}, p0/z, [x1]",
    "ld1roh {z0.h}, p0/z, [x1, #32]",
    "ld1row {z0.s}, p0/z, [x1]",
    "ld1rod {z0.d}, p0/z, [x1, x2, lsl #3]",
    "ld1rb {z0.b}, p0/z, [x1]",
    "ld1rb {z0.s}, p0/z, [x1, #3]",
    "ld1rh {z0.h}, p0/z, [x1, #2]",
    "ld1rw {z0.s}, p0/z, [x1, #4]",
    "ld1rd {z0.d}, p0/z, [x1, #8]",
    "ld1rsb {z0.h}, p0/z, [x1]",
    "ld1rsb {z0.d}, p0/z, [x1, #1]",
    "ld1rsh {z0.s}, p0/z, [x1, #2]",
    "ld1rsw {z0.d}, p0/z, [x1, #4]",
    "ldnt1b {z0.b}, p0/z, [x1]",
    "ldnt1b {z0.b}, p0/z, [x1, x2]",
    "ldnt1h {z0.h}, p0/z, [x1, #1, mul vl]",
    "ldnt1w {z0.s}, p0/z, [x1, x2, lsl #2]",
    "ldnt1d {z0.d}, p0/z, [x1]",
    "ldnt1b {z0.s}, p0/z, [z1.s, x2]",
    "ldnt1b {z0.d}, p0/z, [z1.d, x2]",
    "ldnt1h {z0.d}, p0/z, [z1.d, x2]",
    "ldnt1w {z0.d}, p0/z, [z1.d, x2]",
    "ldnt1d {z0.d}, p0/z, [z1.d, x2]",
    "ldnt1sb {z0.s}, p0/z, [z1.s, x2]",
    "ldnt1sh {z0.d}, p0/z, [z1.d, x2]",
    "ldnt1sw {z0.d}, p0/z, [z1.d, x2]",
    "stnt1b {z0.b}, p0, [x1]",
    "stnt1h {z0.h}, p0, [x1, x2, lsl #1]",
    "stnt1w {z0.s}, p0, [x1, #1, mul vl]",
    "stnt1b {z0.s}, p0, [z1.s, x2]",
    "stnt1d {z0.d}, p0, [z1.d, x2]",
    "ld1w {z0.s}, p0/z, [x1, z1.s, uxtw #2]",
    "ld1w {z0.s}, p0/z, [x1, z1.s, sxtw #2]",
    "ld1w {z0.d}, p0/z, [x1, z1.d, lsl #2]",
    "ld1w {z0.d}, p0/z, [x1, z1.d]",
    "ld1d {z0.d}, p0/z, [x1, z1.d, lsl #3]",
    "ld1b {z0.s}, p0/z, [x1, z1.s, uxtw]",
    "ld1sb {z0.d}, p0/z, [x1, z1.d]",
    "ld1sh {z0.s}, p0/z, [x1, z1.s, uxtw #1]",
    "ld1sw {z0.d}, p0/z, [x1, z1.d, lsl #2]",
    "ld1w {z0.s}, p0/z, [z1.s, #4]",
    "ld1w {z0.d}, p0/z, [z1.d, #4]",
    "ld1d {z0.d}, p0/z, [z1.d]",
    "ld1b {z0.s}, p0/z, [z1.s, #1]",
    "ld1sb {z0.d}, p0/z, [z1.d, #1]",
    "ld1sh {z0.s}, p0/z, [z1.s]",
    "ld1q {z0.q}, p0/z, [z1.d, x2]",
    "ld1q {z0.q}, p0/z, [z1.d]",
    "st1q {z0.q}, p0, [z1.d, x2]",
    "st1w {z0.s}, p0, [z1.s, #4]",
    "st1d {z0.d}, p0, [x1, z1.d, lsl #3]",
    "st1w {z0.s}, p0, [x1, z1.s, uxtw #2]",
    "st1b {z0.h}, p0, [x1]",
    "st1b {z0.s}, p0, [x1, x2]",
    "st1h {z0.d}, p0, [x1, #1, mul vl]",
    "st1w {z0.d}, p0, [x1]",
    "ld2b {z0.b, z1.b}, p0/z, [x1]",
    "ld2w {z0.s, z1.s}, p0/z, [x1, x2, lsl #2]",
    "ld3d {z0.d, z1.d, z2.d}, p0/z, [x1, #3, mul vl]",
    "ld4h {z0.h-z3.h}, p0/z, [x1, #4, mul vl]",
    "ld2q {z0.q, z1.q}, p0/z, [x1]",
    "st2b {z0.b, z1.b}, p0, [x1]",
    "st3w {z0.s, z1.s, z2.s}, p0, [x1, x2, lsl #2]",
    "st4d {z0.d-z3.d}, p0, [x1, #4, mul vl]",
    "st2q {z0.q, z1.q}, p0, [x1, #2, mul vl]",
    "ldr z0, [x1]",
    "ldr z0, [x1, #3, mul vl]",
    "str z8, [sp, #1, mul vl]",
    "ldr p0, [x1]",
    "ldr p0, [sp, #1, mul vl]",
    "str p0, [sp]",
    "str p0, [sp, #-2, mul vl]",
    "ldr za[w12, 0], [x1]",
    "ldr za[w12, 1], [x1, #1, mul vl]",
    "str za[w12, 0], [sp]",
    "str za[w13, 3], [x1, #3, mul vl]",
    "ld1b {za0h.b[w12, 0]}, p0/z, [x1]",
    "ld1b {za0v.b[w12, 1]}, p0/z, [x1, x2]",
    "ld1h {za1h.h[w12, 0]}, p0/z, [x1, x2, lsl #1]",
    "ld1w {za0h.s[w12, 0]}, p0/z, [sp]",
    "ld1w {za3v.s[w15, 3]}, p1/z, [x1]",
    "ld1d {za1h.d[w13, 0]}, p1/z, [x0]",
    "ld1d {za7v.d[w13, 1]}, p1/z, [x0, x2, lsl #3]",
    "ld1q {za0h.q[w12, 0]}, p0/z, [x1]",
    "st1b {za0h.b[w12, 0]}, p0, [x1]",
    "st1h {za1v.h[w12, 7]}, p0, [x1, x2, lsl #1]",
    "st1w {za0h.s[w12, 0]}, p0, [sp]",
    "st1d {za1h.d[w13, 0]}, p1, [x0]",
    "st1q {za0v.q[w12, 0]}, p0, [x1]",
    "ldr zt0, [x0]",
    "str zt0, [x0]",
    "ld1b {z0.b-z1.b}, pn8/z, [x0]",
    "ld1b {z0.b, z1.b}, pn8/z, [x0, #2, mul vl]",
    "ld1b {z0.b-z3.b}, pn9/z, [x0, x2]",
    "ld1h {z0.h-z1.h}, pn8/z, [x0]",
    "ld1w {z0.s-z3.s}, pn15/z, [x0, #4, mul vl]",
    "ld1d {z0.d-z3.d}, pn8/z, [x0, x2, lsl #3]",
    "st1b {z0.b-z1.b}, pn8, [x0]",
    "st1w {z0.s-z3.s}, pn9, [x0, #4, mul vl]",
    "st1d {z0.d-z1.d}, pn8, [x0, x1, lsl #3]",
    "ldnt1b {z0.b-z1.b}, pn8/z, [x0]",
    "ldnt1w {z0.s-z3.s}, pn8/z, [x0, #4, mul vl]",
    "stnt1d {z0.d-z1.d}, pn8, [x0, #2, mul vl]",
    "ld1w {z0.s, z8.s}, pn8/z, [x0]",
    "ld1b {z1.b, z9.b}, pn8/z, [x0]",
    "st1w {z0.s, z4.s, z8.s, z12.s}, pn8, [x0]",
    "ld1d {z0.d, z8.d}, pn8/z, [x0, #2, mul vl]",
    "ld1b {z0.b}, p0/z, [x1, #-1, mul vl]",
    "ld1b {z0.b}, p0/z, [x1, #0, mul vl]",
    "ld1d {z0.d}, p0/z, [sp, #-8, mul vl]",
    "st1d {z0.d-z3.d}, pn8, [sp, #-4, mul vl]",
    "ldr z31, [sp, #-256, mul vl]",
    "ldr p15, [sp, #255, mul vl]",
    "st1w {z0.s}, p0, [x1, x2, lsl #2]",
    "ld1w {z0.s}, p0/z, [x1, #7, mul vl]",
    "ld1rqb {z0.b}, p0/z, [x1, #-16]",
    "ldnf1sw {z0.d}, p0/z, [x1, #-1, mul vl]",
    "ldr z0, [x1]",
    "str z0, [x1]",
    "ldr p1, [x1, #2, mul vl]",
    "ld1rb {z0.h}, p0/z, [x1, #1]",
)


@cache
def _wide_assembler():
    from blint.lib.disassembler import Nyxstone

    return Nyxstone(target_triple="aarch64-linux-gnu", features=WIDE_FEATURES)


def _structured_wide(text: str):
    raw = bytes(_wide_assembler().assemble(text))
    return decode_function_bytes(
        raw, address=ADDRESS, arch_target="aarch64-linux-gnu", features=WIDE_FEATURES
    )[0]


def _comparable(ins):
    """Everything the engine reads from an instruction, with registers by family."""

    def memory(acc):
        record = dataclasses.asdict(acc)
        for key in ("base", "index", "offset_register", "count_register"):
            if record[key]:
                record[key] = record[key]["family"]
        return record

    return (
        ins.parsed,
        [memory(acc) for acc in ins.memory],
        sorted({reg.family for reg in ins.regs_read}),
        sorted({reg.family for reg in ins.regs_written}),
    )


@pytest.mark.parametrize("printed", AGREEMENT_FORMS)
def test_both_builders_agree_on_every_sve_and_sme_memory_form(printed: str) -> None:
    structured = _structured_wide(printed)
    text = _text(printed)
    assert structured.parsed, structured.not_parsed_detail
    assert text.parsed, text.not_parsed_detail
    assert structured.memory, printed
    assert _comparable(text) == _comparable(structured)


def test_the_text_path_keeps_the_vector_base_with_an_immediate() -> None:
    (acc,) = _text("ld1w { z0.s }, p0/z, [z1.s, #4]").memory
    assert acc.element_addressed and acc.base_is_vector
    assert (acc.element_container_bytes, acc.width, acc.displacement) == (4, 4, 4)


def test_the_text_path_keeps_the_vector_length_unit_count_and_divisor() -> None:
    (spill,) = _text("ldr p0, [sp, #1, mul vl]").memory
    assert (spill.vl_scaled, spill.vl_unit_divisor, spill.vl_displacement) == (True, 8, 1)
    (store,) = _text("str p0, [sp]").memory
    assert (store.vl_scaled, store.vl_unit_divisor) == (True, 8)
    (narrow,) = _text("ld1b { z0.s }, p0/z, [x1, #3, mul vl]").memory
    assert (narrow.vl_unit_divisor, narrow.vl_displacement) == (4, 3)
    (signed,) = _text("ld1sb { z0.h }, p0/z, [x1, x2]").memory
    assert signed.vl_unit_divisor == 2


@pytest.mark.parametrize(
    ("printed", "width"),
    (
        ("ld1rb { z0.s }, p0/z, [x1, #1]", 1),
        ("ld1rh { z0.s }, p0/z, [x1, #2]", 2),
        ("ld1rw { z0.s }, p0/z, [x1, #4]", 4),
        ("ld1rd { z0.d }, p0/z, [x1, #8]", 8),
        ("ld1rsb { z0.d }, p0/z, [x1, #1]", 1),
        ("ld1rqb { z0.b }, p0/z, [x1]", 16),
        ("ld1rod { z0.d }, p0/z, [x1]", 32),
    ),
)
def test_a_broadcast_reads_the_width_its_mnemonic_names(printed: str, width: int) -> None:
    for build in (_text, _structured_wide):
        (acc,) = build(printed).memory
        assert acc.width == width and not acc.vl_scaled


def test_a_gather_element_is_as_wide_as_its_mnemonic_says() -> None:
    for printed, width in (
        ("ld1w { z0.s }, p0/z, [x1, z1.s, uxtw #2]", 4),
        ("ld1sb { z0.d }, p0/z, [x1, z1.d]", 1),
        ("ldnt1sh { z0.d }, p0/z, [z1.d, x2]", 2),
        ("ld1q { z0.q }, p0/z, [z1.d, x2]", 16),
    ):
        (acc,) = _text(printed).memory
        assert acc.element_addressed and acc.width == width


# -- the SME and SVE2 forms in the engine ----------------------------------

FRAME_STORES = (
    "str za[w12, 0], [sp]",
    "st1w { za0h.s[w12, 0] }, p0, [sp]",
    "st1d { za1v.d[w13, 0] }, p1, [sp]",
    "st1q { za0h.q[w12, 0] }, p0, [sp]",
    "str zt0, [sp]",
    "st1b { z0.b-z1.b }, pn8, [sp]",
    "st1w { z0.s-z3.s }, pn9, [sp, #4, mul vl]",
    "stnt1b { z0.b-z1.b }, pn8, [sp]",
    "stnt1w { z0.s }, p0, [sp, #1, mul vl]",
    "stnt1b { z0.s }, p0, [z1.s, x2]",
    "str p0, [sp]",
    "st1b { z0.h }, p0, [sp]",
    "st2w { z0.s, z1.s }, p0, [sp]",
    "st3d { z0.d, z1.d, z2.d }, p0, [sp, #3, mul vl]",
    "st1w { z0.s }, p0, [sp, z1.s, uxtw #2]",
    "st1w { z0.s }, p0, [z1.s, #4]",
    "st1q { z0.q }, p0, [z1.d, x2]",
    "str z8, [sp, #1, mul vl]",
)


@pytest.mark.parametrize("printed", FRAME_STORES)
def test_a_store_to_the_frame_never_leaves_a_stale_frame_pointer(printed: str) -> None:
    """Every store form, on both builders, empties the slot a saved pointer sits in.

    The extent of an SVE or SME store depends on the vector length, so
    the engine has to treat the slot as overwritten; keeping it would
    hand a later load a pointer the program already replaced.
    """
    for build in (_text, _structured_wide):
        state, _saved = _state_with_frame_pointer(-16)
        state.write_register("x1", Pointer(FRAME, domain.constant(-16, PTR_WIDTH)))
        step(state, build(printed), ARM)
        assert state.read_frame_slot(-16, 8).is_unknown, (build.__name__, printed)


FRAME_LOADS = (
    "ldr za[w12, 0], [sp]",
    "ld1w { za0h.s[w12, 0] }, p0/z, [sp]",
    "ld1d { za1h.d[w13, 0] }, p1/z, [sp]",
    "ld1b { z0.b-z1.b }, pn8/z, [sp]",
    "ldff1b { z0.b }, p0/z, [sp, x2]",
    "ldnf1w { z0.s }, p0/z, [sp]",
    "ld1sb { z0.h }, p0/z, [sp]",
    "ldnt1b { z0.b }, p0/z, [sp]",
    "ld3d { z0.d, z1.d, z2.d }, p0/z, [sp]",
)


@pytest.mark.parametrize("printed", FRAME_LOADS)
def test_a_load_from_the_frame_lets_the_saved_pointer_escape(printed: str) -> None:
    for build in (_text, _structured_wide):
        state, _saved = _state_with_frame_pointer(-16)
        step(state, build(printed), ARM)
        assert None in state.escaped_frame, (build.__name__, printed)
        assert state.read_pointer("z0") is None

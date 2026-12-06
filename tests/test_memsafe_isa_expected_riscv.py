"""Hand-checked rows for the RISC-V operand model, run through both builders.

Each row is a reproducer from the reviews or a form a fix touches, with its
fields checked against the RISC-V unprivileged specification, Zicsr chapter
(see ``test_memsafe_isa_expected``).
"""

from __future__ import annotations

import pytest

from blint.lib.memsafe.isa import decode_function_bytes
from blint.lib.memsafe.isa.model import InstructionKind
from tests.test_memsafe_isa_rmp import RV, Row

K = InstructionKind

ROWS: tuple[Row, ...] = (
    # CSRRS/CSRRC with rs1 = x0 and CSRRSI/CSRRCI with uimm = 0 read the CSR
    # and do not write it.
    Row("rv_csrrc_rs1_x0", RV, 0x1000, "73351000", "csrrc a0, fflags, zero", reads=("fflags",), writes=("a0",)),
    Row("rv_csrrci_uimm_0", RV, 0x1000, "73751000", "csrrci a0, fflags, 0", reads=("fflags",), writes=("a0",), imms=(0,)),
    Row("rv_csrrsi_uimm_0", RV, 0x1000, "73650010", "csrrsi a0, sstatus, 0", reads=("sstatus",), writes=("a0",), imms=(0,)),
    Row("rv_csrc_zero", RV, 0x1000, "73302000", "csrc frm, zero", reads=("frm",)),
    Row("rv_csrsi_zero", RV, 0x1000, "73602000", "csrsi frm, 0", reads=("frm",), imms=(0,)),
    # The same forms with a non-zero source do write the CSR.
    Row("rv_csrrs_ra", RV, 0x1000, "73a50010", "csrrs a0, sstatus, ra", reads=("sstatus", "ra"), writes=("a0", "sstatus")),
    Row("rv_csrs_ra", RV, 0x1000, "73a02000", "csrs frm, ra", reads=("ra", "frm"), writes=("frm",)),
    Row("rv_csrsi_sstatus_2", RV, 0x1000, "73600110", "csrsi sstatus, 2", reads=("sstatus",), writes=("sstatus",), imms=(2,)),
    Row("rv_csrrsi_1", RV, 0x1000, "73e50010", "csrrsi a0, sstatus, 1", reads=("sstatus",), writes=("a0", "sstatus"), imms=(1,)),
    # CSRRW with rd = x0 (csrw) does not read the CSR.
    Row("rv_csrw", RV, 0x1000, "73100510", "csrw sstatus, a0", reads=("a0",), writes=("sstatus",)),
    Row("rv_csrrw", RV, 0x1000, "73950510", "csrrw a0, sstatus, a1", reads=("sstatus", "a1"), writes=("a0", "sstatus")),
    # A CSR address LLVM prints as a number is recorded as csr_0x<address>.
    Row("rv_csrrc_unnamed_csr", RV, 0x1000, "73350100", "csrrc a0, 0, sp", reads=("csr_0x0", "sp"), writes=("a0", "csr_0x0")),
    Row("rv_csrrc_extension_csr_sctrdepth", RV, 0x1000, "73b3fd15", "csrrc t1, sctrdepth, s11", reads=("sctrdepth", "s11"), writes=("t1", "sctrdepth")),
    # Pseudoinstructions that hide the CSR.
    Row("rv_fsflagsi", RV, 0x1000, "73d51100", "fsflagsi a0, 3", reads=("fflags",), writes=("a0", "fflags"), imms=(3,)),
    # jal and jalr: the link register is written; the alias forms hide it.
    Row("rv_jal_ra", RV, 0x1000, "ef008000", "jal 8", K.CALL, writes=("ra",), imms=(8,), target=0x1008),
    Row("rv_jal_t0", RV, 0x1000, "ef028000", "jal t0, 8", K.CALL, writes=("t0",), imms=(8,), target=0x1008),
    Row("rv_jalr_ra_disp", RV, 0x1000, "e7008500", "jalr 8(a0)", K.INDIRECT_CALL, reads=("a0",), writes=("ra",), imms=(8,)),
    Row("rv_jalr_t0_disp", RV, 0x1000, "e7028500", "jalr t0, 8(a0)", K.INDIRECT_CALL, reads=("a0",), writes=("t0",), imms=(8,)),
    # A jalr whose base is x0 jumps to the immediate itself (with bit 0
    # cleared): a direct jump, or a direct call when it writes a link register.
    Row("rv_jalr_x0_base_ra", RV, 0x1000, "e7000000", "jalr zero", K.CALL, writes=("ra",), imms=(), target=0),
    Row("rv_jalr_x0_base_t0", RV, 0x1000, "e7020000", "jalr t0, zero", K.CALL, writes=("t0",), imms=(), target=0),
    Row("rv_jr_x0_base", RV, 0x1000, "67000000", "jr zero", K.JUMP, imms=(), target=0),
    Row("rv_jalr_x0_base_disp", RV, 0x1000, "e7008000", "jalr 8(zero)", K.CALL, writes=("ra",), imms=(8,), target=8),
    Row("rv_jr_x0_base_odd_disp", RV, 0x1000, "67009000", "jr 9(zero)", K.JUMP, imms=(9,), target=8),
    # The return hint looks at the registers only, not at the displacement.
    Row("rv_jr_ra_disp", RV, 0x1000, "67808000", "jr 8(ra)", K.RETURN, reads=("ra",), imms=(8,)),
    # cycleh, timeh and instreth exist only on RV32; on RV64 the addresses
    # are unnamed and the printer gives the number.
    Row("rv_csrr_0xc80", RV, 0x1000, "732500c8", "csrr a0, 3200", reads=("csr_0xc80",), writes=("a0",)),
    Row("rv_csrr_0xc81", RV, 0x1000, "732510c8", "csrr a0, 3201", reads=("csr_0xc81",), writes=("a0",)),
    Row("rv_csrr_0xc82", RV, 0x1000, "732520c8", "csrr a0, 3202", reads=("csr_0xc82",), writes=("a0",)),
    # FP instructions that round read frm when no static mode is encoded,
    # and the ones that can raise an exception flag write fflags.
    Row("rv_fadd_d_dynamic", RV, 0x1000, "53f5c502", "fadd.d fa0, fa1, fa2", reads=("fa1", "fa2", "frm"), writes=("fa0", "fflags")),
    Row("rv_fadd_d_rtz", RV, 0x1000, "5395c502", "fadd.d fa0, fa1, fa2, rtz", reads=("fa1", "fa2"), writes=("fa0", "fflags")),
    Row("rv_fsgnj_d_no_environment", RV, 0x1000, "5385c522", "fsgnj.d fa0, fa1, fa2", reads=("fa1", "fa2"), writes=("fa0",)),
    Row("rv_feq_d_flags_only", RV, 0x1000, "53a5c5a2", "feq.d a0, fa1, fa2", reads=("fa1", "fa2"), writes=("a0", "fflags")),
    Row("rv_fcvt_w_d_dynamic", RV, 0x1000, "53f505c2", "fcvt.w.d a0, fa1", reads=("fa1", "frm"), writes=("a0", "fflags")),
    Row("rv_fmv_x_d_no_environment", RV, 0x1000, "538505e2", "fmv.x.d a0, fa1", reads=("fa1",), writes=("a0",)),
    Row("rv_fmax_d_flags_only", RV, 0x1000, "5395c52a", "fmax.d fa0, fa1, fa2", reads=("fa1", "fa2"), writes=("fa0", "fflags")),
    Row("rv_fsqrt_d_dynamic", RV, 0x1000, "53f5055a", "fsqrt.d fa0, fa1", reads=("fa1", "frm"), writes=("fa0", "fflags")),
    # Widening to double is exact, so it reads no rounding mode.
    Row("rv_fcvt_d_s_flags_only", RV, 0x1000, "53850542", "fcvt.d.s fa0, fa1", reads=("fa1",), writes=("fa0", "fflags")),
)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize("raw_hex", ["538505d2", "538515d2"])
def test_exact_int_to_double_conversion_writes_no_exception_flag(raw_hex: str, source: str) -> None:
    """fcvt.d.w and fcvt.d.wu are exact: no rounding mode is read, no flag is raised."""
    (ins,) = decode_function_bytes(
        bytes.fromhex(raw_hex),
        address=0x1000,
        arch_target="riscv64-unknown-linux-gnu",
        source=source,
    )
    assert ins.parsed
    assert [r.name for r in ins.regs_read] == ["a1"]
    assert [r.name for r in ins.regs_written] == ["fa0"]

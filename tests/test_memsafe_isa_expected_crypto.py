"""Hand-checked rows for the cryptography extensions, run through both builders.

Every row's bytes come from ``llvm-mc`` 23, which assembled the research
tables' instructions for the extension set each one requires
(``-triple=aarch64`` with the AES, SHA, SM4, SVE2 and ``sve-aes2`` features,
``-triple=armv8a`` and ``-triple=thumbv8a``, ``-triple=riscv64`` with the
scalar and vector cryptography extensions, ``-triple=powerpc64le``), and
each field is checked against the Arm Architecture Reference Manual, the
RISC-V cryptography specification and the MIPS64 manual (see
``test_memsafe_isa_expected``). The ``text`` column is the line the
installed nyxstone disassembles those bytes back to: llvm-mc's
``--output-asm-variant=1`` printer attaches an Advanced SIMD arrangement to
the mnemonic (``aese.16b v0, v1``) where nyxstone attaches it to the
operands (``aese v0.16b, v1.16b``). The MIPS64 COP2 rows and the forms the
model does not carry yet run in the dedicated functions and tables at the
bottom.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blint.lib.memsafe.isa import decode_function_bytes, normalize_arch
from tests.test_memsafe_isa_arm import a64, arm, thumb
from tests.test_memsafe_isa_rmp import MIPS64BE, PPC, RV, Row

pytestmark = pytest.mark.needs_disassembler

_ADDR = 0x1000
_A64 = "aarch64-linux-gnu"

# fmt: off
ROWS: tuple = (
    # aarch64: the Advanced SIMD AES rounds read and update the state in
    # their first register; aesmc and aesimc compute a fresh result from the
    # second operand alone.
    a64("crypto_aese", "2048284e", "aese v0.16b, v1.16b",
        reads=("v0", "v1"), writes=("v0",), imms=()),
    a64("crypto_aesd", "2058284e", "aesd v0.16b, v1.16b",
        reads=("v0", "v1"), writes=("v0",), imms=()),
    a64("crypto_aesmc", "2068284e", "aesmc v0.16b, v1.16b",
        reads=("v1",), writes=("v0",), imms=()),
    a64("crypto_aesimc", "2078284e", "aesimc v0.16b, v1.16b",
        reads=("v1",), writes=("v0",), imms=()),
    # pmull keeps its destination fresh in every arrangement.
    a64("crypto_pmull_1q", "20e0e20e", "pmull v0.1q, v1.1d, v2.1d",
        reads=("v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_pmull2_1q", "20e0e24e", "pmull2 v0.1q, v1.2d, v2.2d",
        reads=("v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_pmull_8h", "20e0220e", "pmull v0.8h, v1.8b, v2.8b",
        reads=("v1", "v2"), writes=("v0",), imms=()),
    # The SVE 128-bit polynomial multiply keeps the destination fresh, and
    # irg seeds a pointer with the modifier register; the two-register alias
    # hides its SP default, which neither the printer nor the fork carries.
    a64("crypto_pmullb_q", "20680245", "pmullb z0.q, z1.d, z2.d",
        reads=("z1", "z2"), writes=("z0",), imms=()),
    a64("crypto_pmullt_q", "206c0245", "pmullt z0.q, z1.d, z2.d",
        reads=("z1", "z2"), writes=("z0",), imms=()),
    a64("crypto_irg", "2010df9a", "irg x0, x1",
        reads=("x1",), writes=("x0",), imms=()),
    # The SHA-1, SHA-256 and SHA-512 combine and schedule forms accumulate
    # into their first register; the printer spells q0, s1 and the v2
    # arrangement on one line.
    a64("crypto_sha1c", "2000025e", "sha1c q0, s1, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sha1p", "2010025e", "sha1p q0, s1, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sha1m", "2020025e", "sha1m q0, s1, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    # sha1h runs the fixed rotate of a 32-bit lane: a narrow write that
    # zeroes the rest of v0.
    a64("crypto_sha1h", "2008285e", "sha1h s0, s1",
        reads=("v1",), writes=("v0",), zero_extended=("v0",), imms=()),
    a64("crypto_sha1su0", "2030025e", "sha1su0 v0.4s, v1.4s, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sha1su1", "2018285e", "sha1su1 v0.4s, v1.4s",
        reads=("v0", "v1"), writes=("v0",), imms=()),
    a64("crypto_sha256h", "2040025e", "sha256h q0, q1, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sha256h2", "2050025e", "sha256h2 q0, q1, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sha256su0", "2028285e", "sha256su0 v0.4s, v1.4s",
        reads=("v0", "v1"), writes=("v0",), imms=()),
    a64("crypto_sha256su1", "2060025e", "sha256su1 v0.4s, v1.4s, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sha512h", "208062ce", "sha512h q0, q1, v2.2d",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sha512h2", "208462ce", "sha512h2 q0, q1, v2.2d",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sha512su0", "2080c0ce", "sha512su0 v0.2d, v1.2d",
        reads=("v0", "v1"), writes=("v0",), imms=()),
    a64("crypto_sha512su1", "208862ce", "sha512su1 v0.2d, v1.2d, v2.2d",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    # The SHA-3 helpers and SM4's key schedule write a fresh result.
    a64("crypto_eor3", "200c02ce", "eor3 v0.16b, v1.16b, v2.16b, v3.16b",
        reads=("v1", "v2", "v3"), writes=("v0",), imms=()),
    a64("crypto_rax1", "208c62ce", "rax1 v0.2d, v1.2d, v2.2d",
        reads=("v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_xar", "202882ce", "xar v0.2d, v1.2d, v2.2d, #10",
        reads=("v1", "v2"), writes=("v0",), imms=(10,)),
    a64("crypto_bcax", "200c22ce", "bcax v0.16b, v1.16b, v2.16b, v3.16b",
        reads=("v1", "v2", "v3"), writes=("v0",), imms=()),
    a64("crypto_sm3ss1", "200c42ce", "sm3ss1 v0.4s, v1.4s, v2.4s, v3.4s",
        reads=("v1", "v2", "v3"), writes=("v0",), imms=()),
    # SM3's tt forms read v0 as the state they overwrite and index v2's lane.
    a64("crypto_sm3tt1a", "209042ce", "sm3tt1a v0.4s, v1.4s, v2.s[1]",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sm3tt1b", "209442ce", "sm3tt1b v0.4s, v1.4s, v2.s[1]",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sm3tt2a", "209842ce", "sm3tt2a v0.4s, v1.4s, v2.s[1]",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sm3tt2b", "209c42ce", "sm3tt2b v0.4s, v1.4s, v2.s[1]",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sm3partw1", "20c062ce", "sm3partw1 v0.4s, v1.4s, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sm3partw2", "20c462ce", "sm3partw2 v0.4s, v1.4s, v2.4s",
        reads=("v0", "v1", "v2"), writes=("v0",), imms=()),
    a64("crypto_sm4e", "2084c0ce", "sm4e v0.4s, v1.4s",
        reads=("v0", "v1"), writes=("v0",), imms=()),
    a64("crypto_sm4ekey", "20c862ce", "sm4ekey v0.4s, v1.4s, v2.4s",
        reads=("v1", "v2"), writes=("v0",), imms=()),
    # The SVE forms: z registers keep their own families.
    a64("crypto_sve_aese", "20e02245", "aese z0.b, z0.b, z1.b",
        reads=("z0", "z1"), writes=("z0",), imms=()),
    a64("crypto_sve_aesd", "20e42245", "aesd z0.b, z0.b, z1.b",
        reads=("z0", "z1"), writes=("z0",), imms=()),
    a64("crypto_sve_aesmc", "00e02045", "aesmc z0.b, z0.b",
        reads=("z0",), writes=("z0",), imms=()),
    a64("crypto_sve_aesimc", "00e42045", "aesimc z0.b, z0.b",
        reads=("z0",), writes=("z0",), imms=()),
    a64("crypto_sve_sm4e", "20e02345", "sm4e z0.s, z0.s, z1.s",
        reads=("z0", "z1"), writes=("z0",), imms=()),
    a64("crypto_sve_sm4ekey", "20f02245", "sm4ekey z0.s, z1.s, z2.s",
        reads=("z1", "z2"), writes=("z0",), imms=()),
    a64("crypto_sve_rax1", "20f42245", "rax1 z0.d, z1.d, z2.d",
        reads=("z1", "z2"), writes=("z0",), imms=()),
    a64("crypto_sve_eor3", "40382104", "eor3 z0.d, z0.d, z1.d, z2.d",
        reads=("z0", "z1", "z2"), writes=("z0",), imms=()),
    a64("crypto_sve_bcax", "40386104", "bcax z0.d, z0.d, z1.d, z2.d",
        reads=("z0", "z1", "z2"), writes=("z0",), imms=()),
    a64("crypto_sve_xar", "2034f604", "xar z0.d, z0.d, z1.d, #10",
        reads=("z0", "z1"), writes=("z0",), imms=(10,)),
    # The sve-aes2 pair forms accumulate into both registers of the pair.
    a64("crypto_sve_pmlal", "40fc2345", "pmlal { z0.q, z1.q }, z2.d, z3.d",
        reads=("z0", "z1", "z2", "z3"), writes=("z0", "z1"), imms=()),
    a64("crypto_sve_aese_pair", "40e82245", "aese { z0.b, z1.b }, { z0.b, z1.b }, z2.q[0]",
        reads=("z0", "z1", "z2"), writes=("z0", "z1"), imms=()),
    # FEAT_RNG: the random number registers read through mrs write x0.
    a64("crypto_rnd", "00243bd5", "mrs x0, RNDR", writes=("x0",), imms=()),
    a64("crypto_rndrrs", "20243bd5", "mrs x0, RNDRRS", writes=("x0",), imms=()),
    # The checksum and pointer-authentication forms the research tables list
    # beside the cryptography extensions; neither is one itself.
    a64("crypto_crc32cx", "205cc29a", "crc32cx w0, w1, x2",
        reads=("x1", "x2"), writes=("x0",), zero_extended=("x0",), imms=()),
    a64("crypto_pacia", "2000c1da", "pacia x0, x1",
        reads=("x0", "x1"), writes=("x0",), imms=()),
    # arm32: the AES rounds read and update q0, aesmc and aesimc write a
    # fresh one; vmull keeps its destination fresh; the SHA forms
    # accumulate into q0 and sha1h writes a fresh one.
    arm("crypto_aese_arm", "0203b0f3", "aese.8 q0, q1",
        reads=("q0", "q1"), writes=("q0",), imms=()),
    arm("crypto_aesd_arm", "4203b0f3", "aesd.8 q0, q1",
        reads=("q0", "q1"), writes=("q0",), imms=()),
    arm("crypto_aesmc_arm", "8203b0f3", "aesmc.8 q0, q1",
        reads=("q1",), writes=("q0",), imms=()),
    arm("crypto_aesimc_arm", "c203b0f3", "aesimc.8 q0, q1",
        reads=("q1",), writes=("q0",), imms=()),
    arm("crypto_vmull_p64", "020ea1f2", "vmull.p64 q0, d1, d2",
        reads=("q0", "q1"), writes=("q0",), imms=()),
    arm("crypto_vmull_p8", "020e81f2", "vmull.p8 q0, d1, d2",
        reads=("q0", "q1"), writes=("q0",), imms=()),
    arm("crypto_sha1c_arm", "440c02f2", "sha1c.32 q0, q1, q2",
        reads=("q0", "q1", "q2"), writes=("q0",), imms=()),
    arm("crypto_sha1p_arm", "440c12f2", "sha1p.32 q0, q1, q2",
        reads=("q0", "q1", "q2"), writes=("q0",), imms=()),
    arm("crypto_sha1m_arm", "440c22f2", "sha1m.32 q0, q1, q2",
        reads=("q0", "q1", "q2"), writes=("q0",), imms=()),
    arm("crypto_sha1h_arm", "c202b9f3", "sha1h.32 q0, q1",
        reads=("q1",), writes=("q0",), imms=()),
    arm("crypto_sha1su0_arm", "440c32f2", "sha1su0.32 q0, q1, q2",
        reads=("q0", "q1", "q2"), writes=("q0",), imms=()),
    arm("crypto_sha1su1_arm", "8203baf3", "sha1su1.32 q0, q1",
        reads=("q0", "q1"), writes=("q0",), imms=()),
    arm("crypto_sha256h_arm", "440c02f3", "sha256h.32 q0, q1, q2",
        reads=("q0", "q1", "q2"), writes=("q0",), imms=()),
    arm("crypto_sha256h2_arm", "440c12f3", "sha256h2.32 q0, q1, q2",
        reads=("q0", "q1", "q2"), writes=("q0",), imms=()),
    arm("crypto_sha256su0_arm", "c203baf3", "sha256su0.32 q0, q1",
        reads=("q0", "q1"), writes=("q0",), imms=()),
    arm("crypto_sha256su1_arm", "440c22f3", "sha256su1.32 q0, q1, q2",
        reads=("q0", "q1", "q2"), writes=("q0",), imms=()),
    thumb("crypto_aese_thumb", "b0ff0203", "aese.8 q0, q1",
        reads=("q0", "q1"), writes=("q0",), imms=()),
    thumb("crypto_vmull_p64_thumb", "a1ef020e", "vmull.p64 q0, d1, d2",
        reads=("q0", "q1"), writes=("q0",), imms=()),
    thumb("crypto_sha256h_thumb", "02ff440c", "sha256h.32 q0, q1, q2",
        reads=("q0", "q1", "q2"), writes=("q0",), imms=()),
    # riscv64: the scalar Zkn forms read and write the general registers,
    # and the CSR form swaps seed with x0, which never reads.
    Row("rv_crypto_aes64es", RV, _ADDR, "3385c532", "aes64es a0, a1, a2",
        reads=("a1", "a2"), writes=("a0",)),
    Row("rv_crypto_aes64esm", RV, _ADDR, "3385c536", "aes64esm a0, a1, a2",
        reads=("a1", "a2"), writes=("a0",)),
    Row("rv_crypto_aes64ds", RV, _ADDR, "3385c53a", "aes64ds a0, a1, a2",
        reads=("a1", "a2"), writes=("a0",)),
    Row("rv_crypto_aes64dsm", RV, _ADDR, "3385c53e", "aes64dsm a0, a1, a2",
        reads=("a1", "a2"), writes=("a0",)),
    Row("rv_crypto_aes64ks2", RV, _ADDR, "3385c57e", "aes64ks2 a0, a1, a2",
        reads=("a1", "a2"), writes=("a0",)),
    Row("rv_crypto_aes64im", RV, _ADDR, "13950530", "aes64im a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_aes64ks1i", RV, _ADDR, "13951531", "aes64ks1i a0, a1, 1",
        reads=("a1",), writes=("a0",), imms=(1,)),
    Row("rv_crypto_sha256sig0", RV, _ADDR, "13952510", "sha256sig0 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sha256sig1", RV, _ADDR, "13953510", "sha256sig1 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sha256sum0", RV, _ADDR, "13950510", "sha256sum0 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sha256sum1", RV, _ADDR, "13951510", "sha256sum1 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sha512sig0", RV, _ADDR, "13956510", "sha512sig0 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sha512sig1", RV, _ADDR, "13957510", "sha512sig1 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sha512sum0", RV, _ADDR, "13954510", "sha512sum0 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sha512sum1", RV, _ADDR, "13955510", "sha512sum1 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sm3p0", RV, _ADDR, "13958510", "sm3p0 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_sm3p1", RV, _ADDR, "13959510", "sm3p1 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_brev8", RV, _ADDR, "13d57568", "brev8 a0, a1",
        reads=("a1",), writes=("a0",)),
    Row("rv_crypto_csrrw_seed", RV, _ADDR, "73155001", "csrrw a0, seed, zero",
        reads=("seed",), writes=("a0", "seed")),
    # ppc64le: the Power ISA cryptography forms. The AES cipher and S-box
    # forms (the AES category), the SHA-2 message schedule forms, the
    # polynomial multiplies and vpermxor read their source vectors and
    # write the result into the first register; the vector registers
    # print as bare numbers and the model spells them the way the fork
    # names them, as Altivec VRs here.
    Row("ppc_crypto_vcipher", PPC, 0x10000, "08150110", "vcipher 0, 1, 2",
        reads=("v1", "v2"), writes=("v0",)),
    Row("ppc_crypto_vcipherlast", PPC, 0x10000, "09150110", "vcipherlast 0, 1, 2",
        reads=("v1", "v2"), writes=("v0",)),
    Row("ppc_crypto_vncipher", PPC, 0x10000, "48150110", "vncipher 0, 1, 2",
        reads=("v1", "v2"), writes=("v0",)),
    Row("ppc_crypto_vncipherlast", PPC, 0x10000, "49150110", "vncipherlast 0, 1, 2",
        reads=("v1", "v2"), writes=("v0",)),
    Row("ppc_crypto_vsbox", PPC, 0x10000, "c8050110", "vsbox 0, 1",
        reads=("v1",), writes=("v0",)),
    # The vshasigma forms carry the message/round flag and the shift as
    # two immediates.
    Row("ppc_crypto_vshasigmaw", PPC, 0x10000, "827e0110", "vshasigmaw 0, 1, 0, 15",
        reads=("v1",), writes=("v0",), imms=(0, 15)),
    Row("ppc_crypto_vshasigmad", PPC, 0x10000, "c2860110", "vshasigmad 0, 1, 1, 0",
        reads=("v1",), writes=("v0",), imms=(1, 0)),
    Row("ppc_crypto_vpmsumb", PPC, 0x10000, "08140110", "vpmsumb 0, 1, 2",
        reads=("v1", "v2"), writes=("v0",)),
    Row("ppc_crypto_vpmsumh", PPC, 0x10000, "48140110", "vpmsumh 0, 1, 2",
        reads=("v1", "v2"), writes=("v0",)),
    Row("ppc_crypto_vpmsumw", PPC, 0x10000, "88140110", "vpmsumw 0, 1, 2",
        reads=("v1", "v2"), writes=("v0",)),
    Row("ppc_crypto_vpmsumd", PPC, 0x10000, "c8140110", "vpmsumd 0, 1, 2",
        reads=("v1", "v2"), writes=("v0",)),
    Row("ppc_crypto_vpermxor", PPC, 0x10000, "ed100110", "vpermxor 0, 1, 2, 3",
        reads=("v1", "v2", "v3"), writes=("v0",)),
    # darn delivers a random number into the target register and reads
    # nothing, and is not a branch. The fork wraps the field naming the
    # random-number source in a memory operand shape it cannot decompose
    # and marks the result memory_incomplete; the table records no byte
    # access for it, so the structured builder takes the flag and fills
    # from the operands instead of refusing.
    Row("ppc_crypto_darn", PPC, 0x10000, "e605617c", "darn 3, 1",
        writes=("r3",), imms=(1,)),
    # xxeval names VSX registers, and the model spells them the way the
    # operands print, as VSR numbers; the fork names the first thirty-two
    # under their ``vs`` spellings and the rest under the Altivec aliases.
    Row("ppc_crypto_xxeval", PPC, 0x10000, "96000005d0100188", "xxeval 0, 1, 2, 3, 150",
        reads=("vs1", "vs2", "vs3"), writes=("vs0",), imms=(150,)),
    # The two XXS forms run AES and the GHASH field multiplication over
    # the even-odd VSR pairs, whose operands print their base VSRs
    # (``vsp4`` is VSRs 4 and 5). The encoded function field prints
    # nowhere while the fork carries it as a 0 immediate.
    Row("ppc_crypto_xxaes128encp", PPC, 0x10000, "103644f0", "xxaes128encp 2, 4, 6",
        reads=("vs4", "vs6"), writes=("vs2",), imms=(0,)),
    Row("ppc_crypto_xxgfmul128gcm", PPC, 0x10000, "d03644f0", "xxgfmul128gcm 2, 4, 6",
        reads=("vs4", "vs6"), writes=("vs2",), imms=(0,)),
)
# fmt: on

# Rows where one builder legitimately differs: (row id, source) to the
# corrected fields and the reason.
SOURCE_DIFFERENCES: dict[tuple[str, str], tuple[dict, str]] = {}

# The forms the structured builder refuses all run in the dedicated
# functions below; every collector row parses on both paths.
REFUSALS: dict[str, tuple[str, str]] = {}


# The scalar cryptography forms the Zksed/Zbkx extensions define only for
# RV32, plus zip/unzip: blint claims no riscv32 (``normalize_arch`` gives
# None and the riscv64 decoder rejects the encodings), so these stay out of
# the decode rows.
RISCV32_ONLY: tuple[tuple[str, str], ...] = (
    ("aes32esi a0, a1, a2, 1", "3385c562"),
    ("aes32esmi a0, a1, a2, 1", "3385c566"),
    ("aes32dsi a0, a1, a2, 1", "3385c56a"),
    ("aes32dsmi a0, a1, a2, 1", "3385c56e"),
    ("sha512sig0h a0, a1, a2", "3385c55c"),
    ("sha512sig0l a0, a1, a2", "3385c554"),
    ("sha512sig1h a0, a1, a2", "3385c55e"),
    ("sha512sig1l a0, a1, a2", "3385c556"),
    ("sha512sum0r a0, a1, a2", "3385c550"),
    ("sha512sum1r a0, a1, a2", "3385c552"),
    ("zip a0, a1", "1395f508"),
    ("unzip a0, a1", "13d5f508"),
)


def test_riscv32_is_not_modelled() -> None:
    """The RV32-only cryptography forms have no ISA to decode under."""
    assert normalize_arch("riscv32-unknown-linux-gnu") is None


@pytest.mark.parametrize(
    ("text", "raw_hex"), RISCV32_ONLY, ids=[r[0].split()[0] for r in RISCV32_ONLY]
)
def test_riscv32_only_forms_do_not_decode_as_riscv64(text: str, raw_hex: str) -> None:
    """The riscv64 decoder leaves each RV32-only word undecoded."""
    for source in ("text", "structured"):
        (ins,) = decode_function_bytes(
            bytes.fromhex(raw_hex), address=_ADDR, arch_target=RV, source=source
        )
        assert ins.parsed is False, text
        assert "failed to decode" in (ins.not_parsed_detail or ""), text


# The Zvk vector-crypto rows the collector cannot carry: every vector
# instruction reads the vector length and type registers, which the printed
# form does not name and the fork reports as implicit uses. The AES, SM4,
# GHASH and SHA-2 forms, vaeskf2 and vsm3c also read their destination group
# (RISC-V Vector Cryptography specification); vaeskf1, vsm4k, vsm3me and
# the carry-less multiplies do not. Each tuple is (bytes, printed text,
# reads, writes, immediates).
_VectorRow = tuple[str, str, tuple[str, ...], tuple[str, ...], tuple[int, ...]]

_VECTOR_CRYPTO: tuple[_VectorRow, ...] = (
    ("77a441a2", "vaesef.vv v8, v4", ("v4", "v8"), ("v8",), ()),
    ("77a441a6", "vaesef.vs v8, v4", ("v4", "v8"), ("v8",), ()),
    ("772441a2", "vaesem.vv v8, v4", ("v4", "v8"), ("v8",), ()),
    ("772441a6", "vaesem.vs v8, v4", ("v4", "v8"), ("v8",), ()),
    ("77a440a2", "vaesdf.vv v8, v4", ("v4", "v8"), ("v8",), ()),
    ("772440a2", "vaesdm.vv v8, v4", ("v4", "v8"), ("v8",), ()),
    ("77a4408a", "vaeskf1.vi v8, v4, 1", ("v4",), ("v8",), (1,)),
    ("772441aa", "vaeskf2.vi v8, v4, 2", ("v4", "v8"), ("v8",), (2,)),
    ("77a443a6", "vaesz.vs v8, v4", ("v4", "v8"), ("v8",), ()),
    ("77a44086", "vsm4k.vi v8, v4, 1", ("v4",), ("v8",), (1,)),
    ("772448a2", "vsm4r.vv v8, v4", ("v4", "v8"), ("v8",), ()),
    ("772448a6", "vsm4r.vs v8, v4", ("v4", "v8"), ("v8",), ()),
    ("77a448a2", "vgmul.vv v8, v4", ("v4", "v8"), ("v8",), ()),
    ("772446b6", "vsha2ms.vv v8, v4, v12", ("v4", "v12", "v8"), ("v8",), ()),
    ("772446ba", "vsha2ch.vv v8, v4, v12", ("v4", "v12", "v8"), ("v8",), ()),
    ("772446be", "vsha2cl.vv v8, v4, v12", ("v4", "v12", "v8"), ("v8",), ()),
    ("77244682", "vsm3me.vv v8, v4, v12", ("v4", "v12"), ("v8",), ()),
    ("77a440ae", "vsm3c.vi v8, v4, 1", ("v4", "v8"), ("v8",), (1,)),
    ("772446b2", "vghsh.vv v8, v4, v12", ("v4", "v12", "v8"), ("v8",), ()),
    ("57244632", "vclmul.vv v8, v4, v12", ("v4", "v12"), ("v8",), ()),
    ("57644536", "vclmulh.vx v8, v4, a0", ("v4", "a0"), ("v8",), ()),
    ("57644532", "vclmul.vx v8, v4, a0", ("v4", "a0"), ("v8",), ()),
    # The masked carry-less multiplies read the mask in v0.
    ("57244630", "vclmul.vv v8, v4, v12, v0.t", ("v4", "v12", "v0"), ("v8",), ()),
    ("57644534", "vclmulh.vx v8, v4, a0, v0.t", ("v4", "a0", "v0"), ("v8",), ()),
)


@pytest.mark.parametrize(
    ("raw_hex", "text", "reads", "writes", "imms"),
    _VECTOR_CRYPTO,
    ids=[row[1].replace(" ", "_") for row in _VECTOR_CRYPTO],
)
def test_riscv64_vector_crypto_agrees_with_the_fork(
    raw_hex: str, text: str, reads: tuple, writes: tuple, imms: tuple
) -> None:
    """Both builders record the same explicit operands; the fork adds vl and vtype."""
    raw = bytes.fromhex(raw_hex)
    (ins,) = decode_function_bytes(raw, address=_ADDR, arch_target=RV, source="text")
    assert ins.parsed is True, ins.not_parsed_detail
    assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == text
    assert sorted(r.name for r in ins.regs_read) == sorted(reads)
    assert sorted(r.name for r in ins.regs_written) == sorted(writes)
    assert [i.value for i in ins.immediates] == list(imms)
    (sins,) = decode_function_bytes(raw, address=_ADDR, arch_target=RV, source="structured")
    assert sins.parsed is True, sins.not_parsed_detail
    assert sorted(r.name for r in sins.regs_read if not r.implicit) == sorted(reads)
    assert {r.name for r in sins.regs_read if r.implicit} == {"vl", "vtype"}
    assert sorted(r.name for r in sins.regs_written) == sorted(writes)
    assert [i.value for i in sins.immediates] == list(imms)


# sm4ed and sm4ks: the four-operand byte-sliced SM4 round functions; both
# builders parse them, and the builders must agree.
@pytest.mark.parametrize(
    ("raw_hex", "text"),
    (("3385c570", "sm4ed a0, a1, a2, 1"), ("3385c574", "sm4ks a0, a1, a2, 1")),
    ids=("sm4ed", "sm4ks"),
)
def test_riscv64_sm4_byte_sliced_rows(raw_hex: str, text: str) -> None:
    raw = bytes.fromhex(raw_hex)
    for source in ("text", "structured"):
        (ins,) = decode_function_bytes(raw, address=_ADDR, arch_target=RV, source=source)
        assert ins.parsed is True, ins.not_parsed_detail
        assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == text
        assert sorted(r.name for r in ins.regs_read) == ["a1", "a2"]
        assert [r.name for r in ins.regs_written] == ["a0"]
        assert [i.value for i in ins.immediates] == [1]


def test_mips64_octeon_cop2_transfers() -> None:
    """The Octeon COP2 forms decode only at the octeon CPU.

    Without it nyxstone leaves the words undecoded, so the rows cannot ride
    the collector (which passes the triple alone). dmtc2 moves $2 into the
    unit named by the selector, dmfc2 reads it back, and baddu adds $3 and
    $4 into $2; both builders agree on all three.
    """
    (blocked,) = decode_function_bytes(
        bytes.fromhex("48a24057"), address=_ADDR, arch_target=MIPS64BE, source="text"
    )
    assert blocked.parsed is False
    assert "failed to decode" in (blocked.not_parsed_detail or "")

    for source in ("text", "structured"):
        (ins,) = decode_function_bytes(
            bytes.fromhex("48a24057"),
            address=_ADDR,
            arch_target=MIPS64BE,
            cpu="octeon",
            source=source,
        )
        assert ins.parsed is True, ins.not_parsed_detail
        assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == "dmtc2 $2, 16471"
        assert [r.name for r in ins.regs_read] == ["$2"]
        assert ins.regs_written == ()
        assert [i.value for i in ins.immediates] == [16471]

        (ins,) = decode_function_bytes(
            bytes.fromhex("48220048"),
            address=_ADDR,
            arch_target=MIPS64BE,
            cpu="octeon",
            source=source,
        )
        assert ins.parsed is True, ins.not_parsed_detail
        assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == "dmfc2 $2, 72"
        assert ins.regs_read == ()
        assert [r.name for r in ins.regs_written] == ["$2"]
        assert [i.value for i in ins.immediates] == [72]

        (baddu,) = decode_function_bytes(
            bytes.fromhex("70641028"),
            address=_ADDR,
            arch_target=MIPS64BE,
            cpu="octeon",
            source=source,
        )
        assert baddu.parsed is True, baddu.not_parsed_detail
        assert " ".join(f"{baddu.mnemonic} {baddu.operand_text}".split()) == "baddu $2, $3, $4"
        assert sorted(r.name for r in baddu.regs_read) == ["$3", "$4"]
        assert [r.name for r in baddu.regs_written] == ["$2"]


_OCTEON_DIR = Path(__file__).parent / "data" / "crypto" / "octeon"

# Shared objects GCC 12 (Debian bookworm cross compilers) built from
# oct.c and plain.c in that directory with ``-O2 -shared -fPIC -nostdlib``
# and the -march each name gives. The e_flags values are what
# llvm-readelf prints for them: the EF_MIPS_MACH byte is 0x8b for Octeon,
# 0x8d for Octeon II and 0x8e for Octeon III (LLVM's ELF.h), and zero for
# a plain MIPS64r2 build.
_OCTEON_BUILDS: tuple[tuple[str, int, str], ...] = (
    ("octeon-be.elf", 0x808B0007, "octeon"),
    ("octeon2-le.elf", 0x808D0007, "octeon+"),
    ("octeon3-be.elf", 0x808E0007, "octeon+"),
    ("mips64r2-le.elf", 0x80000007, "mips64r2"),
    ("mips64r2-be.elf", 0x80000007, "mips64r2"),
)


@pytest.mark.parametrize(
    ("name", "eflags", "cpu"), _OCTEON_BUILDS, ids=[r[0] for r in _OCTEON_BUILDS]
)
def test_mips_cpu_follows_the_octeon_machine_value(name: str, eflags: int, cpu: str) -> None:
    """GCC's Octeon builds get an Octeon CPU; a plain MIPS64r2 build does not."""
    import lief

    from blint.lib.disassembler import mips_cpu_from_elf

    parsed = lief.parse(str(_OCTEON_DIR / name))
    assert parsed.header.processor_flag == eflags
    assert mips_cpu_from_elf(parsed) == cpu


@pytest.mark.parametrize("name", ("octeon-be.elf", "octeon2-le.elf", "octeon3-be.elf"))
def test_octeon_binaries_decode_their_cop2_transfers(name: str) -> None:
    """The dmtc2/dmfc2 selector forms in a real Octeon build decode end to end.

    GCC's objdump prints f as ``dmtc2 a0,0x48; dmfc2 v0,0x48; jr ra;
    daddu v0,v0,a1`` for all three builds.
    """
    from blint.lib.binary import parse

    metadata = parse(str(_OCTEON_DIR / name), disassemble=True)
    entry = metadata["disassembled_functions"]["0x350::f"]
    assert entry["assembly"].split("\n") == [
        "dmtc2 $4, 72",
        "dmfc2 $2, 72",
        "jr $ra",
        "daddu $2, $2, $5",
    ]


def test_arm32_keeps_the_encodings_armv8_removed_beside_its_crypto() -> None:
    """An ARMv7 function keeps swp, swpb and stc next to an aese.

    swp-aese-mixed.S assembles each function from these instructions
    (the aese words through .inst, since the assembler takes them only for
    ARMv8). llvm-objdump decodes swp, swpb and ``stc p5`` only without
    ``+v8`` and aese only with it, so the whole stream needs both.
    """
    from blint.lib.binary import parse

    fixture = Path(__file__).parent / "data" / "crypto" / "arm32" / "swp-aese-mixed.elf"
    functions = parse(str(fixture), disassemble=True)["disassembled_functions"]
    assert functions["0x1019c::mixed_arm"]["assembly"].split("\n") == [
        "swp r0, r1, [r2]",
        "aese.8 q0, q1",
        "swpb r3, r1, [r2]",
        "add r0, r0, r3",
        "bx lr",
    ]
    assert functions["0x101b0::mixed_thumb"]["assembly"].split("\n") == [
        "aese.8 q0, q1",
        "stc p5, c1, [r2]",
        "adds r0, r0, #1",
        "bx lr",
    ]
    # The block graph's records follow the same fallback: one complete
    # block of four instructions, not a block cut at the stc.
    cfg = functions["0x101b0::mixed_thumb"]["cfg"]
    assert cfg["complete"] is True
    assert [block["instructions"] for block in cfg["blocks"]] == [4]


@pytest.mark.parametrize("source", ("text", "structured"))
def test_arm32_operand_model_decodes_past_swp_to_aese(source: str) -> None:
    """The operand-model decode keeps going past a pre-v8 word.

    The bytes are mixed_arm and mixed_thumb from swp-aese-mixed.elf:
    ``swp r0, r1, [r2]`` (e1020091) then ``aese.8 q0, q1`` (f3b00302) in
    ARM state, and ``aese.8 q0, q1`` (ffb0 0302) then ``stc p5, c1, [r2]``
    (ed82 1500) in Thumb state.
    """
    arm_records = decode_function_bytes(
        bytes.fromhex("910002e10203b0f3"),
        address=_ADDR,
        arch_target="armv7-unknown-linux-gnueabihf",
        source=source,
    )
    assert [ins.mnemonic for ins in arm_records] == ["swp", "aese.8"]
    assert arm_records[1].parsed is True
    thumb_records = decode_function_bytes(
        bytes.fromhex("b0ff020382ed0015"),
        address=_ADDR,
        arch_target="armv7-unknown-linux-gnueabihf",
        mode="thumb",
        source=source,
    )
    assert [ins.mnemonic for ins in thumb_records] == ["aese.8", "stc"]
    assert all(ins.parsed for ins in thumb_records)


_PPC64BE_DIR = Path(__file__).parent / "data" / "crypto" / "ppc64be"


def test_big_endian_ppc64_decodes_at_pwr10() -> None:
    """Both PowerPC 64 byte orders get the Power10 CPU."""
    from blint.lib.disassembler import decode_cpu_for_arch

    assert decode_cpu_for_arch("ppc64-unknown-linux-gnu") == "pwr10"
    assert decode_cpu_for_arch("powerpc64-unknown-linux-gnu") == "pwr10"
    assert decode_cpu_for_arch("ppc64le-unknown-linux-gnu") == "pwr10"


@pytest.mark.parametrize(
    ("name", "expected"),
    (
        # clang 23 -mcpu=pwr10 for powerpc64-unknown-linux-gnu: the 8-byte
        # prefixed pli and pld, as llvm-objdump --mcpu=pwr10 prints them.
        (
            "ppc64be-pwr10.elf",
            {
                "0x10340::big": ["pli 4, 123456789", "add 3, 3, 4", "blr"],
                "0x10360::loadg": ["pld 3, 65752(0), 1", "ld 3, 0(3)", "blr"],
            },
        ),
        # The same source at -mcpu=pwr8 decodes as it did without a CPU.
        (
            "ppc64be-pwr8.elf",
            {
                "0x10330::big": ["lis 4, 1883", "ori 4, 4, 52501", "add 3, 3, 4", "blr"],
                "0x10350::loadg": [
                    "addis 2, 12, 2",
                    "addi 2, 2, -32552",
                    "nop",
                    "ld 3, -32760(2)",
                    "ld 3, 0(3)",
                    "blr",
                ],
            },
        ),
    ),
    ids=("pwr10", "pwr8"),
)
def test_big_endian_ppc64_listing(name: str, expected: dict) -> None:
    """A big-endian Power10 build keeps its prefixed instructions.

    Without the CPU the pli function failed to decode and was left out, and
    the pld prefix word decoded as vmsumubm with the suffix misread after it.
    """
    from blint.lib.binary import parse

    functions = parse(str(_PPC64BE_DIR / name), disassemble=True)["disassembled_functions"]
    for key, lines in expected.items():
        assert functions[key]["assembly"].split("\n") == lines


AARCH64_ROWS_PENDING: tuple[tuple[str, str, str], ...] = ()

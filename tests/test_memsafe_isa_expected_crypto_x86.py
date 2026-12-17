"""Hand-checked rows for the x86 cryptography extensions, run through both builders.

Every row's bytes and printed text come from ``llvm-mc`` 23 assembling the
research tables' instructions for ``x86_64-unknown-linux-gnu``, and each
field is checked against the Intel SDM (see ``test_memsafe_isa_expected``).
Register sets are compared by family, so ``rax`` stands for ``al``, ``ax``,
``eax`` and ``rax``, and the registers by name, width and implicitness as
``check_x86_row`` describes.
"""

from __future__ import annotations

import pytest

from blint.lib.memsafe.isa import decode_function_bytes
from tests.test_memsafe_isa_x86 import (
    ADDR,
    X64,
    Mem,
    R,
    Row,
    check_x86_row,
    fs,
    with_implicit,
)

# fmt: off
_ROWS: tuple[Row, ...] = (
    # 1. SSE AES-NI: the rounds accumulate into xmm0; aesimc and the key
    # assistant write a fresh result.
    Row("crypto_aesenc", X64, "660f38dcc1", "aesenc xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_aesenclast", X64, "660f38ddc1", "aesenclast xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_aesdec", X64, "660f38dec1", "aesdec xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_aesdeclast", X64, "660f38dfc1", "aesdeclast xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_aesimc", X64, "660f38dbc1", "aesimc xmm0, xmm1",
        fs("xmm1"), fs("xmm0")),
    Row("crypto_aeskeygenassist", X64, "660f3adfc101", "aeskeygenassist xmm0, xmm1, 1",
        fs("xmm1"), fs("xmm0"), imms=(1,)),
    # 2. VAES: the VEX/EVEX forms take the state from the second operand
    # and write a first operand they do not read (Intel SDM, VAESENC), and
    # zero the upper destination bits at xmm and ymm widths.
    Row("crypto_vaesenc_xmm", X64, "c4e271dcc2", "vaesenc xmm0, xmm1, xmm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vaesenc_ymm", X64, "c4e275dcc2", "vaesenc ymm0, ymm1, ymm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vaesenclast_zmm", X64, "62f27548ddc2", "vaesenclast zmm0, zmm1, zmm2",
        fs("xmm1", "xmm2"), fs("xmm0")),
    Row("crypto_vaesdec_zmm", X64, "62f27548dec2", "vaesdec zmm0, zmm1, zmm2",
        fs("xmm1", "xmm2"), fs("xmm0")),
    Row("crypto_vaesdeclast_ymm", X64, "c4e275dfc2", "vaesdeclast ymm0, ymm1, ymm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vaesimc", X64, "c4e279dbc1", "vaesimc xmm0, xmm1",
        fs("xmm1"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vaeskeygenassist", X64, "c4e379dfc101", "vaeskeygenassist xmm0, xmm1, 1",
        fs("xmm1"), fs("xmm0"), zero_extends=fs("xmm0"), imms=(1,)),
    # 3. Carry-less multiplication: the legacy form reads and writes xmm0;
    # the VEX and EVEX forms multiply the second and third operands into a
    # fresh first operand and zero the upper destination bits at xmm and
    # ymm widths.
    Row("crypto_pclmulqdq", X64, "660f3a44c100", "pclmulqdq xmm0, xmm1, 0",
        fs("xmm0", "xmm1"), fs("xmm0"), imms=(0,)),
    Row("crypto_vpclmulqdq_ymm", X64, "c4e37544c201", "vpclmulqdq ymm0, ymm1, ymm2, 1",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0"), imms=(1,)),
    Row("crypto_vpclmulqdq_zmm", X64, "62f3754844c211", "vpclmulqdq zmm0, zmm1, zmm2, 17",
        fs("xmm1", "xmm2"), fs("xmm0"), imms=(17,)),
    # 4. SHA-NI: the rounds and schedules accumulate into xmm0;
    # sha256rnds2 takes the W+K sum through xmm0, printed as its third
    # operand, which is the same register the table adds implicitly.
    Row("crypto_sha1rnds4", X64, "0f3accc101", "sha1rnds4 xmm0, xmm1, 1",
        fs("xmm0", "xmm1"), fs("xmm0"), imms=(1,)),
    Row("crypto_sha1nexte", X64, "0f38c8c1", "sha1nexte xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_sha1msg1", X64, "0f38c9c1", "sha1msg1 xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_sha1msg2", X64, "0f38cac1", "sha1msg2 xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_sha256rnds2", X64, "0f38cbd1", "sha256rnds2 xmm2, xmm1, xmm0",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm2"), imp_reads=(), imp_writes=()),
    Row("crypto_sha256msg1", X64, "0f38ccc1", "sha256msg1 xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_sha256msg2", X64, "0f38cdc1", "sha256msg2 xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    # 5. SHA-512: the rounds keep the accumulator shape and the schedules
    # read and write ymm0.
    Row("crypto_vsha512rnds2", X64, "c4e277cbc2", "vsha512rnds2 ymm0, ymm1, xmm2",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vsha512msg1", X64, "c4e27fccc1", "vsha512msg1 ymm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vsha512msg2", X64, "c4e27fcdc1", "vsha512msg2 ymm0, ymm1",
        fs("xmm0", "xmm1"), fs("xmm0"), zero_extends=fs("xmm0")),
    # 6. SM3: the message forms accumulate into xmm0, the round form takes
    # its immediate, and the fork reports both correctly while the text
    # builder drops the immediate (see DIFFERENCES).
    Row("crypto_vsm3msg1", X64, "c4e270dac2", "vsm3msg1 xmm0, xmm1, xmm2",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vsm3msg2", X64, "c4e271dac2", "vsm3msg2 xmm0, xmm1, xmm2",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vsm3rnds2", X64, "c4e371dec201", "vsm3rnds2 xmm0, xmm1, xmm2, 1",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0"), imms=(1,)),
    # 7. SM4: the key-schedule and cipher rounds overwrite their destination.
    Row("crypto_vsm4key4_xmm", X64, "c4e272dac2", "vsm4key4 xmm0, xmm1, xmm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vsm4key4_ymm", X64, "c4e276dac2", "vsm4key4 ymm0, ymm1, ymm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vsm4key4_zmm", X64, "62f27648dac2", "vsm4key4 zmm0, zmm1, zmm2",
        fs("xmm1", "xmm2"), fs("xmm0")),
    Row("crypto_vsm4rnds4_xmm", X64, "c4e273dac2", "vsm4rnds4 xmm0, xmm1, xmm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    Row("crypto_vsm4rnds4_zmm", X64, "62f27748dac2", "vsm4rnds4 zmm0, zmm1, zmm2",
        fs("xmm1", "xmm2"), fs("xmm0")),
    # 8. GFNI: the legacy forms read and write xmm0; the VEX/EVEX forms
    # write a fresh first operand from the second and third (Intel SDM,
    # VGF2P8AFFINEQB, VGF2P8MULB).
    Row("crypto_gf2p8affineqb", X64, "660f3acec100", "gf2p8affineqb xmm0, xmm1, 0",
        fs("xmm0", "xmm1"), fs("xmm0"), imms=(0,)),
    Row("crypto_gf2p8affineinvqb", X64, "660f3acfc163", "gf2p8affineinvqb xmm0, xmm1, 99",
        fs("xmm0", "xmm1"), fs("xmm0"), imms=(99,)),
    Row("crypto_gf2p8mulb", X64, "660f38cfc1", "gf2p8mulb xmm0, xmm1",
        fs("xmm0", "xmm1"), fs("xmm0")),
    Row("crypto_vgf2p8affineqb_ymm", X64, "c4e3f5cec200", "vgf2p8affineqb ymm0, ymm1, ymm2, 0",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0"), imms=(0,)),
    Row("crypto_vgf2p8affineinvqb_zmm", X64, "62f3f548cfc263", "vgf2p8affineinvqb zmm0, zmm1, zmm2, 99",
        fs("xmm1", "xmm2"), fs("xmm0"), imms=(99,)),
    Row("crypto_vgf2p8mulb_ymm", X64, "c4e275cfc2", "vgf2p8mulb ymm0, ymm1, ymm2",
        fs("xmm1", "xmm2"), fs("xmm0"), zero_extends=fs("xmm0")),
    # 9. Key Locker. loadiwkey reads both operands, EAX and XMM0, and
    # reports through EFLAGS; the fork misreports a memory access (see
    # REFUSALS). The printed operands are xmm2 and xmm3 so the implicit
    # XMM0 read stands apart from them.
    Row("crypto_loadiwkey", X64, "f30f38dcd3", "loadiwkey xmm2, xmm3",
        fs("xmm0", "xmm2", "xmm3", "rax"), fs("flags"),
        imp_reads=("eax:32", "xmm0:128"), imp_writes=("flags",)),
    # encodekey turns the key in EAX (and ECX for 256) into a wrapped key
    # across the block registers; the fork also lists the first block
    # registers as read.
    Row("crypto_encodekey128", X64, "f30f38fac8", "encodekey128 ecx, eax",
        fs("rax", "xmm0"), fs("rcx", "xmm0", "xmm1", "xmm2", "xmm4", "xmm5", "xmm6", "flags"),
        zero_extends=fs("rcx"),
        imp_reads=("xmm0:128",),
        imp_writes=("xmm0:128", "xmm1:128", "xmm2:128", "xmm4:128", "xmm5:128",
                    "xmm6:128", "flags")),
    Row("crypto_encodekey256", X64, "f30f38fbc8", "encodekey256 ecx, eax",
        fs("rax", "xmm0", "xmm1"),
        fs("rcx", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "flags"),
        zero_extends=fs("rcx"),
        imp_reads=("xmm0:128", "xmm1:128"),
        imp_writes=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                    "xmm5:128", "xmm6:128", "flags")),
    # The handle forms run 10 or 14 rounds from a wrapped key in memory and
    # report failure through EFLAGS; the fork carries no access width (see
    # REFUSALS).
    Row("crypto_aesenc128kl", X64, "f30f38dc00", "aesenc128kl xmm0, [rax]",
        fs("xmm0", "rax"), fs("xmm0", "flags"),
        memory=(Mem("rax", 48, R),), imp_writes=("flags",)),
    Row("crypto_aesdec128kl", X64, "f30f38dd00", "aesdec128kl xmm0, [rax]",
        fs("xmm0", "rax"), fs("xmm0", "flags"),
        memory=(Mem("rax", 48, R),), imp_writes=("flags",)),
    Row("crypto_aesenc256kl", X64, "f30f38de00", "aesenc256kl xmm0, [rax]",
        fs("xmm0", "rax"), fs("xmm0", "flags"),
        memory=(Mem("rax", 64, R),), imp_writes=("flags",)),
    Row("crypto_aesdec256kl", X64, "f30f38df00", "aesdec256kl xmm0, [rax]",
        fs("xmm0", "rax"), fs("xmm0", "flags"),
        memory=(Mem("rax", 64, R),), imp_writes=("flags",)),
    # The wide forms run all eight block registers at once and load the same
    # 384-bit (m384) or 512-bit (m512) handle as the single-block forms;
    # only the handle prints.
    Row("crypto_aesencwide128kl", X64, "f30f38d800", "aesencwide128kl [rax]",
        fs("rax", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"),
        fs("xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "flags"),
        memory=(Mem("rax", 48, R),),
        imp_reads=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                   "xmm5:128", "xmm6:128", "xmm7:128"),
        imp_writes=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                    "xmm5:128", "xmm6:128", "xmm7:128", "flags")),
    Row("crypto_aesdecwide128kl", X64, "f30f38d808", "aesdecwide128kl [rax]",
        fs("rax", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"),
        fs("xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "flags"),
        memory=(Mem("rax", 48, R),),
        imp_reads=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                   "xmm5:128", "xmm6:128", "xmm7:128"),
        imp_writes=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                    "xmm5:128", "xmm6:128", "xmm7:128", "flags")),
    Row("crypto_aesencwide256kl", X64, "f30f38d810", "aesencwide256kl [rax]",
        fs("rax", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"),
        fs("xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "flags"),
        memory=(Mem("rax", 64, R),),
        imp_reads=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                   "xmm5:128", "xmm6:128", "xmm7:128"),
        imp_writes=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                    "xmm5:128", "xmm6:128", "xmm7:128", "flags")),
    Row("crypto_aesdecwide256kl", X64, "f30f38d818", "aesdecwide256kl [rax]",
        fs("rax", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"),
        fs("xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "flags"),
        memory=(Mem("rax", 64, R),),
        imp_reads=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                   "xmm5:128", "xmm6:128", "xmm7:128"),
        imp_writes=("xmm0:128", "xmm1:128", "xmm2:128", "xmm3:128", "xmm4:128",
                    "xmm5:128", "xmm6:128", "xmm7:128", "flags")),
    # 10. VIA PadLock: the block-cipher forms walk a buffer whose
    # descriptors live in the fixed registers, the SHA forms update the
    # state registers, montmul follows the same calling convention, and
    # xstore writes the RNG result into the buffer descriptor registers.
    # The rep count is in RCX, and the chaining modes read and update the
    # IV pointer in RAX (the register constraints of the Linux padlock-aes
    # and padlock-sha drivers).
    Row("crypto_xcryptecb", X64, "f30fa7c8", "xcryptecb",
        fs("rbx", "rcx", "rdx", "rsi", "rdi"), fs("rsi", "rdi"),
        imp_reads=("rbx:64", "rcx:64", "rdx:64", "rsi:64", "rdi:64"),
        imp_writes=("rsi:64", "rdi:64")),
    Row("crypto_xcryptcbc", X64, "f30fa7d0", "xcryptcbc",
        fs("rax", "rbx", "rcx", "rdx", "rsi", "rdi"), fs("rax", "rsi", "rdi"),
        imp_reads=("rax:64", "rbx:64", "rcx:64", "rdx:64", "rsi:64", "rdi:64"),
        imp_writes=("rax:64", "rsi:64", "rdi:64")),
    Row("crypto_xcryptctr", X64, "f30fa7d8", "xcryptctr",
        fs("rax", "rbx", "rcx", "rdx", "rsi", "rdi"), fs("rax", "rsi", "rdi"),
        imp_reads=("rax:64", "rbx:64", "rcx:64", "rdx:64", "rsi:64", "rdi:64"),
        imp_writes=("rax:64", "rsi:64", "rdi:64")),
    Row("crypto_xcryptcfb", X64, "f30fa7e0", "xcryptcfb",
        fs("rax", "rbx", "rcx", "rdx", "rsi", "rdi"), fs("rax", "rsi", "rdi"),
        imp_reads=("rax:64", "rbx:64", "rcx:64", "rdx:64", "rsi:64", "rdi:64"),
        imp_writes=("rax:64", "rsi:64", "rdi:64")),
    Row("crypto_xcryptofb", X64, "f30fa7e8", "xcryptofb",
        fs("rax", "rbx", "rcx", "rdx", "rsi", "rdi"), fs("rax", "rsi", "rdi"),
        imp_reads=("rax:64", "rbx:64", "rcx:64", "rdx:64", "rsi:64", "rdi:64"),
        imp_writes=("rax:64", "rsi:64", "rdi:64")),
    Row("crypto_xsha1", X64, "f30fa6c8", "xsha1",
        fs("rax", "rcx", "rsi", "rdi"), fs("rax", "rsi", "rdi"),
        imp_reads=("rax:64", "rcx:64", "rsi:64", "rdi:64"),
        imp_writes=("rax:64", "rsi:64", "rdi:64")),
    Row("crypto_xsha256", X64, "f30fa6d0", "xsha256",
        fs("rax", "rcx", "rsi", "rdi"), fs("rax", "rsi", "rdi"),
        imp_reads=("rax:64", "rcx:64", "rsi:64", "rdi:64"),
        imp_writes=("rax:64", "rsi:64", "rdi:64")),
    Row("crypto_montmul", X64, "f30fa6c0", "montmul",
        fs("rax", "rsi"), fs("rax", "rdx", "rsi"),
        imp_reads=("rax:64", "rsi:64"),
        imp_writes=("rax:64", "rdx:64", "rsi:64")),
    Row("crypto_xstorerng", X64, "0fa7c0", "xstorerng",
        fs("rdx", "rdi"), fs("rax", "rdi"),
        imp_reads=("rdx:64", "rdi:64"),
        imp_writes=("rax:64", "rdi:64")),
    # 11. Random numbers, big-integer helpers and bignum arithmetic.
    Row("crypto_rdrand", X64, "480fc7f0", "rdrand rax",
        fs(), fs("rax", "flags"), imp_writes=("flags",)),
    Row("crypto_rdseed", X64, "480fc7f8", "rdseed rax",
        fs(), fs("rax", "flags"), imp_writes=("flags",)),
    # mulx keeps the unmodified DCX in RDX as its implicit high half.
    Row("crypto_mulx", X64, "c4e2fbf6d1", "mulx rdx, rax, rcx",
        fs("rcx", "rdx"), fs("rax", "rdx"), imp_reads=("rdx:64",)),
    # adcx and adox move the carry or the overflow flag through EFLAGS.
    Row("crypto_adcx", X64, "66480f38f6c1", "adcx rax, rcx",
        fs("rax", "rcx", "flags"), fs("rax", "flags"),
        imp_reads=("flags",), imp_writes=("flags",)),
    Row("crypto_adox", X64, "f3480f38f6c1", "adox rax, rcx",
        fs("rax", "rcx", "flags"), fs("rax", "flags"),
        imp_reads=("flags",), imp_writes=("flags",)),
    # The AVX-512 IFMA pair and CRC32.
    Row("crypto_vpmadd52luq_zmm", X64, "62f2f548b4c2", "vpmadd52luq zmm0, zmm1, zmm2",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm0")),
    Row("crypto_vpmadd52huq_zmm", X64, "62f2f548b5c2", "vpmadd52huq zmm0, zmm1, zmm2",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm0")),
    # vpternlogd applies its immediate truth table to all three registers
    # (the destination is read), and the lane rotate forms of the AVX-512
    # ChaCha implementations write a fresh register.
    Row("crypto_vpternlogd_zmm", X64, "62f3754825c296", "vpternlogd zmm0, zmm1, zmm2, 150",
        fs("xmm0", "xmm1", "xmm2"), fs("xmm0"), imms=(150,)),
    Row("crypto_vprold_zmm", X64, "62f17d4872c907", "vprold zmm0, zmm1, 7",
        fs("xmm1"), fs("xmm0"), imms=(7,)),
    Row("crypto_crc32", X64, "f2480f38f1c1", "crc32 rax, rcx",
        fs("rax", "rcx"), fs("rax")),
)
# fmt: on

ROWS = tuple(with_implicit(row) for row in _ROWS)

# The VEX encoding of the AVX-512 IFMA pair prints with a "{vex} " marker in
# the assembly line, which blint folds out of the mnemonic; the row rides a
# dedicated test below instead of the collector's printed-text check.
_VEX_MARKED_IFMA = Row(
    "crypto_vpmadd52luq_vex",
    X64,
    "c4e2f5b4c2",
    "{vex} vpmadd52luq ymm0, ymm1, ymm2",
    fs("xmm0", "xmm1", "xmm2"),
    fs("xmm0"),
    zero_extends=fs("xmm0"),
)

# Rows where one builder legitimately differs: (row id, source) to the
# corrected fields and the reason.
DIFFERENCES: dict[tuple[str, str], tuple[dict, str]] = {}

# Rows the structured builder leaves not parsed because the fork result is
# wrong or lacks a fact the model needs: row id to (detail substring,
# reason). Each flips to a parsed row when the fork reports the value.
REFUSALS: dict[str, tuple[str, str]] = {
    # The fork reports a memory access for a register-only instruction and
    # cannot decompose it.
    "x86_crypto_loadiwkey": (
        "memory access not decomposed",
        "the fork invents a memory access for a register form",
    ),
    # The wrapped-key handle forms load a 48- or 64-byte handle and the fork
    # reports the access without a width.
    ("x86_crypto_aesenc128kl"): (
        "nyxstone reports no access width",
        "the fork gives the wrapped-key load no width",
    ),
    ("x86_crypto_aesdec128kl"): (
        "nyxstone reports no access width",
        "the fork gives the wrapped-key load no width",
    ),
    ("x86_crypto_aesenc256kl"): (
        "nyxstone reports no access width",
        "the fork gives the wrapped-key load no width",
    ),
    ("x86_crypto_aesdec256kl"): (
        "nyxstone reports no access width",
        "the fork gives the wrapped-key load no width",
    ),
    ("x86_crypto_aesencwide128kl"): (
        "nyxstone reports no access width",
        "the fork gives the wrapped-key load no width",
    ),
    ("x86_crypto_aesdecwide128kl"): (
        "nyxstone reports no access width",
        "the fork gives the wrapped-key load no width",
    ),
    ("x86_crypto_aesencwide256kl"): (
        "nyxstone reports no access width",
        "the fork gives the wrapped-key load no width",
    ),
    ("x86_crypto_aesdecwide256kl"): (
        "nyxstone reports no access width",
        "the fork gives the wrapped-key load no width",
    ),
}

# Zhaoxin's GMI extensions (SM3 and SM4 without a VEX prefix) decode in no
# LLVM version 18 through 23, so nyxstone leaves one undecodable record for
# the whole word.
ZHAOXIN_GMI: tuple[tuple[str, str], ...] = (
    ("f30fa6e8", "Zhaoxin GMI SM3"),
    ("f30fa7f0", "Zhaoxin GMI SM4"),
)


@pytest.mark.parametrize("source", ["text", "structured"])
def test_vex_marked_ifma_row(source: str) -> None:
    """The assembly line carries the "{vex} " marker; the model ignores it."""
    (ins,) = decode_function_bytes(
        bytes.fromhex(_VEX_MARKED_IFMA.raw_hex),
        address=ADDR,
        arch_target="x86_64-unknown-linux-gnu",
        source=source,
    )
    assert ins.parsed, ins.not_parsed_detail
    assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == "vpmadd52luq ymm0, ymm1, ymm2"
    check_x86_row(_VEX_MARKED_IFMA, ins)


@pytest.mark.parametrize("source", ["text", "structured"])
@pytest.mark.parametrize(("raw_hex", "name"), ZHAOXIN_GMI, ids=["gmi_sm3", "gmi_sm4"])
def test_zhaoxin_gmi_bytes_are_undecodable(raw_hex: str, name: str, source: str) -> None:
    (ins,) = decode_function_bytes(
        bytes.fromhex(raw_hex), address=ADDR, arch_target="x86_64-unknown-linux-gnu", source=source
    )
    assert ins.parsed is False, name
    assert ins.mnemonic == ".bytes"
    assert "failed to decode" in (ins.not_parsed_detail or "")

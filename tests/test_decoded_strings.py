"""Strings decoded from constant data by a loop or its unrolled form.

The code and data below are functions clang (Mach-O, x86-64 and AArch64) and zig
cc (ELF, i386) compiled from short C functions of the shape
``for (i = 0; i < N; i++) out[i] = in[i] OP key;`` with ``in`` a global array.
The expected values are the text the source encodes and the array's symbol
address. The negative entries are look-alike functions from the same builds.
"""

from __future__ import annotations

import pytest

from blint.lib import decoded_strings
from blint.lib.binary_reviews import _client_device_paths
from blint.lib.cfg import build_function_cfg
from blint.lib.function_reviews import review_disassembled_functions
from blint.lib.implant_reviews import _iter_strings
from blint.lib.memsafe.isa.structured import decode_function_bytes
from blint.lib.privilege_reviews import _interactive_desktop_evidence

TEXT = "Secret config path /etc/x"
LONG_TEXT = "ZZlong string that is decoded sixteen bytes at a time by vectors, ok"
TRIPLES = {
    "x86_64": "x86_64-unknown-elf",
    "aarch64": "aarch64-unknown-elf",
    "i386": "i386-unknown-elf",
}

CODE_AND_DATA = {
    # A loop with its counter and pointer on the stack, after a memset call.
    "x86_64_O0_single_byte_xor": (
        "x86_64",
        0x100000600,
        (
            "554889e54883ec60488b05f1090000488b00488945f8488d7db031f6ba40000000e88b070000488d05f3"
            "190000488945a8c745a400000000837da41a7d24488b45a848634da40fb6040883f05a88c1486345a488"
            "4c05b08b45a483c0018945a4ebd6488d7db0e84c070000488b058e090000488b00488b4df84839c87506"
            "4883c4605dc3e8220700000f1f8000000000"
        ),
        {
            0x100001000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100002000: (
                "d00d000001000000dc0d000001000000e80d0000010000000000000000000000093f39283f2e7a39"
                "35343c333d7a2a3b2e327a753f2e3975225a000000000000"
            ),
        },
    ),
    # A five byte key indexed with i % 5, computed by a multiply and shift.
    "x86_64_O1_five_byte_key": (
        "x86_64",
        0x100000750,
        (
            "554889e54883ec50488b05a1080000488b00488945f80f57c00f2945e00f2945d00f2945c00f2945b031"
            "c948becdcccccccccccccc488d3d5e0500004c8d05bd180000666666662e0f1f8400000000004889c848"
            "f7e648c1ea02488d04924889fa4829c20fb6040a4232040188440db048ffc14883f91a75d7488d7db0e8"
            "e6040000488b0527080000488b00483b45f875064883c4505dc3e8c50400000f1f00"
        ),
        {
            0x100000CC0: (
                "4c8d1d111500004153ff2539030000906800000000e9e6ffffff00006818000000e9daffffff1337"
                "c0de4b4559213f00010000001c000000000000001c000000"
            ),
            0x100001000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100002040: (
                "675fe0f17643a3f16b3700000000000018203a535a3f653a4e512d2c3e014f2a313101102e313a0e"
                "474b0000000000004c5e5c6b5e6d195c68675f626019695a"
            ),
        },
    ),
    # paddb on 16 and 8 bytes and two scalar adds, with no loop left.
    "x86_64_O2_vector_add": (
        "x86_64",
        0x100000850,
        (
            "554889e54883ec50488b05a1170000488b00488945f80f57c00f2945c00f2945e0660f6f0df727000066"
            "0ffc0ddf0600000f2945d0f30f7e05f3270000660ffc05db060000660f7f4db0660fd645c00fb605e227"
            "000004078845c80fb605d727000004078845c9488d7db0e858060000488b0539170000488b00483b45f8"
            "75064883c4505dc3e8370600000f1f440000"
        ),
        {
            0x100000F40: (
                "00e9daffffff000000000000000000005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0707070707070707"
                "070707070707070707070707070707070000000000000000"
            ),
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100003040: (
                "675fe0f17643a3f16b3700000000000018203a535a3f653a4e512d2c3e014f2a313101102e313a0e"
                "474b0000000000004c5e5c6b5e6d195c68675f626019695a6d6119285e6d5c2871f9000000000000"
                "aec0becdc0cf7bbecac9c1c4c27bcbbccfc37b8ac0cfbe8ad35b000000000000d3e4e1f1e1f1a6e4"
                "e7e7ece2ebadfeee"
            ),
        },
    ),
    # psrlw, psllw, pand and por, then rol for the tail.
    "x86_64_O2_vector_rotate": (
        "x86_64",
        0x100000AC0,
        (
            "554889e54883ec50488b0531150000488b00488945f80f57c00f2945c00f2945e00f2945d0660f6f0503"
            "260000660f6fc8660f71d103660fdb0da2040000660f71f005660fdb05a5040000660febc1660f7f45b0"
            "0fb605e5250000c0c0058845c00fb605d9250000c0c0058845c10fb605cd250000c0c0058845c20fb605"
            "c1250000c0c0058845c30fb605b5250000c0c0058845c40fb605a9250000c0c0058845c50fb6059d2500"
            "00c0c0058845c60fb60591250000c0c0058845c70fb60585250000c0c0058845c80fb60579250000c0c0"
            "058845c9488d7db0e879030000488b055a140000488b00483b45f875064883c4505dc3e858030000660f"
            "1f440000"
        ),
        {
            0x100000F80: (
                "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a500000000000000001f1f1f1f1f1f1f1f"
                "1f1f1f1f1f1f1f1fe0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0"
            ),
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x1000030C0: (
                "e4f9b2bcf1e1f5b8e099000000000000ac9a9c8d9a8bdf9c9091999698df8f9e8b97dfd09a8b9cd0"
                "87ff0000000000009a2b1b932ba3011b7b73334b3b01830ba34301792ba31b79c300000000000000"
                "f6a5c0a5c6a5d7a5c0a5d1a585a5c6a5caa5cba5c3a5cca5c2a585a5d5a5c4a5d1a5cda585a58aa5"
                "c0a5d1a5c6a58aa5"
            ),
        },
    ),
    # Vector xor with a constant, unrolled.
    "x86_64_O2_vector_xor": (
        "x86_64",
        0x100000D20,
        (
            "554889e54881ec90000000488b05ce120000488b00488945f80f2805a00200000f280d492400000f57c8"
            "0f28154f2400000f57d00f298d70ffffff0f2955800f280d4a2400000f57c80f5705502400000f294d90"
            "0f2945a00f2805512400000f57056a020000f30f1145b00fb60542240000346b8845b4488dbd70ffffff"
            "e875010000488b0556120000488b00483b45f875094881c4900000005dc3e8510100006666666666662e"
            "0f1f840000000000"
        ),
        {
            0x100000FC0: (
                "a5a5a5a5000000000000000000000000212121212121212121212121212121216b6b6b6b6b6b6b6b"
                "6b6b6b6b6b6b6b6b6b6b6b6b000000000000000000000000"
            ),
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100003180: (
                "5549010e4455420e592100000000000031310704050c4b181f1902050c4b1f030a1f4b02184b0f0e"
                "08040f0e0f4b1802131f0e0e054b09121f0e184b0a1f4b0a4b1f02060e4b09124b1d0e081f041918"
                "474b04006b0000000000000000000000000000000000000000000000000000000000000000000000"
                "0000000000000000"
            ),
        },
    ),
    # xorps over UTF-16LE text.
    "x86_64_O2_utf16": (
        "x86_64",
        0x100000BC0,
        (
            "554889e54883ec50488b0531140000488b00488945f80f57c00f2945e00f28059c0300000f280d252500"
            "000f57c80f294db00f280d272500000f57c80f294dc00f5705292500000f2945d00f28052e2500000f57"
            "05a7030000f30f1145e0488d7db0e8f1020000488b05d2130000488b00483b45f875064883c4505dc3e8"
            "d002000066666666662e0f1f840000000000"
        ),
        {
            0x100000F80: (
                "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a500000000000000001f1f1f1f1f1f1f1f"
                "1f1f1f1f1f1f1f1fe0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0a5a5a5a5000000000000000000000000"
                "212121212121212121212121212121216b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b00000000"
                "0000000000000000"
            ),
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100003100: (
                "a34301792ba31b79c300000000000000f6a5c0a5c6a5d7a5c0a5d1a585a5c6a5caa5cba5c3a5cca5"
                "c2a585a5d5a5c4a5d1a5cda585a58aa5c0a5d1a5c6a58aa5dda5a5a5000000000000000000000000"
                "093f39283f2e7a3935343c333d7a2a3b2e327a753f2e397522000000000000007244425344550142"
                "4e4f474846015140"
            ),
        },
    ),
    # The encoded bytes are decoded where they are, in writable data.
    "x86_64_O2_in_place": (
        "x86_64",
        0x100000CD0,
        (
            "554889e50f2805952400000f5705ee0200000f29058724000048b8212121212121212148310586240000"
            "488d3d6f2400008035802400002180357a240000215de90302000066662e0f1f840000000000"
        ),
        {
            0x100000FC0: (
                "a5a5a5a5000000000000000000000000212121212121212121212121212121216b6b6b6b6b6b6b6b"
                "6b6b6b6b6b6b6b6b6b6b6b6b000000000000000000000000"
            ),
            0x100003140: (
                "dda5a5a5000000000000000000000000093f39283f2e7a3935343c333d7a2a3b2e327a753f2e3975"
                "220000000000000072444253445501424e4f4748460151405549010e4455420e5921000000000000"
                "31310704050c4b181f1902050c4b1f030a1f4b02184b0f0e08040f0e0f4b1802131f0e0e054b0912"
                "1f0e184b0a1f4b0a"
            ),
        },
    ),
    # out[i] = ~in[i].
    "x86_64_O1_not": (
        "x86_64",
        0x100000970,
        (
            "554889e54883ec50488b0581060000488b00488945f80f57c00f2945e00f2945d00f2945c00f2945b031"
            "c0488d0d2e17000066666666662e0f1f8400000000000fb61408f6d2885405b048ffc04883f81a75ed48"
            "8d7db0e8ec020000488b052d060000488b00483b45f875064883c4505dc3e8cb020000660f1f84000000"
            "0000"
        ),
        {
            0x100001000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x1000020C0: (
                "e4f9b2bcf1e1f5b8e099000000000000ac9a9c8d9a8bdf9c9091999698df8f9e8b97dfd09a8b9cd0"
                "87ff0000000000009a2b1b932ba3011b7b73334b3b01830b"
            ),
        },
    ),
    # in[i] - 91, which the compiler writes as an add of 0xa5.
    "x86_64_O2_scalar_subtract": (
        "x86_64",
        0x100000870,
        (
            "554889e54883ec50488b0581070000488b00488945f80f57c00f2945e00f2945d00f2945c00f2945b031"
            "c0488d0dee17000066666666662e0f1f8400000000000fb6140880c2a5885405b048ffc04883f81a75ec"
            "488d7db0e8eb030000488b052c070000488b00483b45f875064883c4505dc3e8ca0300000f1f84000000"
            "0000"
        ),
        {
            0x100001000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100002080: (
                "6d6119285e6d5c2871f9000000000000aec0becdc0cf7bbecac9c1c4c27bcbbccfc37b8ac0cfbe8a"
                "d35b000000000000d3e4e1f1e1f1a6e4e7e7ece2ebadfeee"
            ),
        },
    ),
    # sdiv and msub compute i % 5, the loop state is on the stack.
    "aarch64_O0_five_byte_key": (
        "aarch64",
        0x100000794,
        (
            "ffc301d1fd7b06a9fd83019128000090080140f9080140f9a8831ff8e0630091020880d201008052eb01"
            "00944800009008310191e80b00f9ff0f00b901000014e80f40b9086900714b00005415000014e80b40f9"
            "e90f80b908696938e90f40b9ab0080522a0dcb1a4a7d0b1b2a010a6b0900009029013f9129c9ea380801"
            "094aea0f80b9e963009128692a3801000014e80f40b908050011e80f00b9e9ffff17e0630091cf010094"
            "a9835ff828000090080140f9080140f9080109eb4100005402000014c1010094fd7b46a9ffc30191c003"
            "5fd6"
        ),
        {
            0x100000FC0: (
                "4b4559213f000000010000001c000000010000002000000000000000200000000200000000000004"
                "0806000044000000440000005c0f00000000000044000000"
            ),
            0x100004000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100008040: (
                "b0bf675fe0f17643a3f16b3718203a535a3f653a4e512d2c3e014f2a313101102e313a0e474b4c5e"
                "5c6b5e6d195c68675f626019695a6d6119285e6d5c2871f9"
            ),
        },
    ),
    # A byte loop over UTF-16LE text.
    "aarch64_O0_utf16": (
        "aarch64",
        0x100000C04,
        (
            "ffc301d1fd7b06a9fd83019128000090080140f9080140f9a8831ff8e0630091020880d201008052cf00"
            "00944800009008a10391e80b00f9ff0f00b901000014e80f40b908d100714b0000540e000014e80b40f9"
            "e90f80b908696938a91480520801094aea0f80b9e963009128692a3801000014e80f40b908050011e80f"
            "00b9f0ffff17e0630091ba000094a9835ff828000090080140f9080140f9080109eb4100005402000014"
            "ac000094fd7b46a9ffc30191c0035fd6"
        ),
        {
            0x100004000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x1000080C0: (
                "98df8f9e8b97dfd09a8b9cd087ff9a2b1b932ba3011b7b73334b3b01830ba34301792ba31b79c300"
                "f6a5c0a5c6a5d7a5c0a5d1a585a5c6a5caa5cba5c3a5cca5c2a585a5d5a5c4a5d1a5cda585a58aa5"
                "c0a5d1a5c6a58aa5dda5a5a5093f39283f2e7a3935343c333d7a2a3b2e327a753f2e397522007244"
                "4253445501424e4f"
            ),
        },
    ),
    # eor v.16b, unrolled, with zip1 and uzp1 for the four byte tail.
    "aarch64_O2_vector_xor": (
        "aarch64",
        0x100000D40,
        (
            "ff8302d1fd7b09a9fd43029128000090080140f9080140f94900009029c10591a8831ff8200540ad220d"
            "41ad64e5034f001c246e211c246e421c246e631c246ee00700ade20f01ad204140bd0038000e6185030f"
            "001c212e0018000ee04300bd28114139690d80520801094ae8130139e003009147000094a8835ff82900"
            "0090290140f9290140f93f0108eb81000054fd7b49a9ff830291c0035fd63a000094"
        ),
        {
            0x100004000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100008140: (
                "3d7a2a3b2e327a753f2e39752200000072444253445501424e4f4748460151405549010e4455420e"
                "592100000000000031310704050c4b181f1902050c4b1f030a1f4b02184b0f0e08040f0e0f4b1802"
                "131f0e0e054b09121f0e184b0a1f4b0a4b1f02060e4b09124b1d0e081f041918474b04006b000000"
                "0000000000000000"
            ),
        },
    ),
    # in[i] ^ (0x80 + i), as vectors of constants.
    "aarch64_O2_index_xor": (
        "aarch64",
        0x1000009F8,
        (
            "ff8301d1fd7b05a9fd43019128000090080140f9080140f9a8831ff800e4006fe00300ade00301ad4800"
            "00900881029109000090208947fd0109406d201c202e09000090218d47fd411c212ee007006d000940fd"
            "09000090219147fd001c212ee00b00fd096140390a13805229010a4ae96300390865403908e50152e867"
            "0039e003009115010094a8835ff829000090290140f9290140f93f0108eb81000054fd7b45a9ff830191"
            "c0035fd608010094"
        ),
        {
            0x100000F00: (
                "50000018f6ffff171800000000000000808182838485868788898a8b8c8d8e8f9091929394959697"
                "1337c0de4b4559213f000000010000001c00000002000000"
            ),
            0x100004000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100008080: (
                "aec0becdc0cf7bbecac9c1c4c27bcbbccfc37b8ac0cfbe8ad35b000000000000d3e4e1f1e1f1a6e4"
                "e7e7ece2ebadfeeee4f9b2bcf1e1f5b8e099000000000000"
            ),
        },
    ),
    # A scalar loop with a four byte table.
    "aarch64_O2_loop_four_byte_key": (
        "aarch64",
        0x1000006F8,
        (
            "ff8301d1fd7b05a9fd430191080080d229000090290140f9290140f9a9831ff800e4006fe00301ade003"
            "00ad4900009029a900910a0000904aa13c91eb0300912c6968380d0540924d696d38ac010c4a6c692838"
            "080500911f6900f121ffff54e0030091dd010094a8835ff829000090290140f9290140f93f0108eb8100"
            "0054fd7b45a9ff830191c0035fd6d0010094"
        ),
        {
            0x100000F00: (
                "50000018f6ffff171800000000000000808182838485868788898a8b8c8d8e8f9091929394959697"
                "1337c0de4b4559213f000000010000001c00000002000000"
            ),
            0x100004000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100008000: (
                "f40e000001000000000f000001000000093f39283f2e7a3935343c333d7a2a3b2e327a753f2e3975"
                "225a4052a3ac7643e0bd7c59a6b77417b0bf675fe0f17643a3f16b3718203a535a3f653a4e512d2c"
                "3e014f2a313101102e313a0e474b00004c5e5c6b5e6d195c68675f626019695a6d6119285e6d5c28"
                "71f9000000000000"
            ),
        },
    ),
    # ldr q, eor and str q back to the same address.
    "aarch64_O2_in_place": (
        "aarch64",
        0x100000CF8,
        (
            "40000090004005910000c03d21e4014f001c216e0000803d000840fd21e4010f001c212e000800fd0860"
            "4039290480520801094a08600039086440390801094a0864003965000014"
        ),
        {
            0x100008140: (
                "3d7a2a3b2e327a753f2e39752200000072444253445501424e4f4748460151405549010e4455420e"
                "592100000000000031310704050c4b181f1902050c4b1f03"
            ),
        },
    ),
    # Absolute addressing on i386.
    "i386_O2_five_byte_key": (
        "i386",
        0x11C10,
        (
            "5589e553575683ec5c0f57c00f2945d80f2945c80f2945b80f2945a831c9bbe6ffffffbe010000000f1f"
            "84000000000089f0bacdccccccf7e289d789c8bacdccccccf7e2c1ea028d0492f7d80fb6840318020100"
            "32836e40010088441dc2c1ef028d04bff7d80fb684031902010032836f40010088441dc383c10283c602"
            "83c30275ad8d45a8890424e84d0a000083c45c5e5f5b5dc3662e0f1f840000000000"
        ),
        {
            0x101C0: (
                "a5a5a5a5000000000000000000000000808182838485868788898a8b8c8d8e8f1f1f1f1f1f1f1f1f"
                "1f1f1f1f1f1f1f1f1337c0de2f6465762f6e756c6c004b4559213f00000000000000000001000000"
                "000000000200000000000000011b033ba001000033000000df180000bc01000014190000dc010000"
                "84190000fc010000"
            ),
            0x14040: (
                "e0bd7c59a6b77417b0bf675fe0f17643a3f16b3718203a535a3f653a4e512d2c3e014f2a31310110"
                "2e313a0e474b00004c5e5c6b5e6d195c68675f626019695a"
            ),
        },
    ),
    # A copy of readable text.
    "not_plain_copy": (
        "x86_64",
        0x100000650,
        (
            "554889e54883ec50488b05a1190000488b00488945f80f57c00f1145dc0f1145ccc745ec000000000f28"
            "05c12900000f2945b00f1005c22900000f1145bc488d7db0e8eb090000488b0562190000488b00483b45"
            "f875064883c4505dc3e8b209000066666666662e0f1f840000000000"
        ),
        {},
    ),
    # A copy of readable text.
    "not_plain_copy_aarch64": (
        "aarch64",
        0x100000658,
        (
            "ff8301d1fd7b05a9fd43019128000090080140f9080140f9a8831ff8ff3f00b900e4006fe0c3823ce0c3"
            "813c48000090080101910001c03de003803d00c1c03ce0c3803ce003009196030094a8835ff829000090"
            "290140f9290140f93f0108eb81000054fd7b45a9ff830191c0035fd67d030094"
        ),
        {},
    ),
    # Upper-casing readable text is not decoding.
    "not_upper_case": (
        "x86_64",
        0x1000007E0,
        (
            "554889e54883ec50488b0511180000488b00488945f80f57c00f2945e00f2945d00f2945c00f2945b031"
            "c0488d0d2e28000066666666662e0f1f8400000000000fb614088d729f8d7ae04080fe1a400fb6f70f43"
            "f240887405b048ffc04883f81c75dd488d7db0e836080000488b05ad170000488b00483b45f875064883"
            "c4505dc3e8fd070000660f1f840000000000"
        ),
        {
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100003040: (
                "48656c6c6f20576f726c642046726f6d2054686520436f6e66696700000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
        },
    ),
    # text[i] | 0x20.
    "not_case_fold": (
        "aarch64",
        0x100000934,
        (
            "ff8301d1fd7b05a9fd43019128000090080140f9080140f9a8831ff8ff3f00b900e4006fe0c3823ce0c3"
            "813c48000090080101910001c03d01e4014f001ca14ee003803d000940fd01e4010f001ca10ee00b00fd"
            "001940bd00a4082f0094010f0018000ee01b00bde0030091d6020094a8835ff829000090290140f92901"
            "40f93f0108eb81000054fd7b45a9ff830191c0035fd6bd020094"
        ),
        {},
    ),
    # One character replaced, the rest copied.
    "not_separator_replacement": (
        "x86_64",
        0x1000009B0,
        (
            "554889e54883ec50488b0541160000488b00488945f80f57d20f2955c00f2955e0f30f7e1d6726000066"
            "0f6f0dff0a0000660f6fc3660f74c1660f6f25ff0a0000660f3810dc0f2955d0f30f7e1546260000660f"
            "6fc2660f74c1660f3810d4660f6cda660f7f5db0f30f7e1530260000660f74ca660f6fc1660f3810d466"
            "0fd655c08b05202600003c20b95f0000000f44c10fb6151026000080fa200f44d18845c88855c90fb605"
            "fe2500003c200f44c18845ca0fb605f02500003c200f44c18845cb488d7db0e896090000488b057d1500"
            "00488b00483b45f875064883c4505dc3e85d090000660f1f840000000000"
        ),
        {},
    ),
    # A checksum stores no string.
    "not_checksum": (
        "x86_64",
        0x100000970,
        (
            "554889e531f6488d050327000031c99089f2c1e2050fb63c0131d631fe48ffc14883f94075ea488d3d87"
            "07000031c05de9d706000066662e0f1f840000000000"
        ),
        {},
    ),
    # Binary output is not text.
    "not_keystream_to_bytes": (
        "aarch64",
        0x100000AF0,
        (
            "ff8301d1fd7b05a9fd430191080080d229000090290140f9290140f9a9831ff8290080524a0000904a01"
            "0291eb2300914c6968388c01094b8915090b2c21494a6c692838080500911f6100f121ffff5428000090"
            "080540f9030140f9e023009121008052020380525f020094a8835ff829000090290140f9290140f93f01"
            "08eb81000054fd7b45a9ff830191c0035fd64f020094"
        ),
        {
            0x100004000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100008080: (
                "9112837f552199010203040566778899aabbccddee11223300000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
        },
    ),
    # The key is an argument.
    "not_unknown_key": (
        "aarch64",
        0x100000B84,
        (
            "ff8301d1fd7b05a9fd43019128000090080140f9080140f9a8831ff8ff2300f900e4006fe013833ce013"
            "823c280180520800084ae8230039000c010e080000b001c142fd001c212ee8230091090500912009000d"
            "090900912009000d090580520900094ae92f0039091100912009000d010c020e090000b022c542fd211c"
            "222ec90580520900094a0a3500914005000de0d300fc2118000ee16301bc0a4900914005000daa0e8052"
            "0a000a4aea6f00390b140052eb730039e9770039085900910009000dea7f003908e00352e8830039e023"
            "009128020094a8835ff829000090290140f9290140f93f0108eb81000054fd7b45a9ff830191c0035fd6"
            "0f020094"
        ),
        {
            0x100001580: (
                "2e7a3935343c333d2a003b002e00320009393928392e7a3935343c333d7a2a3b2e327a753f2e3975"
                "22257a75002575004b003031323334353637383961626364"
            ),
            0x100004000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
        },
    ),
    # The key is an argument.
    "not_unknown_key_x86_64": (
        "x86_64",
        0x100000A40,
        (
            "554889e54883ec50488b05b1150000488b00488945f80f57c00f2945e00f2945d00f2945c00f2945b031"
            "c0488d0d8e06000066666666662e0f1f8400000000000fb614084030fa885405b048ffc04883f81975ec"
            "488d7db0e8e5050000488b055c150000488b00483b45f875064883c4505dc3e8ac0500000f1f84000000"
            "0000"
        ),
        {
            0x100001100: (
                "09393928392e7a3935343c333d7a2a3b2e327a753f2e39752200000000000000257a75002575004b"
                "003031323334353637383961626364656600000000000000"
            ),
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
        },
    ),
    # The source is an argument pointer.
    "not_argument_source": (
        "x86_64",
        0x100000B40,
        (
            "554889e54883ec50488b05b1140000488b00488945f80f57c00f2945e00f2945d00f2945c00f2945b031"
            "c00f1f4400000fb60c0780f15a884c05b048ffc04883f81975ec488d7db0e8f5040000488b056c140000"
            "488b00483b45f875064883c4505dc3e8bc0400000f1f840000000000"
        ),
        {
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
        },
    ),
    # The bound is an argument.
    "not_argument_length": (
        "x86_64",
        0x100000BB0,
        (
            "554889e54883ec50488b0541140000488b00488945f80f57c00f2945e00f2945d00f2945c00f2945b085"
            "ff7e2889f831c9488d15180500000f1f8400000000000fb634114080f65a4088740db048ffc14839c875"
            "eb488d7db0e874040000488b05eb130000488b00483b45f875064883c4505dc3e83b0400000f1f800000"
            "0000"
        ),
        {
            0x100001100: (
                "09393928392e7a3935343c333d7a2a3b2e327a753f2e39752200000000000000257a75002575004b"
                "003031323334353637383961626364656600000000000000"
            ),
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
        },
    ),
    # The loop never ends.
    "not_endless_loop": (
        "x86_64",
        0x100000C30,
        (
            "554889e531c0488d0dc30400000f1f0089c24869d21f85eb5148c1ea236bd2e701c20fb6140a80f25a89"
            "c683e63f885435c0ffc0ebda662e0f1f840000000000"
        ),
        {
            0x100001100: (
                "09393928392e7a3935343c333d7a2a3b2e327a753f2e39752200000000000000257a75002575004b"
                "003031323334353637383961626364656600000000000000"
            ),
        },
    ),
    # A hundred million iterations.
    "not_huge_bound": (
        "aarch64",
        0x100000F28,
        (
            "080080d2a9c295d2e928bcf2498fc2f2c9f5e8f20a0380920b0000b06b4116914c0b80520d209c52adbe"
            "a0724e000090ce2103910f7dc99b10010fcbef05508beffd44d3ef2d0a9bef696838ef010c4a10114092"
            "cf693038080500911f010deba1feff54400000900020039159010014"
        ),
        {
            0x100001580: (
                "2e7a3935343c333d2a003b002e00320009393928392e7a3935343c333d7a2a3b2e327a753f2e3975"
                "22257a75002575004b003031323334353637383961626364"
            ),
        },
    ),
    # Hex digits looked up with data as the index.
    "not_table_lookup": (
        "aarch64",
        0x100000F98,
        (
            "ff8301d1fd7b05a9fd43019128000090080140f9080140f9a8831ff800e4006fe00301ade00300ad4800"
            "009008010291090140390a0540390b0940390c0d40392d0d40924a0d40926b0d40928c0d4092090000b0"
            "29c916912d696d382a696a382b696b382c696c38ed030039ea070039eb0b0039ec0f00390a1140390b15"
            "40390c1940390d1d40394a0d40926b0d40928c0d4092ad0d40922a696a382b696b382c696c382d696d38"
            "ea130039eb170039ec1b0039ed1f00390a2140390b2540390c2940390d2d40394a0d40926b0d40928c0d"
            "4092ad0d40922a696a382b696b382c696c382d696d38ea230039eb270039ec2b0039ed2f00390a314039"
            "0b3540390c3940390d3d40394a0d40926b0d40928c0d4092ad0d40922a696a382b696b382c696c382d69"
            "6d38ea330039eb370039ec3b0039ed3f00390a4140390b4540390c4940390d4d40394a0d40926b0d4092"
            "8c0d4092ad0d40922a696a382b696b382c696c382d696d38ea430039eb470039ec4b0039ed4f00390a51"
            "40390b5540390c594039085d40394a0d40926b0d40928c0d4092080d40922a696a382b696b382c696c38"
            "28696838ea530039eb570039ec5b0039e85f0039e0030091e9000094a8835ff8090000f0290140f92901"
            "40f93f0108eb81000054fd7b45a9ff830191c0035fd6d0000094"
        ),
        {},
    ),
    # Readable text widened to UTF-16.
    "not_widening": (
        "x86_64",
        0x100000DF0,
        (
            "554889e54881ec90000000488b05fe110000488b00488945f80f57c00f2945e00f2945d00f2945c00f29"
            "45b00f2945a00f2945900f2945800f298570ffffff31c0488d0d082200000f1f8400000000000fbe1408"
            "6689944570ffffff48ffc04883f81c75eb488b05ac110000488b08488dbd70ffffffbe02000000ba1c00"
            "0000e8fb010000488b0584110000488b00483b45f875094881c4900000005dc3e8d1010000666666662e"
            "0f1f840000000000"
        ),
        {
            0x100002000: (
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
            0x100003040: (
                "48656c6c6f20576f726c642046726f6d2054686520436f6e66696700000000000000000000000000"
                "000000000000000000000000000000000000000000000000"
            ),
        },
    ),
}

POSITIVES = {
    "x86_64_O0_single_byte_xor": (TEXT, "ascii", 0x100002020, "xor", "5a", 25),
    "x86_64_O1_five_byte_key": (TEXT, "ascii", 0x100002050, "xor", "4b4559213f", 25),
    "x86_64_O2_vector_add": (TEXT, "ascii", 0x100003070, "add", "07", 25),
    "x86_64_O2_vector_rotate": (TEXT, "ascii", 0x1000030F0, "rotate", None, 25),
    "x86_64_O2_vector_xor": (LONG_TEXT, "ascii", 0x100003190, "xor", "6b", 68),
    "x86_64_O2_utf16": (TEXT, "utf-16le", 0x100003110, "xor", "a5", 50),
    "x86_64_O2_in_place": (TEXT, "ascii", 0x100003170, "xor", "21", 25),
    "x86_64_O1_not": (TEXT, "ascii", 0x1000020D0, "not", None, 25),
    "x86_64_O2_scalar_subtract": (TEXT, "ascii", 0x100002090, "add", "a5", 25),
    "aarch64_O0_five_byte_key": (TEXT, "ascii", 0x10000804C, "xor", "4b4559213f", 25),
    "aarch64_O0_utf16": (TEXT, "utf-16le", 0x1000080E8, "xor", "a5", 50),
    "aarch64_O2_vector_xor": (LONG_TEXT, "ascii", 0x100008170, "xor", "6b", 68),
    "aarch64_O2_index_xor": (TEXT, "ascii", 0x1000080A0, "xor", None, 25),
    "aarch64_O2_loop_four_byte_key": (TEXT, "ascii", 0x10000802A, "xor", "1337c0de", 25),
    "aarch64_O2_in_place": (TEXT, "ascii", 0x100008150, "xor", "21", 25),
    "i386_O2_five_byte_key": (TEXT, "ascii", 0x14054, "xor", "4b4559213f", 25),
}


class Memory:
    """The binary view of one case: the pages the function reads."""

    def __init__(self, pages: dict, read_only: bool = False) -> None:
        self.pages = {start: bytes.fromhex(data) for start, data in pages.items()}
        self.read_only = read_only

    def read_memory(self, address: int, size: int) -> bytes | None:
        for start, data in self.pages.items():
            if start <= address and address + size <= start + len(data):
                return data[address - start : address - start + size]
        return None

    def is_read_only(self, address: int, size: int = 1) -> bool:
        return self.read_only


def _load(name: str):
    arch, address, code, pages = CODE_AND_DATA[name]
    records = decode_function_bytes(
        bytes.fromhex(code), address=address, arch_target=TRIPLES[arch]
    )
    return records, build_function_cfg(records, address), pages


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("name", sorted(POSITIVES))
def test_decoded_string_is_recovered(name):
    records, cfg, pages = _load(name)
    value, encoding, source, operation, key, length = POSITIVES[name]
    found = decoded_strings.recover_decoded_strings(records, cfg, Memory(pages))
    assert len(found) == 1
    entry = found[0]
    assert entry["value"] == value
    assert entry["encoding"] == encoding
    assert entry["source"] == hex(source)
    assert entry["operation"] == operation
    assert entry.get("key") == key
    assert entry["length"] == length
    assert entry["source_writable"] is True
    assert records[0].address <= int(entry["at"], 16) <= records[-1].address


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("name", sorted(set(CODE_AND_DATA) - set(POSITIVES)))
def test_look_alike_is_not_reported(name):
    records, cfg, pages = _load(name)
    assert decoded_strings.recover_decoded_strings(records, cfg, Memory(pages)) == []


@pytest.mark.needs_disassembler
def test_read_only_source_is_not_marked_writable():
    records, cfg, pages = _load("x86_64_O0_single_byte_xor")
    found = decoded_strings.recover_decoded_strings(records, cfg, Memory(pages, read_only=True))
    assert "source_writable" not in found[0]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("name", ["x86_64_O0_single_byte_xor", "aarch64_O2_vector_xor"])
def test_source_outside_the_image_is_not_reported(name):
    records, cfg, _pages = _load(name)
    assert decoded_strings.recover_decoded_strings(records, cfg, Memory({})) == []
    assert decoded_strings.recover_decoded_strings(records, cfg, None) == []


@pytest.mark.needs_disassembler
@pytest.mark.parametrize(
    "cfg",
    [
        None,
        {},
        {"loop_count": 1},
        {"loop_count": 1, "blocks": [{"instructions": 1}], "edges": []},
        {"loop_count": 1, "blocks": [{"instructions": 0}], "edges": []},
        {"loop_count": 1, "blocks": "no", "edges": 3},
    ],
)
def test_malformed_cfg_reports_nothing(cfg):
    records, _cfg, pages = _load("x86_64_O0_single_byte_xor")
    assert decoded_strings.recover_decoded_strings(records, cfg, Memory(pages)) == []


@pytest.mark.needs_disassembler
def test_edge_outside_the_graph_reports_nothing():
    records, cfg, pages = _load("x86_64_O0_single_byte_xor")
    broken = {**cfg, "edges": [*cfg["edges"], {"src": 0, "dst": 999, "kind": "jump"}]}
    assert decoded_strings.recover_decoded_strings(records, broken, Memory(pages)) == []


@pytest.mark.needs_disassembler
def test_iteration_limit_reports_nothing(monkeypatch):
    records, cfg, pages = _load("x86_64_O0_single_byte_xor")
    monkeypatch.setattr(decoded_strings, "MAX_LOOP_ITERATIONS", 8)
    assert decoded_strings.recover_decoded_strings(records, cfg, Memory(pages)) == []


@pytest.mark.needs_disassembler
def test_steps_are_limited_per_binary(monkeypatch):
    records, cfg, pages = _load("x86_64_O0_single_byte_xor")
    memory = Memory(pages)
    assert decoded_strings.recover_decoded_strings(records, cfg, memory)
    monkeypatch.setattr(decoded_strings, "MAX_STEPS_PER_BINARY", memory.decoded_string_steps)
    assert decoded_strings.recover_decoded_strings(records, cfg, memory) == []


def test_summary_is_deduplicated_and_sorted_by_address():
    entry = {"value": "hello world", "encoding": "ascii", "source": "0x20", "at": "0x1004"}
    other = {"value": "other value", "encoding": "ascii", "source": "0x40", "at": "0x2004"}
    functions = {
        "0x3000::c": {"name": "c", "address": "0x3000", "decoded_strings": [entry]},
        "0x2000::b": {"name": "b", "address": "0x2000", "decoded_strings": [other]},
        "0x1000::a": {"name": "a", "address": "0x1000", "decoded_strings": [entry]},
        "0x4000::d": {"name": "d", "address": "0x4000"},
    }
    summary = decoded_strings.summarize_decoded_strings(functions)
    assert [(e["function"], e["address"], e["value"]) for e in summary] == [
        ("a", "0x1000", "hello world"),
        ("b", "0x2000", "other value"),
    ]
    assert decoded_strings.summarize_decoded_strings(None) == []


def test_summary_is_capped(monkeypatch):
    monkeypatch.setattr(decoded_strings, "MAX_DECODED_STRINGS", 2)
    entries = [{"value": f"value {i}", "source": hex(i), "at": "0x1"} for i in range(5)]
    functions = {"0x1000::a": {"name": "a", "address": "0x1000", "decoded_strings": entries}}
    assert len(decoded_strings.summarize_decoded_strings(functions)) == 2


def test_reviews_read_built_and_decoded_strings():
    built = {"value": "\\\\.\\VMCI", "function": "a"}
    decoded = {"value": "WinSta0\\Default", "function": "b"}
    metadata = {"stack_strings": [built], "decoded_strings": [dict(built), decoded]}
    assert decoded_strings.built_or_decoded_strings(metadata) == [built, decoded]
    assert _client_device_paths(metadata) == ["\\\\.\\VMCI"]
    assert _interactive_desktop_evidence(metadata) == ["WinSta0\\Default"]
    assert "WinSta0\\Default" in set(_iter_strings(metadata))


def test_rule_flags_functions_with_decoded_strings():
    functions = {
        "0x1000::decode": {
            "name": "decode",
            "address": "0x1000",
            "assembly": "ret",
            "decoded_strings": [{"value": "hello world"}],
        },
        "0x2000::plain": {"name": "plain", "address": "0x2000", "assembly": "ret"},
    }
    rule = {
        "id": "DECODED_CONSTANT_STRINGS",
        "check_type": "function_flag",
        "check_field": "decoded_strings",
    }
    results = review_disassembled_functions([{rule["id"]: rule}], functions, 10)
    assert [e["function"] for e in results["DECODED_CONSTANT_STRINGS"]] == ["decode"]

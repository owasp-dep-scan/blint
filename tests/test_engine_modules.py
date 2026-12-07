"""Tests for the v4 engine modules: absint, entropy, similarity, toolchain.

The block-graph tests over the operand model live in
``tests/test_cfg_blocks.py``.
"""

import struct

from blint.lib.absint import interpret_arm64, recover_arm64_stack_strings
from blint.lib.entropy import analyze_packing, shannon_entropy
from blint.lib.similarity import (
    compute_import_hash,
    function_cfg_hash,
    function_fuzzy_hash,
)
from blint.lib.toolchain import infer_toolchain


class TestArm64Absint:
    def test_movz_movk_builds_value(self):
        # nyxstone's real forms: movz prints as `mov` with a decimal
        # immediate, and movk shifts are multiples of 16.
        state = interpret_arm64(["mov x8, #47", "movk x8, #117, lsl #16"])
        value, width = state.get_register("x8")
        assert value == 0x75002F
        assert width == 8

    def test_store_into_frame_slot(self):
        state = interpret_arm64(
            [
                "mov x8, #65",
                "str x8, [sp, #64]",
            ]
        )
        assert state.slots[("sp", 64)] == 0x41
        assert state.slots[("sp", 65)] == 0

    def test_stur_negative_offset(self):
        state = interpret_arm64(
            [
                "mov x8, #65",
                "stur x8, [x29, #-24]",
            ]
        )
        assert state.slots[("x29", -24)] == 0x41

    def test_call_clobbers_caller_saved_only(self):
        state = interpret_arm64(
            [
                "mov x0, #7",
                "mov x19, #9",
                "bl #4660",
            ]
        )
        assert state.get_register("x0") is None
        assert state.get_register("x19")[0] == 9

    def test_zero_register_reads_zero(self):
        state = interpret_arm64([])
        assert state.get_register("xzr") == (0, 8)

    def test_unknown_writer_invalidates(self):
        state = interpret_arm64(
            [
                "mov x8, #5",
                "ldr x8, [x9]",
            ]
        )
        assert state.get_register("x8") is None

    def test_recover_stack_string(self):
        # '/usr' as one 32-bit little-endian store: 0x7273752F puts the bytes
        # 2F 75 72 73 at sp+8. mov supplies the low half, movk the high one,
        # in the decimal form nyxstone prints.
        assembly = "mov w8, #29999\nmovk w8, #29299, lsl #16\nstr w8, [sp, #8]"
        recovered = recover_arm64_stack_strings(assembly)
        values = [entry["value"] for entry in recovered]
        assert "/usr" in values


class TestEntropy:
    def test_shannon_bounds(self):
        assert shannon_entropy(b"") == 0.0
        assert shannon_entropy(b"\x00" * 100) == 0.0
        assert shannon_entropy(bytes(range(256)) * 4) > 7.99

    def test_packer_signature_high(self):
        sections = [
            {
                "name": ".text",
                "virtual_address": 0x1000,
                "virtual_size": 0x100,
                "raw_size": 0x100,
                "file_offset": 0x400,
                "executable": True,
                "writable": False,
                "bytes": b"\x90" * 256,
            },
            {
                "name": "UPX0",
                "virtual_address": 0x2000,
                "virtual_size": 0x100,
                "raw_size": 0x100,
                "file_offset": 0x800,
                "executable": True,
                "writable": True,
                "bytes": bytes(range(256)) * 4,
            },
        ]
        result = analyze_packing(sections, 0x1000, 5, 0x2000)
        assert result["packed_likelihood"] == "high"
        assert result["packers"] == ["UPX"]
        assert "writable_executable_section:UPX0" in result["findings"]

    def test_clean_binary_low(self):
        code = b"".join(struct.pack("<B", i % 7) for i in range(512))
        sections = [
            {
                "name": ".text",
                "virtual_address": 0x1000,
                "virtual_size": 0x200,
                "raw_size": 0x200,
                "file_offset": 0x400,
                "executable": True,
                "writable": False,
                "bytes": code,
            },
        ]
        result = analyze_packing(sections, 0x1000, 40, 0x1000)
        assert result["packed_likelihood"] == "low"
        assert result["packers"] == []

    def test_macho_overlay_skipped(self):
        code = b"\x90" * 32
        sections = [
            {
                "name": "__text",
                "virtual_address": 0x1000,
                "virtual_size": 0x20,
                "raw_size": 0x20,
                "file_offset": 0x100,
                "executable": True,
                "writable": False,
                "bytes": code,
            },
        ]
        # A large tail (the code signature on real binaries) must not fire.
        result = analyze_packing(sections, 0x1000, 30, 0x10000, is_macho=True)
        assert "file_overlay" not in result["findings"]
        result_pe = analyze_packing(sections, 0x1000, 30, 0x10000, is_macho=False)
        assert "file_overlay" in result_pe["findings"]


class TestSimilarity:
    def test_fuzzy_hash_ignores_operands(self):
        one = function_fuzzy_hash("mov eax, 1\npush rbp\nret")
        two = function_fuzzy_hash("mov ebx, 99\npush rdi\nret")
        assert one == two
        three = function_fuzzy_hash("mov eax, 1\nret")
        assert one != three

    def test_fuzzy_hash_empty(self):
        assert function_fuzzy_hash("") == ""

    def test_cfg_hash_shape_only(self):
        base = {"block_count": 3, "edge_count": 3, "cyclomatic_complexity": 2}
        assert function_cfg_hash(base) == function_cfg_hash(dict(base))
        changed = dict(base, block_count=4)
        assert function_cfg_hash(base) != function_cfg_hash(changed)
        assert function_cfg_hash(None) == ""

    def test_import_hash_stable_across_decoration(self):
        elf_names = ["memcpy@GLIBC_2.2.5", "malloc", "__stack_chk_fail@@GLIBC_2.4"]
        pe_names = ["__imp_memcpy", "_malloc", "__stack_chk_fail"]
        assert compute_import_hash(elf_names) == compute_import_hash(pe_names)
        assert compute_import_hash(["memcpy"]) != compute_import_hash(["memset"])
        assert compute_import_hash([]) == ""


class TestToolchain:
    def test_comment_section_compilers(self):
        metadata = {
            "build_info": {
                "compiler_version": "rustc version 1.98.0 (88d9e12ae 2026-08-18)\x00"
                "Linker: LLD 22.1.8\x00GCC: (GNU) 9.4.0"
            }
        }
        toolchain = infer_toolchain(metadata)
        names = {c["name"] for c in toolchain["compilers"]}
        assert {"rustc", "gcc", "lld"} <= names

    def test_macho_build_version_tools(self):
        metadata = {"tools": [{"tool": "clang", "version": "15.0.0"}]}
        toolchain = infer_toolchain(metadata)
        assert toolchain["compilers"][0]["name"] == "clang"
        assert toolchain["compilers"][0]["source"] == "LC_BUILD_VERSION"

    def test_glibc_from_symbol_versions(self):
        metadata = {"symbols_version": [{"name": "GLIBC_2.34"}]}
        toolchain = infer_toolchain(metadata)
        assert toolchain["libc"] == "glibc"

    def test_runtime_symbol_detection(self):
        metadata = {
            "symtab_symbols": [
                {"name": "runtime.morestack_noctxt"},
                {"name": "objc_msgSend"},
                {"name": "_RNvCs806nzKq9KaB_4core3ptr9drop_glue"},
            ]
        }
        toolchain = infer_toolchain(metadata)
        runtimes = {r["name"] for r in toolchain["runtimes"]}
        assert {"go", "objective-c", "rust"} <= runtimes

    def test_empty_metadata_is_honest(self):
        toolchain = infer_toolchain({})
        assert toolchain == {"compilers": [], "linkers": [], "runtimes": [], "libc": None}


class TestCanonicalCfgHash:
    def test_shape_identical_graphs_hash_equal(self):
        def graph(offset):
            return {
                "blocks": [
                    {"start": hex(offset), "end": hex(offset + 4), "instructions": 2},
                    {"start": hex(offset + 4), "end": hex(offset + 8), "instructions": 1},
                ],
                "edges": [
                    {"src": 0, "dst": 1, "kind": "jump"},
                    {"src": 0, "dst": 1, "kind": "fallthrough"},
                ],
            }

        # Same shape at different addresses hashes the same.
        assert function_cfg_hash(graph(0x1000)) == function_cfg_hash(graph(0x9000))

    def test_different_shapes_hash_differently(self):
        one = {
            "blocks": [
                {"start": "0x0", "end": "0x4", "instructions": 2},
                {"start": "0x4", "end": "0x8", "instructions": 1},
            ],
            "edges": [{"src": 0, "dst": 1, "kind": "jump"}],
        }
        two = {
            "blocks": [
                {"start": "0x0", "end": "0x4", "instructions": 2},
                {"start": "0x4", "end": "0x8", "instructions": 5},
            ],
            "edges": [{"src": 0, "dst": 1, "kind": "jump"}],
        }
        assert function_cfg_hash(one) != function_cfg_hash(two)

    def test_count_only_fallback_still_works(self):
        counts_only = {"block_count": 3, "edge_count": 3, "cyclomatic_complexity": 2}
        assert len(function_cfg_hash(counts_only)) == 16

    def test_dense_graph_hashes_in_bounded_time(self):
        """Refinement colors must stay fixed-width.

        Carrying raw nested signatures forward grows each color by a factor
        of its out-degree per round, so a few-hundred-block function with
        branching blocks becomes tens of kilobytes per block and dominates
        the parse. A dense 400-block graph is the regression canary.
        """
        import time

        block_count = 400
        graph = {
            "blocks": [
                {"start": hex(0x1000 + i * 4), "end": hex(0x1004 + i * 4), "instructions": i % 7}
                for i in range(block_count)
            ],
            "edges": [
                {"src": i, "dst": (i + step) % block_count, "kind": "jump"}
                for i in range(block_count)
                for step in (1, 2, 3)
            ],
        }
        started = time.perf_counter()
        digest = function_cfg_hash(graph)
        assert len(digest) == 16
        assert time.perf_counter() - started < 1.0

    def test_refinement_separates_graphs_sharing_aggregates(self):
        """Two graphs with identical counts but different wiring must differ."""

        def graph(edges):
            return {
                "blocks": [
                    {"start": hex(i * 4), "end": hex(i * 4 + 4), "instructions": 2}
                    for i in range(4)
                ],
                "edges": [{"src": s, "dst": d, "kind": "jump"} for s, d in edges],
            }

        chain = graph([(0, 1), (1, 2), (2, 3)])
        star = graph([(0, 1), (0, 2), (0, 3)])
        assert function_cfg_hash(chain) != function_cfg_hash(star)


class TestImportHashFormats:
    def test_pe_imports_list(self):
        assert compute_import_hash(["Rpcrt4.dll::RpcImpersonateClient"]) != ""

    def test_macho_undefined_symbol_names(self):
        # blint prefixes Mach-O undefined symbols with `dylib::`; the same
        # decoration must normalize away so cross-naming stays stable.
        with_origin = compute_import_hash(["/usr/lib/libSystem.B.dylib::___assert_rtn"])
        bare = compute_import_hash(["___assert_rtn"])
        assert with_origin == bare

    def test_elf_imported_dynamic_symbols(self):
        assert compute_import_hash(["memcpy@GLIBC_2.2.5"]) != compute_import_hash([])

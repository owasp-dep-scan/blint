"""Inputs that carry more than one instruction set: universal Mach-O slices
and the CHPE code range split of ARM64EC/ARM64X PE images."""

import os
from pathlib import Path

import pytest

from blint.lib.abi import ABI_NOT_MODELLED, resolve_convention
from blint.lib.binary import parse
from blint.lib.code_slices import _code_range_mismatch, _merge_coverage
from blint.lib.disassembler import code_range_kind
from blint.lib.memsafe.model import NotAssessedReason
from blint.lib.memsafe.runner import analyze_binary

DATA = Path(__file__).resolve().parent / "data"
UNIVERSAL = DATA / "universal"

BIN05_UNIVERSAL = UNIVERSAL / "bin05-universal-O0.dylib"
BIN05_UNIVERSAL_O2 = UNIVERSAL / "bin05-universal-O2.dylib"
BIN05_THIN_ARM64 = UNIVERSAL / "bin05-thin-arm64-O0.dylib"
BIN05_THIN_X86_64 = UNIVERSAL / "bin05-thin-x86_64-O0.dylib"
MIX_ARM64EC = UNIVERSAL / "mix-arm64ec.exe"
EC_ARM64EC = UNIVERSAL / "ec-arm64ec.exe"
EC_ARM64X = UNIVERSAL / "ec-arm64x.exe"

# Mnemonic probes that only one instruction set emits (nyxstone prints
# x86-64 in Intel syntax). A record decoded under its own architecture
# matches its own set and never the other's.
X86_ONLY = ("push ", "pop ", "rip + ")
AARCH64_ONLY = ("stp ", "ldp ", "adrp ", "blr ", "cbz ")


@pytest.mark.needs_disassembler
class TestUniversalMacho:
    def test_both_slices_are_disassembled(self):
        metadata = parse(str(BIN05_UNIVERSAL), True)
        assert metadata.get("is_universal") is True
        blocks = metadata.get("slice_disassembly") or {}
        assert set(blocks) == {"1"}
        block = blocks["1"]
        assert block["arch"] == "arm64"
        assert block["triple"] == "aarch64-apple-macosx"
        assert block["convention"] == "apple-arm64"
        disassembled = block.get("disassembled_functions") or {}
        assert block["functions_disassembled"] == len(disassembled)
        assert len(disassembled) > 0
        # The primary slice keeps the top-level keys, and its x86_64
        # records carry no slice tag (that is what a thin build's output
        # must keep looking like).
        primary = metadata.get("disassembled_functions") or {}
        assert len(primary) > 0
        assert all("slice" not in record for record in primary.values())

    def test_slice_records_carry_their_slice(self):
        metadata = parse(str(BIN05_UNIVERSAL), True)
        block = (metadata.get("slice_disassembly") or {}).get("1") or {}
        for record in (block.get("disassembled_functions") or {}).values():
            assert record.get("slice") == "arm64"
        # The source's own symbols decode: the corpus fixture exports them.
        names = {
            record.get("name") for record in (block.get("disassembled_functions") or {}).values()
        }
        assert "_sum16" in names

    def test_slice_matches_the_same_code_as_a_thin_build(self):
        """The slice's decode equals the same bytes disassembled standalone.

        The committed thin build compiles the same source with the same
        flags; its arm64 __text is byte-identical to the slice's. Only the
        slice tag differs.
        """
        thin = parse(str(BIN05_THIN_ARM64), True)
        universal = parse(str(BIN05_UNIVERSAL), True)
        thin_records = thin.get("disassembled_functions") or {}
        block = (universal.get("slice_disassembly") or {}).get("1") or {}
        slice_records = block.get("disassembled_functions") or {}
        assert set(thin_records) == set(slice_records)
        for key, record in thin_records.items():
            assert record["assembly"] == slice_records[key]["assembly"]
            stripped = {k: v for k, v in slice_records[key].items() if k != "slice"}
            assert record == stripped, key

    def test_primary_slice_output_is_the_thin_builds(self):
        """A thin build reports exactly what the same slice reports: the
        primary slice's records equal the thin x86_64 build's records."""
        thin = parse(str(BIN05_THIN_X86_64), True)
        universal = parse(str(BIN05_UNIVERSAL), True)
        assert universal.get("disassembled_functions") == thin.get("disassembled_functions")

    def test_slice_call_site_arguments_under_the_slice_convention(self):
        metadata = parse(str(BIN05_UNIVERSAL), True)
        block = (metadata.get("slice_disassembly") or {}).get("1") or {}
        coverage = block.get("call_site_arguments_coverage") or {}
        assert coverage.get("functions_total", 0) > 0
        assert coverage.get("functions_no_abi", 0) == 0
        # The fixture's arm64 code calls memset with a constant size (64);
        # recovered under apple-arm64's x0-x7, not another convention.
        entries = block.get("call_site_arguments") or []
        assert any(
            entry.get("callee") == "_memset"
            and entry.get("argument") == 2
            and entry.get("value") == 64
            for entry in entries
        )

    def test_o2_slice(self):
        metadata = parse(str(BIN05_UNIVERSAL_O2), True)
        block = (metadata.get("slice_disassembly") or {}).get("1") or {}
        assert block.get("convention") == "apple-arm64"
        assert len(block.get("disassembled_functions") or {}) > 0

    def test_no_disassemble_leaves_no_slice_block(self):
        metadata = parse(str(BIN05_UNIVERSAL), False)
        assert metadata.get("is_universal") is True
        assert "slice_disassembly" not in metadata

    def test_both_slices_share_one_budget(self):
        metadata = parse(str(BIN05_UNIVERSAL), True)
        report = analyze_binary(
            str(BIN05_UNIVERSAL),
            metadata,
            max_function_instructions=20000,
            max_binary_instructions=50,
        )
        assert len(report.coverage) == 2
        primary, other = report.coverage
        # The binary budget runs out on the primary slice, and the second
        # slice's functions are recorded as not assessed, never dropped.
        exhausted = NotAssessedReason.BUDGET_EXHAUSTED.value
        assert any(n.reason.value == exhausted for n in primary.not_assessed)
        assert any(n.reason.value == exhausted for n in other.not_assessed)
        assert other.functions_known > 0


@pytest.mark.memsafe_corpus
@pytest.mark.needs_disassembler
class TestBinLsSlices:
    """The macOS system binary carries three slices (x86_64, arm64e and the
    arm64e.x1 subtype); skipped wherever that file is absent."""

    @pytest.fixture
    def metadata(self):
        if not os.path.exists("/bin/ls"):
            pytest.skip("/bin/ls not available")
        parsed = parse("/bin/ls", True)
        if not parsed.get("is_universal"):
            pytest.skip("/bin/ls is not a universal binary")
        return parsed

    def test_every_arm64_slice_is_analysed_under_its_own_name(self, metadata):
        blocks = metadata.get("slice_disassembly") or {}
        arm64_blocks = {
            b["arch"]: b for b in blocks.values() if str(b["arch"]).startswith("arm64")
        }
        assert arm64_blocks, "no arm64 slice was disassembled"
        for arch, block in arm64_blocks.items():
            assert block["triple"] == "aarch64-apple-macosx"
            assert block["convention"] == "apple-arm64"
            for record in (block.get("disassembled_functions") or {}).values():
                assert record.get("slice") == arch

    def test_arm64e_pointer_authentication_decodes(self, metadata):
        blocks = metadata.get("slice_disassembly") or {}
        arm64e = next((b for b in blocks.values() if b["arch"] == "arm64e"), None)
        if arm64e is None:
            pytest.skip("no arm64e slice in this /bin/ls")
        records = arm64e.get("disassembled_functions") or {}
        assert any(record.get("has_pac") for record in records.values())


@pytest.mark.needs_disassembler
class TestArm64EcSplit:
    def test_header_facts_and_chpe_block(self):
        metadata = parse(str(MIX_ARM64EC), False)
        assert metadata.get("is_arm64ec") is True
        assert metadata.get("machine_type") == "AMD64"
        chpe = metadata.get("chpe_code_ranges") or {}
        assert chpe.get("status") == "parsed"
        kinds = [entry["type"] for entry in chpe.get("ranges") or []]
        assert kinds == ["arm64ec", "x86_64"]
        starts = [int(entry["start"], 16) for entry in chpe["ranges"]]
        assert starts == sorted(starts)

    def test_nominal_triple_names_the_hybrid(self):
        assert parse(str(MIX_ARM64EC), False).get("llvm_target_tuple") == "arm64ec-pc-windows-msvc"
        assert parse(str(EC_ARM64X), False).get("llvm_target_tuple") == "arm64x-pc-windows-msvc"
        # A plain x64 PE keeps the triple its machine names.
        plain = parse(str(DATA / "pe" / "msvc-hello-x64.exe"), False)
        assert (plain.get("llvm_target_tuple") or "").startswith("x86_64-")

    def test_each_range_decodes_as_its_own_instruction_set(self):
        metadata = parse(str(MIX_ARM64EC), True)
        records = metadata.get("disassembled_functions") or {}
        kinds = {record.get("code_range") for record in records.values()}
        assert kinds == {"arm64ec", "x86_64"}
        for record in records.values():
            assembly = record.get("assembly") or ""
            kind = record.get("code_range")
            if kind == "x86_64":
                assert record["arch_target"] == "x86_64-pc-windows-msvc"
                assert not any(mnemonic in assembly for mnemonic in AARCH64_ONLY)
            else:
                assert record["arch_target"] == "arm64ec-pc-windows-msvc"
                assert not any(mnemonic in assembly for mnemonic in X86_ONLY)
                assert assembly.strip() != ""
        # The x86-64 range's own prologues appear, and the AArch64 prologues
        # stay inside the ARM64EC ranges.
        x64 = [r for r in records.values() if r.get("code_range") == "x86_64"]
        assert any("push " in (r.get("assembly") or "") for r in x64)
        ec = [r for r in records.values() if r.get("code_range") == "arm64ec"]
        assert any("stp " in (r.get("assembly") or "") for r in ec)

    def test_arm64x_carries_all_three_kinds(self):
        metadata = parse(str(EC_ARM64X), True)
        records = metadata.get("disassembled_functions") or {}
        kinds = {record.get("code_range") for record in records.values()}
        assert kinds == {"arm64", "arm64ec", "x86_64"}
        arm64_records = [r for r in records.values() if r.get("code_range") == "arm64"]
        assert arm64_records
        assert all(r["arch_target"] == "aarch64-pc-windows-msvc" for r in arm64_records)

    def test_cross_range_call_argument_recovered_as_x64(self):
        metadata = parse(str(MIX_ARM64EC), True)
        entries = metadata.get("call_site_arguments") or []
        # x64part's x64_fill builds memset(dst, 'x', n): the character is
        # recovered in the second Win64 argument register under the x64
        # convention, tagged with its kind.
        match = [
            e
            for e in entries
            if str(e.get("callee", "")).endswith("memset") and e.get("architecture") == "x86_64"
        ]
        assert match
        assert any(e.get("argument") == 1 and e.get("value") == 120 for e in match)

    def test_arm64ec_callsites_refuse_the_aarch64_registers(self):
        """ARM64EC convention in the table, not plain AAPCS64: the x64-style
        restricted variadic set is stated, and the blocked registers are in
        neither preservation set."""
        convention, reason = resolve_convention("PE", "arm64ec-pc-windows-msvc")
        assert reason is None and convention.name == "arm64ec"
        assert convention.integer_argument_registers == tuple(f"x{i}" for i in range(8))
        assert convention.variadic_argument_registers == tuple(f"x{i}" for i in range(4))
        for blocked in ("x13", "x14", "x23", "x24", "x28"):
            assert blocked not in convention.caller_saved
            assert blocked not in convention.callee_saved
        for blocked in ("v16", "v31"):
            assert blocked not in convention.caller_saved
        assert resolve_convention("ELF", "arm64ec-pc-windows-msvc") == (None, ABI_NOT_MODELLED)

    def test_coverage_record_for_the_hybrid_image(self):
        metadata = parse(str(MIX_ARM64EC), True)
        report = analyze_binary(str(MIX_ARM64EC), metadata)
        (record,) = report.coverage
        assert record.binary.architecture == "arm64ec"
        assert record.binary.slice is None
        assert record.functions_analysed > 0

    def test_unreadable_code_range_map_is_a_named_skip(self):
        metadata = {
            "binary_type": "PE",
            "machine_type": "AMD64",
            "is_arm64ec": True,
            "llvm_target_tuple": "arm64ec-pc-windows-msvc",
            "disassembly_skipped": "chpe_code_range_map_unavailable",
            "hashes": {"sha256": "a" * 64},
        }
        report = analyze_binary("x.exe", metadata)
        (record,) = report.coverage
        assert record.functions_analysed == 0
        assert record.not_assessed[0].reason is NotAssessedReason.NOT_DISASSEMBLED
        assert "chpe_code_range_map" in record.not_assessed[0].detail


class TestCodeRangeKind:
    RANGES = [(0x1000, 0x2000, "arm64ec"), (0x3000, 0x4000, "x86_64")]

    def test_membership(self):
        assert code_range_kind(self.RANGES, 0x1000) == "arm64ec"
        assert code_range_kind(self.RANGES, 0x1FFF) == "arm64ec"
        assert code_range_kind(self.RANGES, 0x2000) is None
        assert code_range_kind(self.RANGES, 0x3000) == "x86_64"
        assert code_range_kind(self.RANGES, 0x5000) is None

    def test_empty_list_classifies_nothing(self):
        assert code_range_kind(None, 0x1000) is None
        assert code_range_kind([], 0x1000) is None


class TestCrossingFunctionReason:
    def test_crossing_reason_surfaces_in_coverage(self):
        metadata = {
            "binary_type": "PE",
            "is_arm64ec": True,
            "llvm_target_tuple": "arm64ec-pc-windows-msvc",
            "disassembled_functions": {
                "0x140001000::sub_140001000": {
                    "address": "0x140001000",
                    "name": "sub_140001000",
                    "instruction_count": 4,
                    "cfg": {"blocks": [{"start_address": "0x140001000"}], "block_count": 1},
                }
            },
            "disassembly_skipped_functions": [
                {
                    "address": "0x140001000",
                    "name": "sub_140001000",
                    "reason": "crosses-code-range",
                    "detail": "the decoded extent crosses a CHPE code range boundary",
                }
            ],
            "hashes": {"sha256": "a" * 64},
        }
        report = analyze_binary("x.exe", metadata)
        (record,) = report.coverage
        (entry,) = record.not_assessed
        assert entry.reason is NotAssessedReason.CROSSES_CODE_RANGE
        assert entry.address == 0x140001000


class TestCodeRangeMismatch:
    """Every decoded byte of a hybrid-image function must lie in the one
    range that holds its start, of the kind it was decoded as."""

    RANGES = [(0x1000, 0x2000, "arm64ec"), (0x2000, 0x3000, "x86_64"), (0x3000, 0x4000, "arm64ec")]

    @staticmethod
    def record(rva, lengths, kind="arm64ec"):
        return {
            "address": hex(0x140000000 + rva),
            "instruction_lengths": lengths,
            "code_range": kind,
        }

    def test_inside_its_range(self):
        assert (
            _code_range_mismatch(self.record(0x1F00, [4] * 64), self.RANGES, 0x140000000) is None
        )

    def test_runs_past_the_end_of_its_range(self):
        reason = _code_range_mismatch(self.record(0x1F00, [4] * 65), self.RANGES, 0x140000000)
        assert reason[0] == "crosses-code-range"

    def test_both_ends_in_the_same_kind_but_crossing_another(self):
        # Starts and ends in ARM64EC ranges with an x86-64 range between:
        # checking only the two ends would keep it.
        record = self.record(0x1F00, [4] * 0x480)
        assert _code_range_mismatch(record, self.RANGES, 0x140000000)[0] == "crosses-code-range"

    def test_decoded_as_another_kind(self):
        record = self.record(0x2100, [4], kind="arm64ec")
        assert _code_range_mismatch(record, self.RANGES, 0x140000000)[0] == "crosses-code-range"

    def test_starts_in_a_gap(self):
        record = self.record(0x5000, [4])
        assert _code_range_mismatch(record, self.RANGES, 0x140000000)[0] == "outside-code-range"

    def test_outside_reason_reaches_the_coverage_record(self):
        metadata = {
            "binary_type": "PE",
            "is_arm64ec": True,
            "llvm_target_tuple": "arm64ec-pc-windows-msvc",
            "disassembled_functions": {
                "0x140005000::f": {
                    "address": "0x140005000",
                    "name": "f",
                    "instruction_count": 1,
                    "cfg": {"blocks": [{"start_address": "0x140005000"}], "block_count": 1},
                }
            },
            "disassembly_skipped_functions": [
                {
                    "address": "0x140005000",
                    "name": "f",
                    "reason": "outside-code-range",
                    "detail": "gap",
                }
            ],
            "hashes": {"sha256": "a" * 64},
        }
        (record,) = analyze_binary("x.exe", metadata).coverage
        assert any(n.reason is NotAssessedReason.OUTSIDE_CODE_RANGE for n in record.not_assessed)


class TestMergeCoverage:
    def test_counts_add_flags_or_and_the_cap_is_kept(self):
        left = {
            "functions_total": 3,
            "entries_truncated": False,
            "max_entries": 100,
            "names": ["a"],
        }
        right = {
            "functions_total": 2,
            "entries_truncated": True,
            "max_entries": 100,
            "names": ["b"],
        }
        merged = _merge_coverage(left, right)
        assert merged["functions_total"] == 5
        assert merged["entries_truncated"] is True
        assert merged["max_entries"] == 100
        assert merged["names"] == ["a", "b"]

    def test_flag_present_on_one_side_only(self):
        assert _merge_coverage({"a": 1}, {"entries_truncated": True})["entries_truncated"] is True
        assert (
            _merge_coverage({"entries_truncated": False}, {"a": 1})["entries_truncated"] is False
        )


class TestHybridRecordTriple:
    def test_x64_record_of_a_hybrid_image_is_read_as_x64(self):
        """VirtualAlloc(NULL, n, MEM_COMMIT, PAGE_READWRITE) in an x64 range:
        under the image's ARM64EC triple, r9d would not be read at all."""
        from blint.lib.function_reviews import _requests_executable_memory

        assembly = (
            "xor ecx, ecx\nmov edx, 4096\nmov r8d, 4096\nmov r9d, 64\ncall qword ptr [rip + 4096]"
        )
        lines = assembly.split("\n")
        func = {
            "name": "x64_alloc",
            "address": "0x140002000",
            "assembly": assembly,
            "instruction_count": len(lines),
            "cfg": {"blocks": [{"instructions": len(lines)}], "edges": []},
            "direct_calls": ["KERNEL32.dll::VirtualAlloc"],
            "direct_call_targets": [
                {
                    "target_name": "KERNEL32.dll::VirtualAlloc",
                    "raw_operand": "qword ptr [rip + 4096]",
                    "kind": "indirect_hint",
                }
            ],
            "code_range": "x86_64",
            "arch_target": "x86_64-pc-windows-msvc",
        }
        assert _requests_executable_memory(func, "arm64ec-pc-windows-msvc", "PE") is True
        func["assembly"] = func["assembly"].replace("r9d, 64", "r9d, 4")
        assert _requests_executable_memory(func, "arm64ec-pc-windows-msvc", "PE") is False

    def test_unmodelled_record_triple_is_not_assessed(self):
        metadata = {
            "binary_type": "PE",
            "is_arm64ec": True,
            "llvm_target_tuple": "arm64ec-pc-windows-msvc",
            "disassembled_functions": {
                "0x140001000::f": {
                    "address": "0x140001000",
                    "name": "f",
                    "instruction_count": 1,
                    "assembly": "nop",
                    "cfg": {"blocks": [{"start_address": "0x140001000"}], "block_count": 1},
                    "arch_target": "mips-pc-windows-msvc",
                }
            },
            "hashes": {"sha256": "a" * 64},
        }
        (record,) = analyze_binary("x.exe", metadata).coverage
        assert record.functions_analysed == 0
        assert record.not_assessed[0].reason is NotAssessedReason.UNKNOWN_ARCHITECTURE


@pytest.mark.needs_disassembler
class TestArm64EcNaming:
    def test_arm64ec_calls_are_named_through_the_auxiliary_iat(self):
        metadata = parse(str(EC_ARM64EC), True)
        ec_entries = [
            e
            for e in metadata.get("call_site_arguments") or []
            if e.get("architecture") == "arm64ec"
        ]
        # ec.c copies 8 bytes with memcpy from ARM64EC code; the call goes
        # through the ARM64EC import thunk and the auxiliary IAT.
        assert any(
            str(e.get("callee", "")).endswith("memcpy")
            and e.get("argument") == 2
            and e.get("value") == 8
            for e in ec_entries
        ), ec_entries

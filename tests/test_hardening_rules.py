"""Hardening rules over parsed facts: PE CET shadow stack compatibility and
/guard:ehcont, the Mach-O hardened runtime exception entitlements, Apple's
typed allocation and Memory Integrity Enforcement opt-in, and the Android
RELRO end alignment beside the 16 KB page-size check.

Every fixture under ``tests/data/hardening-rules/`` has a twin without the
property; the build commands and the ``llvm-readelf`` / ``codesign`` ground
truth live in that directory's README.md. The tristate tests below use
synthetic metadata dicts to pin the discipline the rules share: a rule must
never fire because the fact behind it is missing.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from blint.lib.analysis import load_default_rules, run_checks
from blint.lib.binary import parse
from blint.lib.codesign_macho import merged_entitlements

DATA = Path(__file__).parent / "data" / "hardening-rules"

load_default_rules()

PE_RULES = {"CHECK_PE_CET_COMPAT", "CHECK_PE_EH_CONT"}
MACHO_RULES = {
    "CHECK_MACHO_ALLOW_JIT",
    "CHECK_MACHO_ALLOW_UNSIGNED_EXECUTABLE_MEMORY",
    "CHECK_MACHO_DISABLE_EXECUTABLE_PAGE_PROTECTION",
}
ANDROID_RULES = {"CHECK_ANDROID_RELRO_16K"}


def fired_ids(path: Path) -> set[str]:
    metadata = parse(str(path))
    return {finding["id"] for finding in run_checks(str(path), metadata)}


def synthetic_pe(machine_value: int, properties: dict[str, Any]) -> dict[str, Any]:
    """A minimal PE metadata shape with a machine type and given properties."""
    return {
        "binary_type": "PE",
        "exe_type": "PE64",
        "machine_type": "AMD64" if machine_value == 0x8664 else "ARM64",
        "machine_type_value": machine_value,
        "security_properties": properties,
    }


def synthetic_macho(code_signature: dict[str, Any] | None = None) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "binary_type": "MachO",
        "exe_type": "MachO",
    }
    if code_signature is not None:
        metadata["code_signature"] = code_signature
    return metadata


def synthetic_android(android_facts: dict[str, Any]) -> dict[str, Any]:
    return {
        "binary_type": "ELF",
        "exe_type": "aarch64-dyn",
        "is_targeting_android": True,
        "android": android_facts,
    }


# --- PE: CETCOMPAT and /guard:ehcont ----------------------------------------

def test_pe_cetcompat_fixture_is_clean_for_both_rules() -> None:
    metadata = parse(str(DATA / "hardening-cetcompat-x64.exe"))
    properties = metadata["security_properties"]
    # Hand-checked against the build: the EX_DLLCHARACTERISTICS entry sets
    # CET_COMPAT and the load configuration sets the EH continuation flag.
    assert properties["cet_shadow_stack"] is True
    assert properties["eh_cont"] is True
    assert fired_ids(DATA / "hardening-cetcompat-x64.exe") & PE_RULES == set()


def test_pe_baseline_twin_fires_both_rules() -> None:
    metadata = parse(str(DATA / "hardening-baseline-x64.exe"))
    properties = metadata["security_properties"]
    assert properties["cet_shadow_stack"] is False
    assert properties["eh_cont"] is False
    assert fired_ids(DATA / "hardening-baseline-x64.exe") & PE_RULES == PE_RULES


def test_pe_rules_never_fire_on_a_missing_source() -> None:
    """No debug directory or no load configuration: the property is omitted,
    and an omitted property is not a missing mitigation (the removed
    CHECK_XFG/CHECK_CET family fired on exactly this absence)."""
    no_debug = synthetic_pe(0x8664, {"cfg": True})
    assert run_checks("x.exe", no_debug) == []
    # An explicit computed False fires.
    no_cet = synthetic_pe(0x8664, {"cet_shadow_stack": False, "eh_cont": False})
    fired = {finding["id"] for finding in run_checks("x.exe", no_cet)}
    assert fired == PE_RULES


def test_pe_rules_do_not_run_on_arm64() -> None:
    """/CETCOMPAT is refused for ARM64 targets, so an ARM64 image with a
    computed False is out of scope for both rules."""
    arm64 = synthetic_pe(0xAA64, {"cet_shadow_stack": False, "eh_cont": False})
    assert run_checks("x.exe", arm64) == []


def test_pe_cet_compat_ignores_the_elf_cet_property() -> None:
    """ELF carries its own `cet_shadow_stack` key (the .note.gnu.property
    CET bits CHECK_X86_CET owns). An ELF that reaches the PE rule through a
    genericbinary exe_type must never be judged by it."""
    elf = {
        "binary_type": "ELF",
        "exe_type": "genericbinary",
        "machine_type": "AMD64",
        "security_properties": {"cet_shadow_stack": False},
    }
    assert run_checks("x.so", elf) == []


# --- Mach-O: hardened runtime exception entitlements -------------------------

def test_macho_each_entitlement_rule_fires_on_its_signed_copy() -> None:
    expected = {
        "macho-hardened-runtime-allow-jit": "CHECK_MACHO_ALLOW_JIT",
        "macho-hardened-runtime-allow-unsigned-exec-mem": (
            "CHECK_MACHO_ALLOW_UNSIGNED_EXECUTABLE_MEMORY"
        ),
        "macho-hardened-runtime-disable-exec-page-protection": (
            "CHECK_MACHO_DISABLE_EXECUTABLE_PAGE_PROTECTION"
        ),
    }
    for name, rule_id in expected.items():
        assert rule_id in fired_ids(DATA / name), name


def test_macho_twins_stay_silent() -> None:
    """The plain hardened runtime copy and the signature-stripped copy must
    not fire any entitlement rule."""
    for name in ("macho-hardened-runtime", "macho-unsigned-twin"):
        assert fired_ids(DATA / name) & MACHO_RULES == set(), name


def test_macho_entitlement_rules_tristate_on_synthetic_metadata() -> None:
    # The entitlement explicitly false is a declaration the app did not make.
    entitlements = {"entitlements": {"com.apple.security.cs.allow-jit": False}}
    metadata = synthetic_macho({"available": True, "parse_status": "parsed", **entitlements})
    assert run_checks("x", metadata) == []
    # A blob blint could not parse determines nothing.
    failed = synthetic_macho({"available": True, "parse_status": "parse_failed"})
    assert run_checks("x", failed) == []
    # No signature at all.
    assert run_checks("x", synthetic_macho()) == []


def test_mie_entitlements_property() -> None:
    metadata = parse(str(DATA / "macho-hardened-runtime-mie-entitlements"))
    properties = metadata["security_properties"]
    # The fixture sets checked-allocations.soft-mode: tag mismatches are
    # reported, not enforced, so it is soft mode and not enforcement.
    assert properties["memory_integrity_soft_mode"] is True
    assert "memory_integrity_enforcement" not in properties
    enforced = parse(str(DATA / "macho-hardened-runtime-mie-enforced"))["security_properties"]
    assert enforced["memory_integrity_enforcement"] is True
    assert "memory_integrity_soft_mode" not in enforced
    # The twin and the unsigned copy stay out of security_properties:
    # presence-only, absence is the platform norm.
    assert "memory_integrity_enforcement" not in (
        parse(str(DATA / "macho-hardened-runtime")).get("security_properties") or {}
    )
    assert "memory_integrity_enforcement" not in (
        parse(str(DATA / "macho-unsigned-twin")).get("security_properties") or {}
    )


# --- Mach-O: typed allocation ------------------------------------------------

def test_typed_allocation_fact_and_property() -> None:
    metadata = parse(str(DATA / "macho-typed-allocation"))
    assert metadata["typed_allocation"]["present"] is True
    assert "_malloc_type_malloc" in metadata["typed_allocation"]["imports"]
    assert metadata["security_properties"]["typed_allocation"] is True
    twin = parse(str(DATA / "macho-plain-malloc-twin"))
    assert twin["typed_allocation"] == {
        "present": False,
        "imports": [],
        "untyped_imports": ["_malloc"],
    }
    assert twin["security_properties"]["typed_allocation"] is False


# --- merged_entitlements ------------------------------------------------------

def test_merged_entitlements_der_slot_wins_over_xml() -> None:
    """The merged view used for properties: DER overlays XML per key."""
    signature = {
        "parse_status": "parsed",
        "superblob": {
            "entitlements": {"com.apple.security.cs.allow-jit": True, "shared.key": 1},
            "entitlements_der": {"shared.key": 2},
        },
    }
    assert merged_entitlements(signature) == {
        "com.apple.security.cs.allow-jit": True,
        "shared.key": 2,
    }


def test_merged_entitlements_ignores_decode_errors_and_absence() -> None:
    signature = {
        "parse_status": "parsed",
        "superblob": {
            "entitlements": None,
            "entitlements_der": {"decode_error": "der_Asn1Error"},
        },
    }
    assert merged_entitlements(signature) is None
    assert merged_entitlements({"parse_status": "parsed", "superblob": {}}) is None
    assert merged_entitlements({"parse_status": "absent"}) is None
    assert merged_entitlements(None) is None


# --- Android: RELRO end 16 KB alignment --------------------------------------

def test_android_relro_16k_fires_on_misaligned_end_with_data_after() -> None:
    path = DATA / "elf-relro-end-misaligned.so"
    metadata = parse(str(path))
    relro = metadata["android"]["relro_end_alignment"]
    # llvm-readelf ground truth: RELRO end 0x2000, containing LOAD ends
    # 0x200c, so the end is 8192 bytes past a 16 KB boundary and 12 bytes
    # short of the LOAD end.
    assert relro["end_vaddr"] == 0x2000
    assert relro["end_mod_16384"] == 8192
    assert relro["fills_load"] is False
    fired = {finding["id"] for finding in run_checks(str(path), metadata)}
    assert "CHECK_ANDROID_RELRO_16K" in fired


def test_android_relro_16k_aligned_twin_stays_silent() -> None:
    path = DATA / "elf-relro-end-aligned.so"
    metadata = parse(str(path))
    relro = metadata["android"]["relro_end_alignment"]
    assert relro["end_mod_16384"] == 0
    assert relro["fills_load"] is False
    fired = {finding["id"] for finding in run_checks(str(path), metadata)}
    assert fired & ANDROID_RULES == set()


def test_android_relro_16k_fills_load_shape_stays_silent() -> None:
    """The compliant misaligned shape: the RELRO segment fills the rest of
    its LOAD segment, so no writable data shares the protected page (the
    Android page-sizes guidance lists this as compliant)."""
    path = DATA / "elf-relro-fills-load.so"
    metadata = parse(str(path))
    relro = metadata["android"]["relro_end_alignment"]
    assert relro["end_mod_16384"] == 4096
    assert relro["fills_load"] is True
    fired = {finding["id"] for finding in run_checks(str(path), metadata)}
    assert fired & ANDROID_RULES == set()


def test_android_relro_16k_not_assessed_without_relro_segment() -> None:
    """A library without RELRO is not assessed by this rule, neither pass
    nor failure; a non-Android ELF never reaches it either."""
    no_relro = synthetic_android({"page_alignment": {"min_load_align": 16384}})
    fired = {finding["id"] for finding in run_checks("x.so", no_relro)}
    assert fired & ANDROID_RULES == set()
    fired = {
        finding["id"]
        for finding in run_checks("x.so", {"binary_type": "ELF", "exe_type": "aarch64-dyn"})
    }
    assert fired & ANDROID_RULES == set()


# --- scopes the review pinned --------------------------------------------------

def test_pe_cet_compat_skips_x86_images() -> None:
    """Windows enforces hardware stack protection only for 64-bit code, so
    an x86 image with a computed False is not assessed."""
    x86 = synthetic_pe(0x8664, {"cet_shadow_stack": False})
    x86["machine_type"] = "I386"
    x86["machine_type_value"] = 0x14C
    assert run_checks("x.exe", x86) == []


def test_pe_rules_skip_arm64ec_images() -> None:
    """An ARM64EC image names AMD64 in its file header; neither x64 rule
    assesses it."""
    arm64ec = synthetic_pe(
        0x8664, {"cet_shadow_stack": False, "eh_cont": False, "arm64ec": True}
    )
    assert run_checks("x.exe", arm64ec) == []


def test_android_relro_16k_skips_32_bit_and_unplaced_relro() -> None:
    misaligned = {"end_vaddr": 0x2A00, "end_mod_16384": 0x2A00, "fills_load": False}
    base = {
        "binary_type": "ELF",
        "exe_type": "aarch64-dyn",
        "is_targeting_android": True,
        "android": {"relro_end_alignment": misaligned},
    }
    fires = dict(base, machine_type="AARCH64", **{"class": "ELF64"})
    assert {f["id"] for f in run_checks("x.so", fires)} & ANDROID_RULES == ANDROID_RULES
    arm32 = dict(base, machine_type="ARM", **{"class": "ELF32"})
    assert {f["id"] for f in run_checks("x.so", arm32)} & ANDROID_RULES == set()
    unplaced = dict(fires, android={"relro_end_alignment": {"end_vaddr": 0x2A00, "end_mod_16384": 0x2A00}})
    assert {f["id"] for f in run_checks("x.so", unplaced)} & ANDROID_RULES == set()


def test_exception_entitlement_claimed_in_either_slot_or_any_slice() -> None:
    """A weakening claimed in any slot fires: the XML slot says true and the
    DER slot says false, or only a non-primary slice claims it."""
    disagree = synthetic_macho(
        {
            "parse_status": "parsed",
            "superblob": {
                "entitlements": {"com.apple.security.cs.allow-jit": True},
                "entitlements_der": {"com.apple.security.cs.allow-jit": False},
            },
        }
    )
    assert "CHECK_MACHO_ALLOW_JIT" in {f["id"] for f in run_checks("x", disagree)}
    sliced = synthetic_macho({"parse_status": "parsed", "superblob": {"entitlements": {}}})
    sliced["slices"] = [
        {"code_signature": {"parse_status": "parsed", "entitlements": {}}},
        {
            "code_signature": {
                "parse_status": "parsed",
                "entitlements_der": {"com.apple.security.cs.allow-jit": True},
            }
        },
    ]
    assert "CHECK_MACHO_ALLOW_JIT" in {f["id"] for f in run_checks("x", sliced)}
    partial = synthetic_macho(
        {
            "parse_status": "parsed",
            "superblob": {
                "entitlements_der": {
                    "com.apple.security.cs.allow-jit": True,
                    "__decode_errors__": ["truncated"],
                }
            },
        }
    )
    assert run_checks("x", partial) == []

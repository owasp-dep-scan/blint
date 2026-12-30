"""Node addon facts and the device-inspection reviews."""

import pytest

from blint.config import BlintOptions
from blint.lib.analysis import initialize_rules
from blint.lib.binary_reviews import _evaluate_binary_analysis
from blint.lib.device_inspection import MAX_ADDON_FUNCTIONS, node_addon_facts
from blint.lib.review_runner import ReviewRunner

RULE = "DEVICE_INSPECTION_SURFACE"
LIBSYSTEM = "/usr/lib/libSystem.B.dylib"
GRAPHICS = "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics"

MACOS_IMPORTS = [
    f"{LIBSYSTEM}::_proc_listallpids",
    f"{LIBSYSTEM}::_proc_pidfdinfo",
    f"{LIBSYSTEM}::_getifaddrs",
    f"{GRAPHICS}::_CGWindowListCopyWindowInfo",
    f"{GRAPHICS}::_CGEventSourceCounterForEventType",
    f"{GRAPHICS}::_CGDisplayVendorNumber",
]
WINDOWS_IMPORTS = [
    "KERNEL32.dll::CreateToolhelp32Snapshot",
    "KERNEL32.dll::Module32FirstW",
    "USER32.dll::EnumWindows",
    "USER32.dll::GetLastInputInfo",
    "USER32.dll::EnumDisplayDevicesW",
    "iphlpapi.dll::GetExtendedTcpTable",
]


def _macho(names, exported=()):
    rows = [{"name": n, "is_imported": True, "is_exported": False} for n in names]
    rows += [{"name": n, "is_imported": False, "is_exported": True} for n in exported]
    return {"binary_type": "MachO", "exe_type": "MachO", "symtab_symbols": rows}


def _pe(names):
    return {"binary_type": "PE", "exe_type": "PE64", "imports": [{"name": n} for n in names]}


@pytest.mark.parametrize("metadata", [_macho(MACOS_IMPORTS), _pe(WINDOWS_IMPORTS)])
def test_broad_surface_is_reported_on_both_platforms(metadata):
    [evidence] = _evaluate_binary_analysis(RULE, metadata)
    assert evidence["observation_count"] == 6
    assert evidence["resolves_apis_at_runtime"] is False
    assert "callable_from" not in evidence


def test_wide_and_ansi_names_keep_their_spelling_in_the_evidence():
    [evidence] = _evaluate_binary_analysis(RULE, _pe(WINDOWS_IMPORTS))
    assert evidence["observations"]["display_identity"] == ["EnumDisplayDevicesW"]


def test_five_observations_are_not_enough():
    assert _evaluate_binary_analysis(RULE, _macho(MACOS_IMPORTS[:5])) == []


def test_many_apis_of_one_kind_count_once():
    names = [f"{GRAPHICS}::_CGDisplay{kind}Number" for kind in ("Vendor", "Model", "Serial")]
    assert _evaluate_binary_analysis(RULE, _macho(MACOS_IMPORTS[:5] + names[1:])) != []
    assert _evaluate_binary_analysis(RULE, _macho(MACOS_IMPORTS[:3] + names)) == []


def test_exported_names_do_not_count_as_observations():
    assert _evaluate_binary_analysis(RULE, _macho([], exported=MACOS_IMPORTS)) == []


def test_language_runtime_imports_are_not_observations():
    runtime = ["_sysctl", "_sysctlbyname", "__dyld_image_count", "__dyld_get_image_name"]
    metadata = _macho(MACOS_IMPORTS[:5] + [f"{LIBSYSTEM}::{name}" for name in runtime])
    assert _evaluate_binary_analysis(RULE, metadata) == []


def test_node_addon_and_runtime_lookup_are_part_of_the_evidence():
    metadata = _macho([*MACOS_IMPORTS, f"{LIBSYSTEM}::_dlsym"])
    metadata["node_addon"] = {"abi": "node-api"}
    [evidence] = _evaluate_binary_analysis(RULE, metadata)
    assert evidence["resolves_apis_at_runtime"] is True
    assert evidence["callable_from"] == "javascript"
    assert evidence["node_addon_abi"] == "node-api"


def test_napi_rs_functions_are_read_from_the_registration_messages(tmp_path):
    addon = tmp_path / "addon.node"
    addon.write_bytes(
        b"\x00Failed to register function `list_ports`Failed to register function `now`"
        b"\x00Failed to register function `now`\x00Failed to register function `not a name`"
    )
    facts = node_addon_facts(_macho([], exported=["_napi_register_module_v1"]), str(addon))
    assert facts == {
        "abi": "node-api",
        "binding": "napi-rs",
        "function_count": 2,
        "functions": ["list_ports", "now"],
    }


def test_addon_function_list_is_capped(tmp_path):
    addon = tmp_path / "addon.node"
    count = MAX_ADDON_FUNCTIONS + 1
    addon.write_bytes(
        b"".join(b"Failed to register function `f%d`" % index for index in range(count))
    )
    facts = node_addon_facts(_macho([], exported=["_napi_register_module_v1"]), str(addon))
    assert facts["function_count"] == count
    assert len(facts["functions"]) == MAX_ADDON_FUNCTIONS
    assert facts["functions_truncated"] is True


def test_other_binding_layers_report_the_abi_without_a_function_list(tmp_path):
    addon = tmp_path / "addon.node"
    addon.write_bytes(b"no registration text")
    metadata = {"exports": [{"name": "napi_register_module_v1"}]}
    assert node_addon_facts(metadata, str(addon)) == {"abi": "node-api"}
    metadata = {"exports": [{"name": "node_register_module_v137"}]}
    assert node_addon_facts(metadata, str(addon)) == {"abi": "v8"}


def test_a_library_that_only_calls_node_api_is_not_an_addon(tmp_path):
    library = tmp_path / "library.dylib"
    library.write_bytes(b"Failed to register function `f`")
    assert node_addon_facts(_macho(["_napi_create_function"]), str(library)) is None


def _review_ids(names):
    initialize_rules(BlintOptions())
    return set(ReviewRunner().run_review(_macho(names)))


def test_macos_capability_reviews():
    ids = _review_ids(
        [
            *MACOS_IMPORTS,
            f"{GRAPHICS}::_CGEventPost",
            f"{GRAPHICS}::_CGEventCreateKeyboardEvent",
            "ApplicationServices::_AXUIElementCreateSystemWide",
            "ApplicationServices::_AXUIElementCopyAttributeValue",
            "Security::_kSecAttrTokenIDSecureEnclave",
        ]
    )
    assert {
        "PROCESS_LISTING_API",
        "WINDOW_LISTING_API",
        "INPUT_ACTIVITY_API",
        "SYNTHETIC_INPUT_API",
        "ACCESSIBILITY_CONTROL_API",
        "DISPLAY_IDENTITY_API",
        "SECURE_ENCLAVE_KEY_API",
        RULE,
    } <= ids


def test_reading_one_known_process_is_not_process_listing():
    ids = _review_ids([f"{LIBSYSTEM}::_proc_pidpath", f"{GRAPHICS}::_CGEventCreate"])
    assert not ids & {"PROCESS_LISTING_API", "SYNTHETIC_INPUT_API", RULE}

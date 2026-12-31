import contextlib
import html
import importlib
import os
import re
import sys
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from typing import Any, Literal
from xml.etree import ElementTree as ET

import yaml
from rich.markup import escape as rich_escape
from rich.terminal_theme import MONOKAI

from blint.config import FIRST_STAGE_WORDS, PII_WORDS, BlintOptions, get_int_from_env
from blint.lib import pe_constants

# These are the rule registry, not spare imports: ``run_rule`` resolves a rule
# id to its implementation with ``getattr(sys.modules[__name__], cid.lower())``,
# so a name missing from this module means that rule silently never runs.
# pylint: disable-next=unused-import
from blint.lib.checks import (
    check_abi_floor,  # noqa: F401
    check_android_abs_needed,  # noqa: F401
    check_android_bti_pac,  # noqa: F401
    check_android_extract_native_libs,  # noqa: F401
    check_android_memtag,  # noqa: F401
    check_android_no_soname,  # noqa: F401
    check_android_page_16k,  # noqa: F401
    check_android_relro_16k,  # noqa: F401
    check_android_textrel,  # noqa: F401
    check_android_wx_load,  # noqa: F401
    check_audio_plugin_network,  # noqa: F401
    check_authenticode,  # noqa: F401
    check_boot_start_integritycheck,  # noqa: F401
    check_build_path_leak,  # noqa: F401
    check_canary,  # noqa: F401
    check_codesign,  # noqa: F401
    check_dll_characteristics,  # noqa: F401
    check_fortify,  # noqa: F401
    check_hvci_compatible,  # noqa: F401
    check_kernel_signing_class,  # noqa: F401
    check_known_vulnerable_driver,  # noqa: F401
    check_libc_portability,  # noqa: F401
    check_link_closure,  # noqa: F401
    check_lsa_plugin,  # noqa: F401
    check_macho_allow_jit,  # noqa: F401
    check_macho_allow_unsigned_executable_memory,  # noqa: F401
    check_macho_disable_executable_page_protection,  # noqa: F401
    check_macos_host_plugin,  # noqa: F401
    check_msix_restricted_capability,  # noqa: F401
    check_nx,  # noqa: F401
    check_objc_load_methods,  # noqa: F401
    check_packed,  # noqa: F401
    check_pe_cet_compat,  # noqa: F401
    check_pe_eh_cont,  # noqa: F401
    check_pie,  # noqa: F401
    check_pnp_autoload_registration,  # noqa: F401
    check_pnp_installer_software,  # noqa: F401
    check_pnp_privileged_component,  # noqa: F401
    check_pnp_system_service,  # noqa: F401
    check_pnp_vendor_coinstaller,  # noqa: F401
    check_pnp_writable_code_destination,  # noqa: F401
    check_privileged_host_plugin,  # noqa: F401
    check_profile_development,  # noqa: F401
    check_profile_expired,  # noqa: F401
    check_profile_wildcard,  # noqa: F401
    check_relro,  # noqa: F401
    check_rpath,  # noqa: F401
    check_runtime_loading,  # noqa: F401
    check_search_path,  # noqa: F401
    check_security_property,
    check_self_signed,  # noqa: F401
    check_signature_not_timestamped,  # noqa: F401
    check_signature_unknown_root,  # noqa: F401
    check_signer_mismatch,  # noqa: F401
    check_stack_clash,  # noqa: F401
    check_stubbed_functions,  # noqa: F401
    check_stubbed_tls_verify,  # noqa: F401
    check_tls_callbacks,  # noqa: F401
    check_trust_info,  # noqa: F401
    check_undeclared_dependencies,  # noqa: F401
    check_unsigned_host_plugin,  # noqa: F401
    check_unused_dependencies,  # noqa: F401
    check_virtual_size,  # noqa: F401
    check_weak_signature_digest,  # noqa: F401
    check_wx_segments,  # noqa: F401
    check_x86_cet,  # noqa: F401
)
from blint.lib.checks_android_app import (
    check_android_cleartext_traffic,  # noqa: F401
    check_android_debuggable,  # noqa: F401
    check_android_pin_set,  # noqa: F401
    check_android_user_ca_trusted,  # noqa: F401
)
from blint.lib.coff_places import node_place
from blint.lib.utils import (
    create_findings_table,
    export_metadata,
    is_fuzzable_name,
    print_findings_table,
    severity_rank,
)
from blint.logger import LOG, console

check_pac = check_security_property
check_pac_strict = check_security_property
check_xfg = check_security_property
check_cet = check_security_property
check_enclave = check_security_property
check_cfg_export_suppression = check_security_property

try:
    import importlib.resources  # pylint: disable=ungrouped-imports

    HAVE_RESOURCE_READER = True
except ImportError:
    HAVE_RESOURCE_READER = False

review_files: list[str] = []
if HAVE_RESOURCE_READER:
    with contextlib.suppress(NameError, FileNotFoundError):
        # Materialize to a list so it can be iterated more than once.
        # load_default_rules() runs on every initialize_rules() call, and a
        # one-shot generator here would be exhausted after the first load,
        # leaving the review dicts empty on subsequent loads.
        review_files = [
            resource.name
            for resource in importlib.resources.files("blint.data.annotations").iterdir()
            if resource.is_file() and resource.name.endswith(".yml")
        ]
if not review_files:
    review_methods_dir = Path(__file__).parent / "data" / "annotations"
    review_files = [p.as_posix() for p in Path(review_methods_dir).rglob("*.yml")]

rules_dict: dict[str, Any] = {}
review_exe_dict: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
review_methods_dict: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
review_symbols_dict: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
review_imports_dict: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
review_entries_dict: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
review_functions_dict: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
review_binary_dict: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
review_macro_dict: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)

review_rules_cache: dict[str, Any] = {
    "PII_READ": {
        "id": "PII_READ",
        "title": "Detect PII Read Operations",
        "summary": "Can Retrieve Sensitive PII data",
        "description": "Contains logic to retrieve sensitive data such as names, email, passwords etc.",
        "patterns": PII_WORDS,
    },
    "LOADER_SYMBOLS": {
        "id": "LOADER_SYMBOLS",
        "title": "Detect Initial Loader",
        "summary": "Behaves like a loader",
        "description": "The binary behaves like a loader by downloading and executing additional payloads.",
        "patterns": FIRST_STAGE_WORDS,
    },
}

# The review group constants name the metadata list each group reviews (see
# ReviewRunner). This table is the one place a group name becomes a target
# dict: the engine loaders and the capability catalog both go through it, so
# the catalog cannot disagree with the engine about where a rule is applied.
# The dicts are the live objects initialize_rules clears and refills in
# place, so binding them once here is safe.
REVIEW_GROUP_TARGETS: dict[str, defaultdict[str, list[dict[str, Any]]]] = {
    "METHOD_REVIEWS": review_methods_dict,
    "EXE_REVIEWS": review_exe_dict,
    "SYMBOL_REVIEWS": review_symbols_dict,
    "IMPORT_REVIEWS": review_imports_dict,
    "ENTRIES_REVIEWS": review_entries_dict,
    "FUNCTION_REVIEWS": review_functions_dict,
    "BINARY_REVIEWS": review_binary_dict,
    "MACRO_REVIEWS": review_macro_dict,
}

# Populated by register_review_rules as annotation blocks load. The engine
# never reads it; the capability catalog does, so the catalog's file
# provenance comes from the engine's own load pass instead of a second
# directory walk. Cleared by initialize_rules like the rule dicts.
review_rule_sources: dict[str, list[str]] = {}


def register_review_rules(
    methods_reviews_groups: dict[str, Any],
    source: str = "",
    warn_unknown_group: bool = False,
) -> None:
    """Register one parsed annotation block into the review rule dicts.

    This is the single load path every YAML annotation block goes through,
    built-in or custom: rules without an ``id`` are skipped with a warning,
    the block's rule map is appended under each of its ``exe_type`` keys in
    the dict its ``group`` names, the canonical rule record is cached by id
    for ``process_review``, and the source file that registered each id is
    recorded for the capability catalog. Unknown groups are skipped
    silently unless ``warn_unknown_group`` is set (the custom-rules loader
    wants the noise; the built-in files are curated and historically
    silent).
    """

    def warn(message: str) -> None:
        prefix = f"{source}: " if source else ""
        LOG.warning(f"{prefix}{message}")

    exe_type_list = methods_reviews_groups.get("exe_type")
    if isinstance(exe_type_list, str):
        exe_type_list = [exe_type_list]
    all_rules = methods_reviews_groups.get("rules") or []
    method_rules_dict = {}
    for rule in all_rules:
        rule_id = rule.get("id")
        if rule_id:
            method_rules_dict[rule_id] = rule
            # Last registration wins for the display record; ids reused
            # across files therefore show the last-loaded variant, which is
            # exactly what the engine's process_review emits.
            review_rules_cache[rule_id] = rule
            if source:
                known = review_rule_sources.setdefault(rule_id, [])
                if source not in known:
                    known.append(source)
        else:
            warn("Default rule has no 'id'. Skipping.")
    group = methods_reviews_groups.get("group")
    target = REVIEW_GROUP_TARGETS.get(group)
    if target is None:
        if warn_unknown_group:
            warn(f"Unknown group '{group}'. Skipping block.")
        return
    if not exe_type_list and method_rules_dict:
        warn("Annotation block has no 'exe_type'; its rules can never match.")
    for etype in exe_type_list or []:
        target[etype].append(method_rules_dict)


# Debug mode
DEBUG_MODE = os.getenv("SCAN_DEBUG_MODE") == "debug"

# No of evidences per category
EVIDENCE_LIMIT = get_int_from_env("EVIDENCE_LIMIT", 5)


def get_resource(package: str, resource: str):
    """Return a file handle on a named resource in a Package."""

    # Prefer ResourceReader APIs, as they are newest.
    if HAVE_RESOURCE_READER:
        # If we're in the context of a module, we could also use
        # ``__loader__.get_resource_reader(__name__).open_resource(resource)``.
        # We use open_binary() because it is simple.
        return importlib.resources.files(package).joinpath(resource).open("r", encoding="utf-8")

    # Fall back to __file__.

    # We need to first import the package so we can find its location.
    # This could raise an exception!
    mod = importlib.import_module(package)

    # Undefined __file__ will raise NameError on variable access.
    try:
        package_path = os.path.abspath(os.path.dirname(mod.__file__))  # type: ignore[type-var,arg-type]
    except NameError:
        package_path = None

    if package_path is not None:
        # Warning: there is a path traversal attack possible here if
        # resource contains values like ../../../../etc/password. Input
        # must be trusted or sanitized before blindly opening files or
        # you may have a security vulnerability!
        resource_path = os.path.join(package_path, resource)

        return open(resource_path, "r", encoding="utf-8")

    # Could not resolve package path from __file__.
    LOG.warning(f"Unable to load resource: {package}:{resource}")
    return None


# Load the rules
with get_resource("blint.data", "rules.yml") as fp:
    raw_rules = fp.read().split("---")
for tmp_data in raw_rules:
    if not tmp_data:
        continue
    rules_list = yaml.safe_load(tmp_data)
    for rule in rules_list:
        rules_dict[rule.get("id")] = rule


# Guard so repeated module-import-time loads (test modules, multiple
# callers) cannot append duplicate registrations; initialize_rules resets
# it because it clears the dicts first and must re-load.
_default_rules_loaded = False


def load_default_rules() -> None:
    """Load default rules from package resources (idempotent).

    The registration is append-only, so a second call with no intervening
    clear would duplicate every rule block; initialize_rules resets the
    flag because it clears the dicts and must re-load.
    """
    global _default_rules_loaded
    if _default_rules_loaded:
        return
    with get_resource("blint.data", "rules.yml") as fp:
        raw_rules = fp.read().split("---")
    for tmp_data in raw_rules:
        if not tmp_data:
            continue
        rules_list = yaml.safe_load(tmp_data)
        for rule in rules_list:
            rules_dict[rule.get("id")] = rule
    for review_methods_file in review_files:
        with get_resource("blint.data.annotations", review_methods_file) as fp:
            raw_annotations = fp.read().split("---")
            for tmp_data in raw_annotations:
                if not tmp_data:
                    continue
                methods_reviews_groups = yaml.safe_load(tmp_data)
                if not methods_reviews_groups:
                    continue
                register_review_rules(methods_reviews_groups, source=review_methods_file)
    _default_rules_loaded = True


def load_custom_rules(
    custom_dir_path: str | None,
    review_rules_cache: dict[str, Any],
    review_exe_dict: defaultdict[str, list[dict[str, Any]]],
    review_methods_dict: defaultdict[str, list[dict[str, Any]]],
    review_symbols_dict: defaultdict[str, list[dict[str, Any]]],
    review_imports_dict: defaultdict[str, list[dict[str, Any]]],
    review_entries_dict: defaultdict[str, list[dict[str, Any]]],
    review_functions_dict: defaultdict[str, list[dict[str, Any]]],
    review_binary_dict: defaultdict[str, list[dict[str, Any]]],
) -> None:
    """
    Loads custom review rules from a specified directory.
    """
    if not custom_dir_path:
        return
    if not os.path.isdir(custom_dir_path):
        LOG.debug(
            f"Custom rules directory '{custom_dir_path}' does not exist or is not a directory. Skipping custom rules."
        )
        return

    LOG.debug(f"Loading custom review rules from '{custom_dir_path}'")
    custom_path = Path(custom_dir_path)
    custom_rule_files = list(custom_path.glob("*.yml")) + list(custom_path.glob("*.yaml"))

    for rule_file_path in custom_rule_files:
        LOG.debug(f"Loading custom rules from {rule_file_path}")
        try:
            with open(rule_file_path, "r", encoding="utf-8") as f:
                raw_annotations = f.read().split("---")
                for tmp_data in raw_annotations:
                    if not tmp_data:
                        continue
                    methods_reviews_groups = yaml.safe_load(tmp_data)
                    if not methods_reviews_groups:
                        continue
                    if not methods_reviews_groups.get("rules"):
                        LOG.info(f"No 'rules' found in block of {rule_file_path}")
                        continue
                    register_review_rules(
                        methods_reviews_groups,
                        source=str(rule_file_path),
                        warn_unknown_group=True,
                    )
        except Exception as e:
            LOG.error(f"Error loading custom rules from {rule_file_path}: {e}")


def initialize_rules(blint_options: BlintOptions) -> None:
    """
    Loads default and custom rules based on blint_options.
    """
    rules_dict.clear()
    review_exe_dict.clear()
    review_methods_dict.clear()
    review_symbols_dict.clear()
    review_imports_dict.clear()
    review_entries_dict.clear()
    review_functions_dict.clear()
    review_binary_dict.clear()
    review_macro_dict.clear()
    review_rules_cache.clear()
    global _default_rules_loaded
    review_rule_sources.clear()
    _default_rules_loaded = False
    review_rules_cache.update(
        {
            "PII_READ": {
                "id": "PII_READ",
                "title": "Detect PII Read Operations",
                "summary": "Can Retrieve Sensitive PII data",
                "description": "Contains logic to retrieve sensitive data such as names, email, passwords etc.",
                "patterns": PII_WORDS,
            },
            "LOADER_SYMBOLS": {
                "id": "LOADER_SYMBOLS",
                "title": "Detect Initial Loader",
                "summary": "Behaves like a loader",
                "description": "The binary behaves like a loader by downloading and executing additional payloads.",
                "patterns": FIRST_STAGE_WORDS,
            },
        }
    )
    load_default_rules()
    load_custom_rules(
        blint_options.custom_rules_dir,
        review_rules_cache,
        review_exe_dict,
        review_methods_dict,
        review_symbols_dict,
        review_imports_dict,
        review_entries_dict,
        review_functions_dict,
        review_binary_dict,
    )


def _rule_machine_type_allows(metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    """Whether the rule's ``machine_types`` gate covers this binary's machine.

    Absent from a rule means "all machine types", so existing rules behave
    exactly as before. When a rule declares machine types, the binary's
    machine resolves through blint's own PE-spec table (pe_constants) from the
    numeric ``machine_type_value`` — never through a dependency's enum
    rendering (ground rule 28) — falling back to the recorded machine-type
    string for metadata that predates the numeric field. A binary whose
    machine cannot be resolved never fires a machine-gated rule: an
    architecture claim with no architecture behind it is exactly the
    CHECK_PAC-on-x86-64 false positive this gate exists to prevent.
    """
    rule_machine_types = rule_obj.get("machine_types")
    if not rule_machine_types:
        return True
    allowed = {str(m).upper() for m in rule_machine_types}
    names: set[str] = set()
    machine_value = metadata.get("machine_type_value")
    if isinstance(machine_value, int) and not isinstance(machine_value, bool):
        names.add(pe_constants.machine_type_name(machine_value).upper())
    if not names:
        rendered = metadata.get("machine_type")
        if rendered:
            names.add(str(rendered).upper())
    return bool(names) and bool(names & allowed)


def run_checks(f: str, metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """Runs the checks on the provided metadata using the loaded rules.

    Args:
        f: The metadata of the functions.
        metadata: The metadata containing information about the executable.

    Returns:
        A list of result dictionaries representing the outcomes of the checks.

    """
    results: list[dict[str, Any]] = []
    if not rules_dict:
        LOG.warning("No rules loaded!")
        return results
    if not metadata:
        return results
    exe_type = metadata.get("exe_type")
    for cid, rule_obj in rules_dict.items():
        rule_exe_types = rule_obj.get("exe_types")
        # Skip rules whose declared exe_types scope does not cover this file.
        # An unresolvable exe_type never fires a scoped rule — the same
        # principle as the machine_types gate: a scope claim with no type
        # behind it is how CHECK_ENCLAVE/XFG/CET ended up firing on .cat and
        # .zip files blint could not parse at all (V4).
        if rule_exe_types and exe_type not in rule_exe_types:
            continue
        # An unscoped rule reads native binary properties, which an android
        # app's dex unit does not have; only rules that name it apply.
        if exe_type == "dexbinary" and not rule_exe_types:
            continue
        # Skip rules whose machine_types gate excludes this binary's machine
        if not _rule_machine_type_allows(metadata, rule_obj):
            continue
        if result := run_rule(f, metadata, rule_obj, exe_type, cid):
            results.append(result)
    return results


def run_wasm_findings(f: str, metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """Passes the wasm-tools analysis findings through as blint findings.

    The ``WASM-*`` findings (WASM-CAP-001 through WASM-STR-007) are computed
    by the wasm_tools parser from the decoded module. They are mapped, not
    re-implemented as pattern rules, so the rule semantics stay in sync with
    upstream. Severity tops out at ``high``, so CI builds that fail only on
    ``critical`` findings are unaffected.

    Args:
        f: The wasm file path the metadata was parsed from.
        metadata: The metadata dict produced by parse_wasm_metadata.

    Returns:
        A list of finding dicts in blint shape, ordered by severity then id.

    """
    results: list[dict[str, Any]] = []
    wasm_analysis = metadata.get("wasm_analysis")
    if not isinstance(wasm_analysis, dict):
        return results
    for wasm_finding in wasm_analysis.get("findings") or []:
        if not isinstance(wasm_finding, dict) or not wasm_finding.get("id"):
            continue
        severity = str(wasm_finding.get("severity") or "info")
        results.append(
            {
                "id": str(wasm_finding["id"]),
                "title": str(wasm_finding.get("title") or ""),
                "severity": severity,
                "description": str(wasm_finding.get("remediation") or ""),
                "confidence": str(wasm_finding.get("confidence") or "none"),
                "evidence": wasm_finding.get("evidence") or {},
                "filename": f,
                "exe_name": metadata.get("name") or f,
                "exe_type": metadata.get("exe_type"),
            }
        )
    results.sort(key=lambda item: (severity_rank(item["severity"]), item["id"]))
    return results


def run_rule(
    f: str,
    metadata: dict[str, Any],
    rule_obj: dict[str, Any],
    exe_type: str | None,
    cid: str,
) -> dict[str, Any] | Literal[""]:
    """
    Runs a rule on a file with the provided metadata, rule object, executable
    type, and component ID.

    Args:
        f (str): The file path to run the rule on.
        metadata (dict): The metadata of the file.
        rule_obj (dict): The rule object to compare against.
        exe_type (str): The executable type of the file.
        cid (str): The component ID.

    Returns:
        str or dict: The result of running the rule on the file
    """
    if cfn := getattr(sys.modules[__name__], cid.lower(), None):
        result = cfn(f, metadata, rule_obj=rule_obj)
        if isinstance(result, dict) and result:
            # A check may override rule fields for this one finding (severity
            # is the field in use) alongside the evidence string it would
            # otherwise have returned; the rule object itself is never
            # mutated, because it is shared across every file in the run.
            overrides = {key: value for key, value in result.items() if key != "evidence"}
            aresult = {**rule_obj, **overrides, "filename": f}
            return process_result(metadata, aresult, exe_type, result.get("evidence"))
        if result is False or isinstance(result, str):
            aresult = {**rule_obj, "filename": f}
            return process_result(metadata, aresult, exe_type, result)
    return ""


def process_result(
    metadata: dict[str, Any],
    aresult: dict[str, Any],
    exe_type: str | None,
    result: bool | str,
) -> dict[str, Any]:
    """Processes the result by modifying the provided result dictionary.

    Args:
        metadata: The metadata containing information about the executable.
        aresult: The result dictionary to be modified.
        exe_type: The type of the executable.
        result: The result value to be processed.

    Returns:
        The modified result dictionary.

    """
    if isinstance(result, str):
        aresult["title"] = f"{aresult['title']} ({result})"
    if metadata.get("name"):
        aresult["exe_name"] = metadata.get("name")
    aresult["exe_type"] = exe_type
    return aresult


def run_prefuzz(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """Runs the pre-fuzzing process on the given metadata.

    Generates a list of fuzzable methods from the provided metadata by
    extracting the function names and addresses.

    Args:
        metadata: The metadata containing the functions.

    Returns:
        A list of fuzzable methods with their names and addresses.

    """
    functions_list = [
        {
            "name": re.sub(r"[*&()]", "", f.get("name", "")),
            "address": f.get("address", ""),
        }
        for f in metadata.get("functions", [])
    ]
    functions_list += [
        {
            "name": re.sub(r"[*&()]", "", f.get("name", "")),
            "address": f.get("address", ""),
        }
        for f in metadata.get("ctor_functions", [])
    ]
    functions_list += [
        {
            "name": re.sub(r"[*&()]", "", f.get("name", "")),
            "address": f.get("address", ""),
        }
        for f in metadata.get("exception_functions", [])
    ]
    functions_list += [
        {
            "name": re.sub(r"[*&()]", "", f.get("name", "")),
            "address": f.get("address", ""),
        }
        for f in metadata.get("unwind_functions", [])
    ]
    functions_list += [
        {"name": f.get("name", ""), "address": f.get("address", "")}
        for f in metadata.get("exports", [])
    ]
    fuzzables = [
        {"name": f.get("name"), "address": f.get("address", "").strip()}
        for f in functions_list
        if is_fuzzable_name(f.get("name"))
    ]
    LOG.debug(f"Found {len(fuzzables)} fuzzable methods")
    return fuzzables


# Evidence entries are shaped by the rule that produced them: a symbol review
# names a function, a driver review names a control code, and a whole-binary
# review names whatever resource it found. The first field present is used as the
# row label, so a rule that reports none of them is skipped rather than rendering
# a None into the table.
_EVIDENCE_LABEL_FIELDS: tuple[str, ...] = (
    "function",
    "value",
    "module",
    "device",
    "code",
    "value_name",
    "claimed_module",
    "host_executable",
    "primitive",
    "section",
)


def _evidence_label(evidence: Any) -> str:
    """Return the most identifying short label for one piece of evidence."""
    if isinstance(evidence, str):
        return evidence
    if not isinstance(evidence, dict):
        return str(evidence or "")
    for field in _EVIDENCE_LABEL_FIELDS:
        if value := evidence.get(field):
            return str(value)
    # A rule whose evidence is a summary rather than a named resource, such as a
    # transport count, still deserves a row.
    if transports := evidence.get("transports"):
        return ", ".join(str(t) for t in transports)
    return ""


def print_reviews_table(reviews: list[dict[str, Any]], files: list[str]) -> None:
    """Prints the capability review table.

    Args:
        reviews: A list of dictionaries representing the capability reviews.
        files: A list of file names associated with the reviews.

    """
    # Surface the rule category column only when at least one review carries one
    # (e.g. the privacy/fingerprinting rules), so existing reports are unchanged.
    has_category = any(r.get("category") for r in reviews)
    table = create_findings_table(files, "BLint Capability Review")
    if has_category:
        table.add_column("Category")
    table.add_column("Capabilities")
    table.add_column("Evidence (Top 5)", overflow="fold")
    for r in reviews:
        # Cells render as rich markup and carry attacker-controlled content
        # (exe_name is an archive member name; evidence labels are symbol/
        # resource names lifted from the binary), so each is escaped at this
        # boundary or an unescaped "[/bold]" aborts the whole report (CWE-74).
        evidences = [_evidence_label(e) for e in r.get("evidence") or []]
        evidences = list(islice((e for e in evidences if e), EVIDENCE_LIMIT))
        row = [rich_escape(str(r.get("id") or ""))]
        if len(files) > 1:
            row.append(rich_escape(os.path.basename(r.get("exe_name") or "")))
        if has_category:
            row.append(rich_escape(str(r.get("category") or "")))
        row.append(rich_escape(str(r.get("summary") or "")))
        row.append(rich_escape("\n".join(evidences)))
        table.add_row(*row)
    console.print(table)


def _safe_mermaid_label(value: str) -> str:
    """Normalizes Mermaid labels to a parser-safe single-line representation."""
    label = str(value or "")
    label = (
        label.replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
        .replace("\\", "/")
        .replace('"', "'")
        .replace("|", "/")
        .replace("`", "'")
    )
    label = "".join(ch if ch.isprintable() else " " for ch in label)
    return " ".join(label.split()).strip()


def _build_mermaid_callgraph_text(callgraph: dict) -> str:
    """Builds Mermaid graph text from a blint callgraph object."""
    lines = ["graph TD"]
    nodes = callgraph.get("nodes") or []
    edges = callgraph.get("edges") or []
    external = callgraph.get("external") or []
    for node in nodes:
        node_id = node.get("id")
        if node_id is None:
            continue
        node_name = node.get("name") or "unknown"
        node_addr = node_place(node)
        label = _safe_mermaid_label(f"{node_name} ({node_addr})" if node_addr else node_name)
        lines.append(f'    N{node_id}["{label}"]')
    for edge in edges:
        src = edge.get("src")
        dst = edge.get("dst")
        if src is None or dst is None:
            continue
        count = edge.get("count", 1)
        edge_label = f"|{count}|" if count and count > 1 else ""
        lines.append(f"    N{src} -->{edge_label} N{dst}")
    for idx, ext in enumerate(external):
        src = ext.get("src")
        if src is None:
            continue
        target = _safe_mermaid_label(ext.get("target") or "unknown")
        reason = _safe_mermaid_label(ext.get("reason") or "unresolved")
        count = ext.get("count", 1)
        ext_id = f"X{idx}"
        lines.append(f'    {ext_id}["{_safe_mermaid_label(f"{target} ({reason})")}"]')
        edge_label = f"|{count}|" if count and count > 1 else ""
        lines.append(f"    N{src} -.->{edge_label} {ext_id}")
    return "\n".join(lines) + "\n"


def _sanitize_stem(name: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "")).strip("_")
    return stem or "binary"


def _filter_callgraph_by_min_confidence(callgraph: dict, min_confidence: str) -> dict:
    rank = {"low": 1, "medium": 2, "high": 3}
    threshold = rank.get((min_confidence or "low").lower(), 1)
    if threshold <= 1:
        return callgraph

    filtered = dict(callgraph)
    filtered["edges"] = [
        edge
        for edge in (callgraph.get("edges") or [])
        if rank.get((edge.get("confidence") or "low").lower(), 1) >= threshold
    ]
    filtered["external"] = [
        ext
        for ext in (callgraph.get("external") or [])
        if rank.get((ext.get("confidence") or "low").lower(), 1) >= threshold
    ]
    filtered["edge_count"] = len(filtered["edges"])
    return filtered


def _iter_callgraph_exports(callgraphs: list[dict], min_confidence: str = "low") -> list[dict]:
    """Builds stable per-binary export metadata with collision-safe file stems."""
    exports = []
    stem_counts: defaultdict[str, int] = defaultdict(int)
    for entry in callgraphs:
        if not isinstance(entry, dict):
            continue
        callgraph = _filter_callgraph_by_min_confidence(
            entry.get("callgraph") or {}, min_confidence
        )
        if not isinstance(callgraph, dict) or not callgraph.get("nodes"):
            continue
        stem = _sanitize_stem(entry.get("exe_name", "binary"))
        stem_counts[stem] += 1
        suffix = f"-{stem_counts[stem]}" if stem_counts[stem] > 1 else ""
        file_stem = f"{stem}{suffix}-callgraph"
        exports.append(
            {
                "exe_name": entry.get("exe_name") or stem,
                "callgraph": callgraph,
                "file_stem": file_stem,
            }
        )
    return exports


def _render_mermaid_callgraphs(
    reports_dir: str, callgraphs: list[dict], min_confidence: str = "low"
) -> list[dict]:
    """Writes Mermaid callgraph files and returns render metadata for HTML injection."""
    rendered = []
    for entry in _iter_callgraph_exports(callgraphs, min_confidence=min_confidence):
        file_name = f"{entry['file_stem']}.mmd"
        mermaid_text = _build_mermaid_callgraph_text(entry["callgraph"])
        mmd_file = Path(reports_dir) / file_name
        mmd_file.write_text(mermaid_text, encoding="utf-8")
        rendered.append(
            {
                "exe_name": entry["exe_name"],
                "file_name": file_name,
                "mermaid_text": mermaid_text,
            }
        )
    return rendered


def _build_graphml_tree(callgraph: dict) -> ET.Element:
    """Builds a GraphML XML tree for a callgraph."""
    root = ET.Element("graphml", xmlns="http://graphml.graphdrawing.org/xmlns")
    ET.SubElement(
        root,
        "key",
        id="node_label",
        **{"for": "node", "attr.name": "label", "attr.type": "string"},
    )
    ET.SubElement(
        root,
        "key",
        id="node_kind",
        **{"for": "node", "attr.name": "kind", "attr.type": "string"},
    )
    ET.SubElement(
        root,
        "key",
        id="edge_kind",
        **{"for": "edge", "attr.name": "kind", "attr.type": "string"},
    )
    ET.SubElement(
        root,
        "key",
        id="edge_count",
        **{"for": "edge", "attr.name": "count", "attr.type": "int"},
    )
    graph = ET.SubElement(root, "graph", edgedefault="directed")

    for node in callgraph.get("nodes") or []:
        node_id = node.get("id")
        if node_id is None:
            continue
        n = ET.SubElement(graph, "node", id=f"n{node_id}")
        label = _safe_mermaid_label(
            f"{node.get('name') or 'unknown'} ({node_place(node)})"
        )
        ET.SubElement(n, "data", key="node_label").text = label
        ET.SubElement(n, "data", key="node_kind").text = "internal"

    ext_node_base = len(callgraph.get("nodes") or [])
    for idx, ext in enumerate(callgraph.get("external") or []):
        ext_node_id = f"x{ext_node_base + idx}"
        n = ET.SubElement(graph, "node", id=ext_node_id)
        ext_label = _safe_mermaid_label(
            f"{ext.get('target') or 'unknown'} ({ext.get('reason') or 'unresolved'})"
        )
        ET.SubElement(n, "data", key="node_label").text = ext_label
        ET.SubElement(n, "data", key="node_kind").text = "external"

    edge_index = 0
    for edge in callgraph.get("edges") or []:
        src = edge.get("src")
        dst = edge.get("dst")
        if src is None or dst is None:
            continue
        e = ET.SubElement(graph, "edge", id=f"e{edge_index}", source=f"n{src}", target=f"n{dst}")
        ET.SubElement(e, "data", key="edge_kind").text = edge.get("kind", "direct")
        ET.SubElement(e, "data", key="edge_count").text = str(edge.get("count", 1))
        edge_index += 1

    for idx, ext in enumerate(callgraph.get("external") or []):
        src = ext.get("src")
        if src is None:
            continue
        target = f"x{ext_node_base + idx}"
        e = ET.SubElement(
            graph,
            "edge",
            id=f"e{edge_index}",
            source=f"n{src}",
            target=target,
        )
        ET.SubElement(e, "data", key="edge_kind").text = ext.get("reason", "unresolved")
        ET.SubElement(e, "data", key="edge_count").text = str(ext.get("count", 1))
        edge_index += 1
    return root


def _render_graphml_callgraphs(
    reports_dir: str, callgraphs: list[dict], min_confidence: str = "low"
) -> list[str]:
    """Writes GraphML callgraph files and returns generated filenames."""
    generated = []
    for entry in _iter_callgraph_exports(callgraphs, min_confidence=min_confidence):
        file_name = f"{entry['file_stem']}.graphml"
        graphml_tree = ET.ElementTree(_build_graphml_tree(entry["callgraph"]))
        graphml_tree.write(
            Path(reports_dir) / file_name,
            encoding="utf-8",
            xml_declaration=True,
        )
        generated.append(file_name)
    return generated


def _build_gexf_tree(callgraph: dict) -> ET.Element:
    """Builds a GEXF XML tree for a callgraph."""
    root = ET.Element("gexf", xmlns="http://www.gexf.net/1.2draft", version="1.2")
    graph = ET.SubElement(root, "graph", mode="static", defaultedgetype="directed")
    nodes = ET.SubElement(graph, "nodes")
    edges = ET.SubElement(graph, "edges")

    for node in callgraph.get("nodes") or []:
        node_id = node.get("id")
        if node_id is None:
            continue
        label = _safe_mermaid_label(
            f"{node.get('name') or 'unknown'} ({node_place(node)})"
        )
        ET.SubElement(nodes, "node", id=f"n{node_id}", label=label)

    ext_node_base = len(callgraph.get("nodes") or [])
    for idx, ext in enumerate(callgraph.get("external") or []):
        ext_id = f"x{ext_node_base + idx}"
        ext_label = _safe_mermaid_label(
            f"{ext.get('target') or 'unknown'} ({ext.get('reason') or 'unresolved'})"
        )
        ET.SubElement(nodes, "node", id=ext_id, label=ext_label)

    edge_index = 0
    for edge in callgraph.get("edges") or []:
        src = edge.get("src")
        dst = edge.get("dst")
        if src is None or dst is None:
            continue
        ET.SubElement(
            edges,
            "edge",
            id=f"e{edge_index}",
            source=f"n{src}",
            target=f"n{dst}",
            weight=str(edge.get("count", 1)),
            label=edge.get("kind", "direct"),
        )
        edge_index += 1

    for idx, ext in enumerate(callgraph.get("external") or []):
        src = ext.get("src")
        if src is None:
            continue
        ET.SubElement(
            edges,
            "edge",
            id=f"e{edge_index}",
            source=f"n{src}",
            target=f"x{ext_node_base + idx}",
            weight=str(ext.get("count", 1)),
            label=ext.get("reason", "unresolved"),
        )
        edge_index += 1
    return root


def _render_gexf_callgraphs(
    reports_dir: str, callgraphs: list[dict], min_confidence: str = "low"
) -> list[str]:
    """Writes GEXF callgraph files and returns generated filenames."""
    generated = []
    for entry in _iter_callgraph_exports(callgraphs, min_confidence=min_confidence):
        file_name = f"{entry['file_stem']}.gexf"
        gexf_tree = ET.ElementTree(_build_gexf_tree(entry["callgraph"]))
        gexf_tree.write(
            Path(reports_dir) / file_name,
            encoding="utf-8",
            xml_declaration=True,
        )
        generated.append(file_name)
    return generated


def _inject_mermaid_into_html(html_file: Path, rendered_callgraphs: list[dict]) -> None:
    """Injects Mermaid diagrams and script into the console HTML report."""
    if not rendered_callgraphs or not html_file.exists():
        return
    html_text = html_file.read_text(encoding="utf-8", errors="ignore")
    if "blint-mermaid-callgraphs" in html_text:
        return

    diagrams = []
    for item in rendered_callgraphs:
        title = html.escape(str(item.get("exe_name", "binary")))
        file_name = html.escape(str(item.get("file_name", "")))
        mermaid_block = html.escape(item.get("mermaid_text", ""))
        diagrams.append(
            f'<section><h3>{title}</h3><p><code>{file_name}</code></p><pre class="mermaid">{mermaid_block}</pre></section>'
        )

    # securityLevel:'strict' (mermaid's default) runs every node label through
    # DOMPurify and keeps htmlLabels off, so a binary symbol name that reaches
    # a flowchart label cannot inject live HTML into the report DOM (CWE-79);
    # 'loose' is what let a crafted symbol render an <img> here before. The CDN
    # URL is pinned to an exact version rather than the floating major so the
    # bytes the report loads do not change under it. Full tamper-proofing would
    # need mermaid self-hosted in the report (Subresource Integrity cannot be
    # attached to a bare `import` specifier and would not cover mermaid's
    # lazily imported diagram chunks), which is a larger change than this wave.
    mermaid_section = (
        '<section id="blint-mermaid-callgraphs">'
        "<h2>Mermaid Callgraphs</h2>" + "".join(diagrams) + "</section>"
        '<script type="module">'
        "import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11.17.2/dist/mermaid.esm.min.mjs';"
        "mermaid.initialize({startOnLoad:true,securityLevel:'strict',htmlLabels:false});"
        "</script>"
    )
    if "</body>" in html_text:
        html_text = html_text.replace("</body>", mermaid_section + "</body>", 1)
    else:
        html_text += mermaid_section
    html_file.write_text(html_text, encoding="utf-8")


def report(
    blint_options: BlintOptions,
    exe_files: list[str],
    findings: list[dict[str, Any]],
    reviews: list[dict[str, Any]],
    fuzzables: list[dict[str, Any]],
    callgraphs: list[dict[str, Any]] | None = None,
    analysis_coverage: dict[str, Any] | None = None,
) -> None:
    """Generates a report based on the analysis results.

    Args:
        blint_options: A BlintOptions object containing settings.
        exe_files: A list of file names associated with the findings and reviews.
        findings: A list of dictionaries representing the findings.
        reviews: A list of dictionaries representing the reviews.
        fuzzables: A list of fuzzable methods.
        callgraphs: Optional list of callgraph payloads per binary.
        analysis_coverage: Optional run-level analysis coverage (units
            attempted/succeeded/failed/skipped plus the failure records); exported
            even when the scan produced no other output.

    """
    should_render_callgraphs = bool(blint_options.render_mermaid_callgraph and callgraphs)
    should_export_graphml_callgraphs = bool(blint_options.export_callgraph_graphml and callgraphs)
    should_export_gexf_callgraphs = bool(blint_options.export_callgraph_gexf and callgraphs)
    should_emit_any_callgraph = (
        should_render_callgraphs
        or should_export_graphml_callgraphs
        or should_export_gexf_callgraphs
    )
    # The coverage export must happen before the no-findings early return: a
    # scan that analyzed nothing successfully is precisely the run whose
    # blind-spot accounting matters most.
    if analysis_coverage is not None:
        if not os.path.exists(blint_options.reports_dir):
            os.makedirs(blint_options.reports_dir)
        run_uuid = os.environ.get("SCAN_ID", str(uuid.uuid4()))
        export_metadata(
            blint_options.reports_dir,
            {
                "scan_id": run_uuid,
                "created": f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S%z}",
                **analysis_coverage,
            },
            "Analysis-Coverage",
        )
        units = analysis_coverage.get("units", {})
        LOG.info(
            f"Analysis coverage: {units.get('succeeded', 0)}/{units.get('attempted', 0)} "
            f"unit(s) analyzed, {units.get('failed', 0)} failed, {units.get('skipped', 0)} skipped"
        )
        cache_stats = analysis_coverage.get("cache") or {}
        if cache_stats.get("enabled"):
            LOG.info(
                f"Parse cache: {cache_stats.get('hits', 0)} hit(s), "
                f"{cache_stats.get('misses', 0)} miss(es), {cache_stats.get('stored', 0)} stored"
            )
    if not findings and not reviews and not should_emit_any_callgraph:
        LOG.info(f"✅ No issues found in {blint_options.src_dir_image}!")
        return
    if not findings and not reviews:
        LOG.info(
            f":white_heavy_check_mark: No issues found in {blint_options.src_dir_image}. Rendering callgraph artifacts."
        )
    if not os.path.exists(blint_options.reports_dir):
        os.makedirs(blint_options.reports_dir)
    run_uuid = os.environ.get("SCAN_ID", str(uuid.uuid4()))
    common_metadata = {
        "scan_id": run_uuid,
        "created": f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S%z}",
    }
    if findings:
        print_findings_table(findings, exe_files)
        export_metadata(
            blint_options.reports_dir,
            {**common_metadata, "findings": findings},
            "Findings",
        )
    if reviews:
        print_reviews_table(reviews, exe_files)
        export_metadata(
            blint_options.reports_dir,
            {**common_metadata, "reviews": reviews},
            "Reviews",
        )
    if fuzzables:
        export_metadata(
            blint_options.reports_dir,
            {**common_metadata, "fuzzables": fuzzables},
            "Fuzzables",
        )
    else:
        LOG.debug("No suggestion available for fuzzing")
    # Try console output as html
    html_file = Path(blint_options.reports_dir) / "blint-output.html"
    console.save_html(str(html_file), theme=MONOKAI)
    if should_render_callgraphs:
        rendered_callgraphs = _render_mermaid_callgraphs(
            blint_options.reports_dir,
            callgraphs or [],
            min_confidence=blint_options.callgraph_min_confidence,
        )
        _inject_mermaid_into_html(html_file, rendered_callgraphs)
    if should_export_graphml_callgraphs:
        _render_graphml_callgraphs(
            blint_options.reports_dir,
            callgraphs or [],
            min_confidence=blint_options.callgraph_min_confidence,
        )
    if should_export_gexf_callgraphs:
        _render_gexf_callgraphs(
            blint_options.reports_dir,
            callgraphs or [],
            min_confidence=blint_options.callgraph_min_confidence,
        )
    LOG.debug(f"HTML report written to {html_file}")

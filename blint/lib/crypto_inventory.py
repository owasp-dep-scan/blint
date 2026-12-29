"""Crypto library identification from parsed binary content.

The crypto inventory answers two questions about a binary: which cryptography
libraries it carries, and which algorithms it uses. This module answers the
first one. It reads the metadata ``blint.lib.binary.parse`` already collected
(strings, symbol tables, imports, dynamic entries) and applies the records in
``blint/data/crypto/libraries.yml``. Each record names one library, the
version-bearing strings and banner functions it owns, its symbol prefixes, the
shared-library names it is known by and the markers that identify its FIPS
module.

Evidence carries a kind and a strength, because strings alone lie: a binary
borrows data it never linked, and an error message can embed another library's
banner. A version string becomes strong when the binary also carries the
library's symbol prefixes. A banner function present as a symbol
(``wolfSSL_lib_version``, ``gnutls_check_version``, ``gcry_check_version``,
``OQS_version``, ``mbedtls_version_get_string``) is strong on its own. A
string the record marks as a banner (``LibreSSL 3.9.2``, ``AWS-LC 5.18.0``,
``Mbed TLS 3.6.5``) names its library in the string itself, so it is strong
without corroboration, while a version string with no symbol corroboration
stays weak. An exact SONAME in the dynamic entries is strong; a SONAME two
records share is weak, because it cannot tell them apart. Several libraries
(gnutls, libgcrypt, liboqs, libsodium, wolfSSL) return a bare version string
from their banner function, so their records gate the bare string on the
banner function symbol; in a binary that carries two of those libraries at
once the string is attributed to the first record whose banner symbol
matches, and the evidence quotes the exact string so the attribution stays
auditable.

A library compiled with ``__FILE__`` in its error reporting leaves the paths of
its own source files in the binary, and stripping does not remove them. Where a
record states ``source_paths``, enough different implementation files, each the
whole of a C string, are strong evidence (:func:`library_source_paths`).

A library is reported only when strong evidence names it, or when a weak
version string and the library's symbol prefixes appear together. A library
named by nothing is not reported, and no identification comes from file or
path names. The version is set only from strong evidence: an uncorroborated
version string leaves the version unset and adds a note saying so.

FIPS modules: the BoringSSL and AWS-LC ``bcm`` section markers, the OpenSSL
FIPS provider banner and the Go ``crypto/internal/fips140`` source paths fill
the ``fips`` block, and only strong evidence fills it. ``certificationLevel``
is deliberately absent: mapping a module to a CMVP certificate is a later
deliverable.

Go is identified from the buildinfo blob (the toolchain version) plus the
fips140 package paths the pclntab keeps in function names even in stripped
builds. Rust crates and the algorithm half of the inventory belong to the
symbol rules in ``blint/data/crypto/symbol_algorithms.yml`` and are handled
separately.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from blint.logger import LOG

# Version banners, provider names and marker strings are short. Bounding the
# pattern passes keeps the scan cheap on binaries whose strings list carries
# long entries (assembly blobs, packed payloads) that no banner matches.
MAX_PATTERN_STRING_LENGTH = 512

# The section header names of an object file built with -ffunction-sections
# or -fdata-sections (a static archive member) spell the function or
# variable they hold: gcc puts the string literals of
# boringssl_self_test_ffdh in ".rodata.boringssl_self_test_ffdh.str1.1".
# A name of that shape is the section table, not a string the code
# carries, so it names no library. The linker merges these sections, so a
# linked image keeps none of them.
_SECTION_NAME_RE = re.compile(
    r"^\.(?:rodata|text|data|bss|tdata|tbss|rela?|data\.rel\.ro|gcc_except_table|init_array|fini_array|ldata|lrodata)"
    r"(?:\.[\w.$]+)?$"
)

CRYPTO_DATA_DIR = Path(__file__).parent.parent / "data" / "crypto"

# The Go toolchain carries its FIPS module in the crypto/internal/fips140
# source tree (Go 1.24 and later). The pclntab keeps those package paths as
# function names even when the symbol table is stripped. The module version is
# not recoverable from the binary, so the fips version field stays unset.
GO_FIPS_PATH_RE = re.compile(r"crypto/internal/fips140/")
# A function of a Go crypto package: the standard library's crypto tree or
# golang.org/x/crypto, vendored or not.
GO_CRYPTO_PATH_RE = re.compile(r"(?:vendor/)?(?:crypto/|golang\.org/x/crypto/)")
GO_LIBRARY_RECORD: dict[str, Any] = {
    "name": "go",
    # cdxgen's reference for the standard library (goStdlibRef in
    # lib/inventory/goToolchain.js): the stdlib has no module path, so the
    # string is a bom-ref, not a purl the purl specification accepts.
    "purl": "pkg:golang/stdlib@v{version}",
    "purl_is_reference_only": True,
    "fips_module": "Go Cryptographic Module",
}

# ELF dynamic entries carry the shared-library names; these two tags name a
# library the binary needs or the name the binary itself answers to.
SONAME_TAGS = ("NEEDED", "SONAME")

# Metadata buckets whose entries carry symbol-shaped names. The function list
# is included because a stripped binary keeps its function names from the
# pclntab or the symbol table only while they survive; synthetic sub_<addr>
# names match no prefix.
SYMBOL_BUCKETS = ("symtab_symbols", "dynamic_symbols", "imports", "functions")


def identify_libraries(
    metadata: dict,
    file_strings: list[str] | None = None,
    go_function_names: list[str] | None = None,
    source_paths: dict[str, list[str]] | None = None,
) -> list[dict]:
    """Identify the crypto libraries a binary carries, with evidence.

    Reads the parsed binary's metadata only (strings, symbol tables, imports,
    functions and ELF dynamic entries). Returns one record per identified
    library, sorted by name:

        {
            "name": "openssl",
            "version": "3.5.4" or None,
            "purl": "pkg:generic/openssl@3.5.4",
            "evidence": [
                {"kind": "version-string", "strength": "strong",
                 "detail": "...", "source": "strings"},
            ],
            "fips": {"module": ..., "version": ..., "evidence": [...]} or None,
        }

    A record carries a "note" only when a version string was found but left
    the version unset because no strong evidence confirmed it.

    ``file_strings`` are the version-bearing strings read from the file's
    own bytes (:func:`version_strings`); the parser's strings bucket keeps
    only the strings its secret scan selects, which leaves most version
    banners out. ``go_function_names`` are the function names of a Go
    binary's pclntab, which name its crypto packages when no symbol
    table survives. ``source_paths`` are the library source files the file
    names (:func:`library_source_paths`).
    """
    strings = [value for value in _string_values(metadata) if not _SECTION_NAME_RE.match(value)]
    seen_strings = set(strings)
    for value in file_strings or []:
        if value not in seen_strings and not _SECTION_NAME_RE.match(value):
            seen_strings.add(value)
            strings.append(value)
    symbols = _symbol_names(metadata)
    defined = _defined_symbol_names(metadata)
    dynamic_names = _dynamic_library_names(metadata)
    identified: list[dict] = []
    for record in _library_records():
        identified_library = _identify_library(
            record,
            strings,
            symbols,
            dynamic_names,
            defined,
            (source_paths or {}).get(record["name"]),
        )
        if identified_library:
            identified.append(identified_library)
    go_record = _identify_go(metadata, symbols | set(go_function_names or []))
    if go_record:
        identified.append(go_record)
    return sorted(identified, key=lambda record: record["name"])


@lru_cache(maxsize=1)
def _library_records() -> tuple[dict[str, Any], ...]:
    """Load and compile the library records from libraries.yml once."""
    path = CRYPTO_DATA_DIR / "libraries.yml"
    try:
        with path.open("r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError) as ex:
        LOG.warning(f"Unable to read crypto library records from {path}: {ex}")
        return ()
    records = []
    for entry in raw.get("libraries") or []:
        record = _compile_record(entry)
        if record:
            records.append(record)
    return tuple(records)


def _compile_record(entry: dict) -> dict[str, Any] | None:
    """Compile one YAML record: patterns pre-compiled, lists frozen."""
    name = entry.get("name")
    if not name:
        return None
    return {
        "name": name,
        "purl": entry.get("purl") or f"pkg:generic/{name}@{{version}}",
        "version_rules": _compiled(entry.get("versions") or [], _compile_version_rule),
        "banner_rules": _compiled(
            entry.get("banner_strings") or [], _compile_banner_rule
        ),
        "banner_symbols": tuple(entry.get("banner_symbols") or []),
        "symbol_prefixes": tuple(entry.get("symbol_prefixes") or []),
        "unique_symbol_prefixes": tuple(entry.get("unique_symbol_prefixes") or []),
        "provider_names": tuple(entry.get("provider_names") or []),
        "fips_rules": _compiled(entry.get("fips") or [], _compile_fips_rule),
        "sonames": tuple(entry.get("sonames") or []),
        "version_number": entry.get("version_number") or None,
        "source_paths": _compile_source_paths(entry.get("source_paths")),
    }


def _compiled(
    entries: list[dict], compiler: Callable[[dict], dict[str, Any] | None]
) -> tuple:
    """Compile every entry that survives its compiler, in file order."""
    rules = []
    for entry in entries:
        rule = compiler(entry)
        if rule:
            rules.append(rule)
    return tuple(rules)


def _compile_version_rule(entry: dict) -> dict[str, Any] | None:
    """Compile a versions entry; from_symbol gates bare version strings.

    An entry the record marks evidence: banner carries the library's own
    banner constant (LibreSSL's "LibreSSL 3.9.2"), so it is strong without
    corroboration unless from_symbol narrows it further.
    """
    compiled = _compile_pattern(entry.get("pattern"))
    if not compiled:
        return None
    return {
        "re": compiled,
        "from_symbol": entry.get("from_symbol"),
        "fips_module": entry.get("fips_module"),
        "banner": entry.get("evidence") == "banner",
        "kind": "marker" if entry.get("evidence") == "marker" else "version-string",
    }


def _compile_banner_rule(entry: dict) -> dict[str, Any] | None:
    """Compile a banner_strings entry.

    An entry with from_symbol names the function whose return value the
    string is, so it is strong only when that symbol is present. An entry
    without from_symbol is the library's own banner constant and names the
    library in the string, so it is strong by itself.
    """
    compiled = _compile_pattern(entry.get("pattern"))
    if not compiled:
        return None
    return {"re": compiled, "from_symbol": entry.get("from_symbol")}


def _compile_fips_rule(entry: dict) -> dict[str, Any] | None:
    """Compile a fips entry: a marker pattern and the module it names."""
    compiled = _compile_pattern(entry.get("pattern"))
    if not compiled:
        return None
    return {"re": compiled, "module": entry.get("module")}


def _compile_source_paths(entry: dict | None) -> dict[str, Any] | None:
    """Compile a source_paths entry; the pattern runs over file bytes.

    The path has to end where the C string does, so a NUL follows it.
    """
    compiled = _compile_pattern((entry or {}).get("pattern"))
    if not entry or not compiled:
        return None
    return {
        "re": re.compile(b"(?:" + compiled.pattern.encode("ascii") + rb")(?=\x00)"),
        "min_files": int(entry.get("min_files") or 1),
    }


def _compile_pattern(pattern: str | None) -> re.Pattern | None:
    if not pattern:
        return None
    try:
        return re.compile(pattern)
    except re.error as ex:
        LOG.warning(f"Invalid crypto library pattern {pattern!r}: {ex}")
        return None


def _identify_library(
    record: dict[str, Any],
    strings: list[str],
    symbols: set[str],
    dynamic_names: list[tuple[str, str]],
    defined: set[str] | None = None,
    source_paths: list[str] | None = None,
) -> dict[str, Any] | None:
    """Match one library record against the binary's content.

    Returns the library record with every piece of evidence used, or None
    when nothing names the library strongly enough to report it.

    ``defined`` are the symbols the binary itself defines (its imports
    left out). A version string is corroborated only by the library's
    symbols the binary defines: an application that imports ``EVP_*``
    from a shared libcrypto and quotes ``OPENSSL_VERSION_TEXT`` names
    the headers it was compiled against, not a library it carries.
    """
    if defined is None:
        defined = symbols
    evidence: list[dict[str, Any]] = []
    fips_candidates: list[tuple[str, str | None, dict[str, Any]]] = []
    prefix_evidence = _symbol_prefix_evidence(record, symbols)
    evidence.extend(prefix_evidence)
    evidence.extend(_banner_symbol_evidence(record, symbols))
    defined_prefix = any(
        name.startswith(prefix) for prefix in record["symbol_prefixes"] for name in defined
    )
    version_candidates: list[tuple[str, bool]] = []
    for rule in record["version_rules"]:
        _match_version_rule(
            rule,
            strings,
            defined,
            defined_prefix,
            evidence,
            version_candidates,
            fips_candidates,
        )
    for rule in record["banner_rules"]:
        _match_banner_rule(rule, strings, defined, evidence, version_candidates)
    evidence.extend(_provider_evidence(record, strings))
    evidence.extend(_source_path_evidence(record, source_paths or []))
    evidence.extend(
        _dependency_evidence(record, dynamic_names, _soname_is_unique(record))
    )
    evidence = _dedupe(evidence)
    if not _names_library(evidence):
        return None
    version, note = _decide_version(version_candidates)
    embedded = defined_prefix or any(symbol in defined for symbol in record["banner_symbols"])
    linked = any(item["kind"] == "dependency" for item in evidence) or any(
        name.startswith(prefix)
        for prefix in record["symbol_prefixes"]
        for name in symbols - defined
    )
    if version and linked and not embedded:
        # The binary loads the library at run time and defines none of its
        # symbols, so a version string in it is the version of the headers
        # it was compiled against, which need not be the library it loads.
        note = (
            f"version string {version} names the headers the binary was built "
            "against; the binary loads the library dynamically, so the version "
            "is left unset"
        )
        version = None
    library: dict[str, Any] = {
        "name": record["name"],
        "version": version,
        "purl": _format_purl(record["purl"], version),
        "evidence": sorted(evidence, key=lambda item: (item["kind"], item["detail"])),
    }
    if note:
        library["note"] = note
    library["fips"] = _decide_fips(record, strings, symbols, fips_candidates)
    return library


def _symbol_prefix_evidence(record: dict[str, Any], symbols: set[str]) -> list[dict]:
    """Record the library's own symbol prefixes the binary carries.

    A prefix match is weak evidence: it corroborates a version string but
    never names the library alone, because prefixes such as EVP_ are shared
    across the OpenSSL family. A prefix the record marks unique (one library
    alone owns it, nettle_ being the case) is strong naming evidence, which
    is how nettle names itself in a build that carries no version string.
    """
    evidence = []
    unique = set(record["unique_symbol_prefixes"])
    for prefix in record["symbol_prefixes"]:
        count = sum(1 for name in symbols if name.startswith(prefix))
        if not count:
            continue
        evidence.append(
            {
                "kind": "symbol-prefix",
                "strength": "strong" if prefix in unique else "weak",
                "detail": f"{count} symbol(s) under the prefix '{prefix}'",
                "source": "symbols",
            }
        )
    return evidence


def _banner_symbol_evidence(record: dict[str, Any], symbols: set[str]) -> list[dict]:
    """Record banner functions present as symbols; they name the library."""
    evidence = []
    for symbol in record["banner_symbols"]:
        if symbol in symbols:
            evidence.append(
                {
                    "kind": "banner-symbol",
                    "strength": "strong",
                    "detail": f"banner symbol '{symbol}' is present",
                    "source": "symbols",
                }
            )
    return evidence


def _match_version_rule(
    rule: dict[str, Any],
    strings: list[str],
    symbols: set[str],
    has_symbol_prefix: bool,
    evidence: list[dict[str, Any]],
    version_candidates: list[tuple[str, bool]],
    fips_candidates: list[tuple[str, str | None, dict[str, Any]]],
) -> None:
    """Apply one versions rule to the strings and record what it matched.

    A rule with from_symbol names the function whose return value the string
    is, so the match is strong only when that symbol is present. Otherwise
    the match is strong when the binary carries the library's symbol
    prefixes. A marker rule names no version; it records the library's own
    token (BoringSSL) with the same corroboration rule. The first matching
    string is evidence enough for one rule; a second match would only
    repeat the detail.
    """
    for value in strings:
        if len(value) > MAX_PATTERN_STRING_LENGTH:
            continue
        match = rule["re"].search(value)
        if not match:
            continue
        if rule["from_symbol"]:
            strong = rule["from_symbol"] in symbols
            detail = (
                f"string '{value}' matched the version returned by "
                f"'{rule['from_symbol']}'"
            )
        elif rule["kind"] == "marker":
            strong = has_symbol_prefix
            detail = f"string '{value}' carries the library's marker"
        elif rule["banner"]:
            strong = True
            detail = f"string '{value}' is the library's banner string"
        else:
            strong = has_symbol_prefix
            detail = f"string '{value}' matched the version pattern"
        if not strong:
            detail += "; needs symbol corroboration"
        evidence.append(
            {
                "kind": rule["kind"],
                "strength": _strength(strong),
                "detail": detail,
                "source": "strings",
            }
        )
        version = match.groupdict().get("version")
        if version and rule["kind"] == "version-string":
            version_candidates.append((version, strong))
            if strong and rule["fips_module"]:
                marker = {
                    "kind": "marker",
                    "strength": "strong",
                    "detail": f"string '{value}' names the {rule['fips_module']}",
                    "source": "strings",
                }
                evidence.append(marker)
                fips_candidates.append((rule["fips_module"], version, marker))
        break


def _match_banner_rule(
    rule: dict[str, Any],
    strings: list[str],
    symbols: set[str],
    evidence: list[dict[str, Any]],
    version_candidates: list[tuple[str, bool]],
) -> None:
    """Apply one banner_strings rule to the strings.

    The rule matches the string the library's banner function returns or its
    banner constant. With from_symbol the match is strong only when that
    symbol is present; without it the string names the library itself and is
    strong on its own.
    """
    matches = []
    for value in strings:
        if len(value) > MAX_PATTERN_STRING_LENGTH:
            continue
        match = rule["re"].search(value)
        if match:
            matches.append((value, match))
    distinct = sorted({match.groupdict().get("version") or value for value, match in matches})
    for value, match in matches[:1]:
        if rule["from_symbol"]:
            strong = rule["from_symbol"] in symbols
            detail = (
                f"string '{value}' matched the version returned by "
                f"'{rule['from_symbol']}'"
            )
            if strong and len(distinct) > 1:
                # A bare version string carries no name: with several in the
                # binary, nothing says which one the banner function returns.
                strong = False
                detail = (
                    f"strings {', '.join(repr(item) for item in distinct)} all match "
                    f"the bare version '{rule['from_symbol']}' returns; the version "
                    "is ambiguous"
                )
        else:
            strong = True
            detail = f"string '{value}' is the library's banner string"
        if not strong and len(distinct) <= 1:
            detail += "; needs symbol corroboration"
        evidence.append(
            {
                "kind": "version-string",
                "strength": _strength(strong),
                "detail": detail,
                "source": "strings",
            }
        )
        version = match.groupdict().get("version")
        if version:
            version_candidates.append((version, strong))
    # One matching string per rule; the detail already carries the value.


def _provider_evidence(record: dict[str, Any], strings: list[str]) -> list[dict]:
    """Record the provider names an OpenSSL 3 build carries as strings.

    Two distinct provider names are a weak marker: the strings are short
    common words on their own, so one match would mean nothing, and the
    evidence never names the library by itself.
    """
    if not record["provider_names"]:
        return []
    found = sorted({value for value in strings if value in record["provider_names"]})
    if len(found) < 2:
        return []
    detail = f"provider name(s) {', '.join(repr(name) for name in found)} present"
    return [
        {"kind": "marker", "strength": "weak", "detail": detail, "source": "strings"}
    ]


def _source_path_evidence(record: dict[str, Any], paths: list[str]) -> list[dict]:
    """Record the library's own source files the binary names.

    Fewer files than the record asks for is a mention, not a copy, and adds
    no evidence.
    """
    rule = record.get("source_paths")
    if not rule or len(paths) < rule["min_files"]:
        return []
    return [
        {
            "kind": "source-path",
            "strength": "strong",
            "detail": f"{len(paths)} source file path(s) of the library, such as '{min(paths)}'",
            "source": "strings",
        }
    ]


def _soname_is_unique(record: dict[str, Any]) -> bool:
    """Check the record's SONAMEs against the other records.

    A shared-library name two records list (the unversioned libcrypto.so of
    the OpenSSL family builds) cannot tell them apart, so its match is weak.
    """
    own = set(record["sonames"])
    if not own:
        return True
    for other in _library_records():
        if other["name"] == record["name"]:
            continue
        if own & set(other["sonames"]):
            return False
    return True


def _dependency_evidence(
    record: dict[str, Any], dynamic_names: list[tuple[str, str]], unique: bool
) -> list[dict]:
    """Record NEEDED and SONAME entries the record's shared names match."""
    evidence = []
    for name, tag in dynamic_names:
        if name in record["sonames"]:
            strength = "strong" if unique else "weak"
            detail = f"{tag} entry '{name}' names the library"
            if not unique:
                detail += "; the name is shared with another OpenSSL-family build"
            evidence.append(
                {"kind": "dependency", "strength": strength, "detail": detail, "source": "dynamic_entries"}
            )
    return evidence


def _names_library(evidence: list[dict]) -> bool:
    """Decide whether the evidence names the library at all.

    Strong evidence of any kind names the library. A weak version string
    together with the library's symbol prefixes names it too. Anything less
    reports nothing.
    """
    if any(item["strength"] == "strong" for item in evidence):
        return True
    weak_version = any(
        item["kind"] in ("version-string", "marker")
        and item["strength"] == "weak"
        and item["source"] == "strings"
        for item in evidence
    )
    has_prefix = any(item["kind"] == "symbol-prefix" for item in evidence)
    return weak_version and has_prefix


def _decide_version(
    version_candidates: list[tuple[str, bool]],
) -> tuple[str | None, str | None]:
    """Pick the version from strong evidence only, with a note otherwise.

    Candidates arrive in rule order and string order, and the first strong
    one wins; a binary can carry two banners (an application built against
    one OpenSSL release and linked against another), and the first string
    in the binary is as good a choice as any, deterministically.
    """
    seen: set[str] = set()
    strong_first = None
    weak_versions: list[str] = []
    for version, strong in version_candidates:
        if version in seen:
            continue
        seen.add(version)
        if strong and strong_first is None:
            strong_first = version
        elif not strong:
            weak_versions.append(version)
    if strong_first:
        return strong_first, None
    if weak_versions:
        return None, (
            f"version string(s) {', '.join(weak_versions)} found without strong "
            "evidence; the version is left unset"
        )
    return None, None


def _decide_fips(
    record: dict[str, Any],
    strings: list[str],
    symbols: set[str],
    fips_candidates: list[tuple[str, str | None, dict[str, Any]]],
) -> dict | None:
    """Collect the FIPS module the record's markers name.

    Markers are matched against symbol names and strings, because the Boring
    Crypto module announces itself through the bcm section symbols while the
    OpenSSL FIPS provider announces itself through a banner string that also
    carries the provider version. Only strong evidence fills the module.
    """
    candidates: dict[str, dict[str, Any]] = {}
    for rule in record["fips_rules"]:
        for value in symbols:
            if rule["re"].search(value):
                candidates.setdefault(rule["module"], {"versions": set(), "evidence": []})[
                    "evidence"
                ].append(
                    {
                        "kind": "marker",
                        "strength": "strong",
                        "detail": f"symbol '{value}' marks the {rule['module']} module",
                        "source": "symbols",
                    }
                )
        for value in strings:
            if len(value) > MAX_PATTERN_STRING_LENGTH:
                continue
            if rule["re"].search(value):
                candidates.setdefault(rule["module"], {"versions": set(), "evidence": []})[
                    "evidence"
                ].append(
                    {
                        "kind": "marker",
                        "strength": "strong",
                        "detail": f"string '{value}' marks the {rule['module']} module",
                        "source": "strings",
                    }
                )
    for module, version, marker in fips_candidates:
        entry = candidates.setdefault(module, {"versions": set(), "evidence": []})
        entry["evidence"].append(marker)
        if version:
            entry["versions"].add(version)
    if not candidates:
        return None
    module = min(candidates)
    entry = candidates[module]
    versions = sorted(entry["versions"])
    return {
        "module": module,
        "version": versions[0] if versions else None,
        "evidence": sorted(
            _dedupe(entry["evidence"]), key=lambda item: (item["kind"], item["detail"])
        ),
    }


def _identify_go(metadata: dict, symbols: set[str]) -> dict[str, Any] | None:
    """Identify the Go toolchain and its FIPS module.

    The buildinfo blob carries the toolchain version, which the parser keeps
    under go_formulation; it is exact content evidence, so it is strong. The
    fips140 package paths appear in function names when the binary was built
    with Go 1.24 or later. The Go Cryptographic Module version is a property
    of the toolchain release, not of the binary, so the fips version stays
    unset here.
    """
    go_version = (metadata.get("go_formulation") or {}).get("go_version")
    fips_paths = sorted(name for name in symbols if GO_FIPS_PATH_RE.search(name))
    crypto_paths = [name for name in symbols if GO_CRYPTO_PATH_RE.match(name)]
    if not crypto_paths:
        # A Go binary that links no crypto package carries no crypto
        # library; the toolchain version alone names nothing here.
        return None
    version = go_version.removeprefix("go") if go_version else None
    evidence: list[dict[str, Any]] = [
        {
            "kind": "symbol-prefix",
            "strength": "strong",
            "detail": f"{len(crypto_paths)} function name(s) in Go crypto packages",
            "source": "symbols",
        }
    ]
    if go_version:
        evidence.append(
            {
                "kind": "version-string",
                "strength": "strong",
                "detail": f"toolchain version '{go_version}' from the buildinfo blob",
                "source": "go_formulation",
            }
        )
    fips = None
    if fips_paths:
        marker = {
            "kind": "marker",
            "strength": "strong",
            "detail": (
                f"{len(fips_paths)} symbol name(s) under crypto/internal/fips140/"
            ),
            "source": "symbols",
        }
        evidence.append(marker)
        fips = {
            "module": GO_LIBRARY_RECORD["fips_module"],
            "version": None,
            "evidence": [marker],
        }
    return {
        "name": GO_LIBRARY_RECORD["name"],
        "version": version,
        "purl": _format_purl(GO_LIBRARY_RECORD["purl"], version),
        "purl_is_reference_only": True,
        "evidence": sorted(evidence, key=lambda item: (item["kind"], item["detail"])),
        "fips": fips,
    }


def apply_version_numbers(
    libraries: list[dict],
    metadata: dict,
    read_code: Callable[[str], tuple[bytes, bool] | None],
) -> None:
    """Fill a library's version from the constant its version function returns.

    A record with ``version_number`` names a function that returns the
    library's version number as an immediate (``mbedtls_version_get_number``
    returns ``0x03060500`` for 3.6.5). When the binary defines that
    function and the library still has no version, ``read_code`` gives the
    function's first bytes and whether they are Thumb code, and
    :func:`decode_constant_return` reads the constant from them. The
    evidence is strong: the function is the library's own, and its code
    states the number. A version a string already set is kept; a number
    that disagrees with it is recorded as a note.
    """
    arch = str(metadata.get("llvm_target_tuple") or "").split("-", 1)[0]
    defined = None
    records = {record["name"]: record for record in _library_records()}
    for library in libraries:
        spec = (records.get(library.get("name")) or {}).get("version_number")
        if not spec or not spec.get("symbol"):
            continue
        if defined is None:
            defined = _defined_symbol_names(metadata)
        if spec["symbol"] not in defined:
            continue
        code = read_code(spec["symbol"])
        if not code:
            continue
        value = decode_constant_return(code[0], arch, thumb=code[1])
        version = _version_from_number(value, spec.get("layout"))
        if not version:
            continue
        library["evidence"] = sorted(
            [
                *library.get("evidence", []),
                {
                    "kind": "version-number",
                    "strength": "strong",
                    "detail": f"'{spec['symbol']}' returns 0x{value:08x} ({version})",
                    "source": "code",
                },
            ],
            key=lambda item: (item["kind"], item["detail"]),
        )
        if library.get("version") is None:
            library["version"] = version
            record = records[library["name"]]
            library["purl"] = _format_purl(record["purl"], version)
            library.pop("note", None)
        elif library["version"] != version:
            library["note"] = (
                f"'{spec['symbol']}' returns {version}, which differs from the "
                f"version string {library['version']}"
            )


def _version_from_number(value: int | None, layout: str | None) -> str | None:
    """The dotted version a packed version number stands for."""
    if value is None or layout != "major24-minor16-patch8":
        return None
    major, minor, patch = (value >> 24) & 0xFF, (value >> 16) & 0xFF, (value >> 8) & 0xFF
    if not major and not minor:
        return None
    return f"{major}.{minor}.{patch}"


def decode_constant_return(code: bytes, arch: str, thumb: bool = False) -> int | None:
    """The 32-bit constant a two-or-three instruction function returns.

    Reads the instruction shapes compilers emit for ``return CONSTANT;``
    on each architecture blint parses, from the architecture manuals:

    - x86-64 and i386: ``mov eax, imm32`` (B8 id), ``ret`` (C3), after an
      optional ``endbr64``/``endbr32``.
    - AArch64: ``movz w0`` and ``movk w0`` with the two 16-bit halves, then
      ``ret``; an optional ``bti c`` first.
    - RISC-V: ``lui a0`` and ``addi``/``addiw a0, a0`` (the low 12 bits are
      sign-extended, so a set bit 11 borrows from the upper part).
    - PowerPC (64-bit little-endian): ``lis r3`` and ``ori r3, r3``.
    - MIPS (big- or little-endian by the tuple): ``lui v0`` and
      ``ori``/``addiu v0, v0``, the second in the branch delay slot or
      before ``jr ra``.
    - s390x (``systemz`` in the LLVM tuple): ``lgfi %r2`` or ``iilf %r2``
      with the 32-bit immediate.
    - ARM: ``movw``/``mov.w r0`` and ``movt r0`` in Thumb-2, or ``movw`` and
      ``movt r0`` in A32, then ``bx lr``.

    Anything else returns None: the reader never guesses a value.
    """
    import struct

    if not code:
        return None
    if arch in ("x86_64", "i386", "i686"):
        body = code[4:] if code[:3] == b"\xf3\x0f\x1e" and code[3:4] in (b"\xfa", b"\xfb") else code
        if len(body) >= 6 and body[0] == 0xB8 and body[5] == 0xC3:
            return struct.unpack_from("<I", body, 1)[0]
        return None
    if arch in ("aarch64", "arm64"):
        words = [struct.unpack_from("<I", code, i)[0] for i in range(0, len(code) - 3, 4)]
        if words and words[0] == 0xD503245F:
            words = words[1:]
        if len(words) < 3 or words[2] != 0xD65F03C0:
            return None
        value = 0
        for index, word in enumerate(words[:2]):
            opcode = word & 0xFF800000
            if word & 0x1F:
                return None
            if index == 0 and opcode != 0x52800000:
                return None
            if index == 1 and opcode != 0x72800000:
                return None
            shift = ((word >> 21) & 0x3) * 16
            if shift > 16:
                return None
            value |= ((word >> 5) & 0xFFFF) << shift
        return value
    if arch.startswith("riscv"):
        if len(code) < 8:
            return None
        lui, addi = struct.unpack_from("<II", code, 0)
        if lui & 0x7F != 0x37 or (lui >> 7) & 0x1F != 10:
            return None
        if addi & 0x7F not in (0x13, 0x1B) or (addi >> 12) & 0x7 != 0:
            return None
        if (addi >> 7) & 0x1F != 10 or (addi >> 15) & 0x1F != 10:
            return None
        low = addi >> 20
        if low & 0x800:
            low -= 0x1000
        return ((lui & 0xFFFFF000) + low) & 0xFFFFFFFF
    if arch.startswith("powerpc64le") or arch == "ppc64le":
        if len(code) < 8:
            return None
        lis, ori = struct.unpack_from("<II", code, 0)
        if lis & 0xFFFF0000 != 0x3C600000 or ori & 0xFFFF0000 != 0x60630000:
            return None
        return ((lis & 0xFFFF) << 16) | (ori & 0xFFFF)
    if arch.startswith("mips"):
        if len(code) < 12:
            return None
        order = "<" if arch.endswith("el") else ">"
        words = struct.unpack_from(f"{order}III", code, 0)
        if words[0] & 0xFFFF0000 != 0x3C020000:
            return None
        low_word = next(
            (word for word in words[1:] if word & 0xFFFF0000 in (0x34420000, 0x24420000)), None
        )
        if low_word is None or 0x03E00008 not in words[1:]:
            return None
        low = low_word & 0xFFFF
        if low_word & 0xFFFF0000 == 0x24420000 and low & 0x8000:
            low -= 0x10000
        return (((words[0] & 0xFFFF) << 16) + low) & 0xFFFFFFFF
    if arch in ("s390x", "systemz"):
        if len(code) >= 6 and code[0] == 0xC0 and code[1] in (0x21, 0x29):
            return struct.unpack_from(">I", code, 2)[0]
        return None
    if arch.startswith(("arm", "thumb")):
        value = _thumb_constant_return(code)
        if value is None and not thumb:
            value = _a32_constant_return(code)
        return value
    return None


def _thumb_expand_imm(imm12: int) -> int | None:
    """ThumbExpandImm (Arm ARM A6.3.2) for a 12-bit modified immediate."""
    if imm12 >> 10 == 0:
        byte = imm12 & 0xFF
        selector = (imm12 >> 8) & 0x3
        if selector == 0:
            return byte
        if byte == 0:
            return None
        if selector == 1:
            return byte << 16 | byte
        if selector == 2:
            return byte << 24 | byte << 8
        return byte << 24 | byte << 16 | byte << 8 | byte
    unrotated = 0x80 | (imm12 & 0x7F)
    rotation = imm12 >> 7
    return ((unrotated >> rotation) | (unrotated << (32 - rotation))) & 0xFFFFFFFF


def _thumb_constant_return(code: bytes) -> int | None:
    """``movw``/``mov.w r0`` then ``movt r0`` then ``bx lr`` in Thumb-2."""
    import struct

    if len(code) < 10:
        return None
    halves = struct.unpack_from("<HHHHH", code, 0)
    first, second = halves[0], halves[1]
    if second & 0x8F00:
        return None
    if first & 0xFBF0 == 0xF240:
        # MOVW (T3): imm16 = imm4:i:imm3:imm8.
        low = ((first & 0xF) << 12) | (((first >> 10) & 1) << 11) | (((second >> 12) & 0x7) << 8) | (second & 0xFF)
    elif first & 0xFBEF == 0xF04F:
        # MOV (immediate, T2): the modified immediate i:imm3:imm8.
        low = _thumb_expand_imm((((first >> 10) & 1) << 11) | (((second >> 12) & 0x7) << 8) | (second & 0xFF))
        if low is None or low > 0xFFFF:
            return None
    else:
        return None
    third, fourth = halves[2], halves[3]
    if third & 0xFBF0 != 0xF2C0 or fourth & 0x8F00:
        return None
    high = ((third & 0xF) << 12) | (((third >> 10) & 1) << 11) | (((fourth >> 12) & 0x7) << 8) | (fourth & 0xFF)
    if halves[4] != 0x4770:
        return None
    return (high << 16) | low


def _a32_constant_return(code: bytes) -> int | None:
    """``movw r0``, ``movt r0`` and ``bx lr`` in the A32 instruction set."""
    import struct

    if len(code) < 12:
        return None
    movw, movt, ret = struct.unpack_from("<III", code, 0)
    if movw & 0xFFF0F000 != 0xE3000000 or movt & 0xFFF0F000 != 0xE3400000 or ret != 0xE12FFF1E:
        return None
    low = ((movw >> 4) & 0xF000) | (movw & 0xFFF)
    high = ((movt >> 4) & 0xF000) | (movt & 0xFFF)
    return (high << 16) | low


# A version string carries a digit, a dot and a digit; the file scan keeps
# only the printable runs around such a triple, which is every string the
# version and banner rules can match.
_VERSION_TRIPLE_RE = re.compile(rb"[0-9]\.[0-9]")
# Files above this size are scanned in their first part only; version
# banners sit in read-only data, which no linker puts past this point in
# any binary blint parses whole.
MAX_VERSION_SCAN_BYTES = 512 * 1024 * 1024


def version_strings(path: str | None) -> list[str]:
    """The printable strings in the file that carry a dotted number.

    The parser's strings bucket keeps only what its secret scan selects,
    which leaves out most library banners (``AWS-LC 5.18.0``, the bare
    ``1.0.22`` that ``sodium_version_string`` returns). This reads the
    file's own bytes and returns each NUL- or non-printable-bounded run of
    4 to 512 printable bytes around a digit-dot-digit, in file order,
    without duplicates. A file that cannot be read gives an empty list.
    """
    if not path:
        return []
    import mmap

    try:
        with open(path, "rb") as handle:
            try:
                data = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError:
                return []
            try:
                return _scan_version_strings(data, min(len(data), MAX_VERSION_SCAN_BYTES))
            finally:
                data.close()
    except OSError:
        return []


# What may stand before the matched part of a source path: a relative or
# absolute directory with no space, which text around a quoted path would have.
_SOURCE_DIRECTORY_RE = re.compile(rb"(?:[\w.+@~:\\/-]*[\\/])?")
# Line breaks and tabs separate entries of an embedded file list. A compiled-in
# path follows the NUL of the previous string or binary data.
_TEXT_SEPARATORS = frozenset(b"\t\n\r")


def library_source_paths(path: str | None) -> dict[str, list[str]]:
    """The source files of each library the file's bytes name, by library.

    Only records with ``source_paths`` are searched. A path counts when it is
    a whole C string: a URL, a sentence or a file list that contains one does
    not. The part from the library's directory on is listed, once and sorted.
    A file that cannot be read gives an empty dict.
    """
    rules = {
        record["name"]: record["source_paths"]
        for record in _library_records()
        if record["source_paths"]
    }
    if not path or not rules:
        return {}
    import mmap

    try:
        with open(path, "rb") as handle:
            try:
                data = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError:
                return {}
            try:
                limit = min(len(data), MAX_VERSION_SCAN_BYTES)
                return {
                    name: found
                    for name, rule in rules.items()
                    if (found := _scan_source_paths(data, limit, rule["re"]))
                }
            finally:
                data.close()
    except OSError:
        return {}


def _scan_source_paths(data, limit: int, pattern: re.Pattern) -> list[str]:
    found: set[str] = set()
    for hit in pattern.finditer(data, 0, limit):
        floor = max(0, hit.start() - MAX_PATTERN_STRING_LENGTH)
        start = hit.start()
        while start > floor and 0x20 <= data[start - 1] < 0x7F:
            start -= 1
        if start and (0x20 <= data[start - 1] < 0x7F or data[start - 1] in _TEXT_SEPARATORS):
            continue
        directory = bytes(data[start : hit.start()])
        if b"://" in directory or not _SOURCE_DIRECTORY_RE.fullmatch(directory):
            continue
        found.add(hit.group().decode("ascii"))
    return sorted(found)


def _scan_version_strings(data, limit: int) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    position = 0
    while position < limit:
        hit = _VERSION_TRIPLE_RE.search(data, position, limit)
        if not hit:
            break
        start = hit.start()
        while start > 0 and hit.start() - start < MAX_PATTERN_STRING_LENGTH and 0x20 <= data[start - 1] < 0x7F:
            start -= 1
        end = hit.end()
        while end < limit and end - hit.end() < MAX_PATTERN_STRING_LENGTH and 0x20 <= data[end] < 0x7F:
            end += 1
        position = max(end, hit.start() + 1)
        bounded = (start == 0 or not 0x20 <= data[start - 1] < 0x7F) and (
            end >= limit or not 0x20 <= data[end] < 0x7F
        )
        if not bounded or not 4 <= end - start <= MAX_PATTERN_STRING_LENGTH:
            continue
        value = bytes(data[start:end]).decode("ascii")
        if value not in seen:
            seen.add(value)
            found.append(value)
    return found


def _string_values(metadata: dict) -> list[str]:
    """Collect the string values the parser extracted.

    The strings bucket holds dicts with a "value" key on every format; plain
    strings are accepted so a hand-built metadata dict works the same way.
    """
    values = []
    for entry in metadata.get("strings") or []:
        value = entry.get("value") if isinstance(entry, dict) else entry
        if isinstance(value, str) and value:
            values.append(value)
    return values


def _symbol_names(metadata: dict) -> set[str]:
    """Collect every symbol-shaped name the parser recorded.

    The symbol tables cover the static and dynamic cases, the imports bucket
    covers PE import tables (whose names read dll::symbol), and the function
    list keeps the names disassembly or the symbol table produced.
    """
    from blint.lib.crypto_algorithms import is_code_symbol_entry, is_macho, normalized_symbol

    macho = is_macho(metadata)
    names: set[str] = set()
    for bucket in SYMBOL_BUCKETS:
        for entry in metadata.get(bucket) or []:
            if not is_code_symbol_entry(entry):
                continue
            name = entry.get("name") if isinstance(entry, dict) else entry
            if not isinstance(name, str) or not name:
                continue
            # A PE or Mach-O import names its library and the symbol
            # together, and Mach-O adds a leading underscore; the rules
            # read the name the source spelled.
            names.add(normalized_symbol(name, macho))
    for entry in metadata.get("exported_functions") or []:
        name = entry.get("name") if isinstance(entry, dict) else entry
        if isinstance(name, str) and name:
            names.add(normalized_symbol(name, macho))
    return names


def _defined_symbol_names(metadata: dict) -> set[str]:
    """The symbol names the binary defines itself, its imports left out.

    PE and Mach-O imports carry their library qualifier and the import
    flag, ELF undefined dynamic symbols the import flag; everything in the
    imports bucket is an import by definition.
    """
    from blint.lib.crypto_algorithms import is_code_symbol_entry, is_macho, normalized_symbol

    macho = is_macho(metadata)
    names: set[str] = set()
    for bucket in ("symtab_symbols", "dynamic_symbols", "functions"):
        for entry in metadata.get(bucket) or []:
            if not is_code_symbol_entry(entry):
                continue
            if not isinstance(entry, dict):
                if isinstance(entry, str) and entry:
                    names.add(normalized_symbol(entry, macho))
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name or entry.get("is_imported"):
                continue
            if "::" in name and normalized_symbol(name) != name:
                # A qualified name is an import from the named library.
                continue
            names.add(normalized_symbol(name, macho))
    for entry in metadata.get("exported_functions") or []:
        name = entry.get("name") if isinstance(entry, dict) else entry
        if isinstance(name, str) and name:
            names.add(normalized_symbol(name, macho))
    return names


def _dynamic_library_names(metadata: dict) -> list[tuple[str, str]]:
    """Collect the ELF shared-library names from the dynamic entries."""
    names = []
    for entry in metadata.get("dynamic_entries") or []:
        tag = entry.get("tag")
        name = entry.get("name")
        if tag in SONAME_TAGS and isinstance(name, str) and name:
            names.append((name, tag))
    return sorted(names)


def _strength(strong: bool) -> str:
    return "strong" if strong else "weak"


def _dedupe(evidence: list[dict]) -> list[dict]:
    """Drop evidence entries that repeat an earlier kind and detail."""
    seen: set[tuple[str, str]] = set()
    deduped = []
    for item in evidence:
        key = (item["kind"], item["detail"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def _format_purl(template: str, version: str | None) -> str:
    """Fill the version into the purl template, or drop the version part."""
    if version:
        return template.replace("{version}", version)
    return template.replace("@{version}", "")


@lru_cache(maxsize=1)
def _rust_crates() -> tuple[str, ...]:
    """The crate names of libraries.yml's rust_crates list."""
    path = CRYPTO_DATA_DIR / "libraries.yml"
    try:
        with path.open("r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError):
        return ()
    return tuple(str(name) for name in raw.get("rust_crates") or [])


# A cargo registry directory: the crate name, a dash and its semver.
_CRATE_DIR_RE = re.compile(r"^(?P<crate>[A-Za-z0-9_][A-Za-z0-9_.+-]*?)-(?P<version>[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)/src/")
# ring 0.17 prefixes its C and assembly symbols with ring_core_<version>_
# (ring's build.rs), with one more underscore before the name.
_RING_PREFIX_RE = re.compile(r"^_?ring_core_(?P<major>[0-9]+)_(?P<minor>[0-9]+)_(?P<patch>[0-9]+)_")
MAX_CRATE_EVIDENCE = 3


def identify_rust_crates(crate_paths: list[tuple[str, int]], symbol_names: list[str]) -> list[dict]:
    """The crypto crates of a Rust binary, with their versions.

    Three kinds of evidence name a crate. The cargo registry path of a
    panic location (``ring-0.17.14/src/aead/aes_gcm.rs``) names the crate
    and its version, and rustc writes it only for code the binary links.
    ring's ``ring_core_0_17_14_`` symbol prefix names ring and its
    version. A defined symbol in the crate's namespace after demangling
    (``aes_gcm::...``) names the crate without a version. Each crate in
    libraries.yml's rust_crates list is reported once, under its crate
    name with a ``pkg:cargo`` purl; two different versions of one crate
    leave the version unset with a note.
    """
    known = {name: name for name in _rust_crates()}
    namespaces = {name.replace("-", "_"): name for name in known}
    found: dict[str, dict[str, Any]] = {}

    def slot(crate: str) -> dict[str, Any]:
        return found.setdefault(crate, {"versions": [], "evidence": []})

    for path, offset in crate_paths:
        match = _CRATE_DIR_RE.match(path)
        if not match or match["crate"] not in known:
            continue
        entry = slot(match["crate"])
        if match["version"] not in entry["versions"]:
            entry["versions"].append(match["version"])
        if sum(1 for item in entry["evidence"] if item["kind"] == "crate-path") < MAX_CRATE_EVIDENCE:
            entry["evidence"].append(
                {
                    "kind": "crate-path",
                    "strength": "strong",
                    "detail": f"panic location path '{path}' at file offset {offset} names the crate and its version",
                    "source": "strings",
                }
            )
    ring_versions: dict[str, str] = {}
    namespace_hits: dict[str, str] = {}
    for name in symbol_names:
        ring = _RING_PREFIX_RE.match(name)
        if ring and "ring" in known:
            version = f"{ring['major']}.{ring['minor']}.{ring['patch']}"
            ring_versions.setdefault(version, name)
            continue
        if "::" in name:
            head = name.lstrip("<&").split("::", 1)[0]
            crate = namespaces.get(head)
            if crate and crate not in namespace_hits:
                namespace_hits[crate] = name
    for version, name in sorted(ring_versions.items()):
        entry = slot("ring")
        if version not in entry["versions"]:
            entry["versions"].append(version)
        entry["evidence"].append(
            {
                "kind": "symbol-prefix",
                "strength": "strong",
                "detail": f"symbol '{name}' carries ring's ring_core_ prefix for version {version}",
                "source": "symbols",
            }
        )
    for crate, name in sorted(namespace_hits.items()):
        slot(crate)["evidence"].append(
            {
                "kind": "crate-namespace",
                "strength": "strong",
                "detail": f"symbol '{name[:160]}' is in the crate's namespace",
                "source": "symbols",
            }
        )
    records = []
    for crate in sorted(found):
        entry = found[crate]
        versions = entry["versions"]
        version = versions[0] if len(versions) == 1 else None
        record: dict[str, Any] = {
            "name": crate,
            "version": version,
            "purl": f"pkg:cargo/{crate}@{version}" if version else f"pkg:cargo/{crate}",
            "evidence": entry["evidence"],
            "fips": None,
        }
        if len(versions) > 1:
            record["note"] = f"versions {', '.join(sorted(versions))} of the crate are present; the version is left unset"
        records.append(record)
    return records


def rust_crate_of(name: str) -> str | None:
    """The crypto crate one Rust rule match names, or None.

    A panic location path names its crate directory
    (``ring-0.17.14/src/...``), a ring symbol its ``ring_core_`` prefix,
    and a demangled path its first namespace segment (``aes_gcm::...``
    is the aes-gcm crate). Only the crates of libraries.yml's
    rust_crates list count.
    """
    if not isinstance(name, str) or not name:
        return None
    known = set(_rust_crates())
    tail = name.rsplit("/registry/src/", 1)[-1]
    for segment in tail.split("/"):
        match = re.match(r"^(?P<crate>[A-Za-z0-9_][A-Za-z0-9_.+-]*?)-[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?$", segment)
        if match and match["crate"] in known:
            return match["crate"]
    if _RING_PREFIX_RE.match(name.lstrip("_")) or _RING_PREFIX_RE.match(name):
        return "ring" if "ring" in known else None
    if "::" in name:
        head = name.lstrip("<&").split("::", 1)[0]
        crate = head.replace("_", "-")
        if crate in known:
            return crate
    return None

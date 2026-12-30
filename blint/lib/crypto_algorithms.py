"""The algorithms a binary's symbols, imports and strings name.

Every rule in ``blint/data/crypto/symbol_algorithms.yml`` is a regular
expression over a symbol, import, Go package path or string, and a match
names the algorithm the compiled code implements, with the citation of
the header or manual the naming comes from. The evidence a match gives
is the strongest kind blint records: the compiled function names carry
the algorithm the source named, and they survive stripping in most real
binaries.

An ``algorithm:`` rule names the algorithm outright, and named capture
groups fill the parameter set, key length or mode of the identity. A
``family:`` rule records only that the binary uses a cryptography
interface without naming what runs (``BCryptOpenAlgorithmProvider`` says
CNG is in use, not what CNG is asked for), so family records stay out of
the CBOM and live in the crypto block under ``uses``.

The registry (``algorithm_registry.json``) decides the identity: the
filled algorithm string maps onto a registry family, its variant OID and
the security levels the registry carries, so a finding and a CBOM asset
always agree on the name.
"""

from __future__ import annotations

import contextlib
import json
import re
import warnings
import zipfile
from functools import cache, lru_cache
from pathlib import Path
from typing import Any

import yaml

from blint.lib.utils import decode_lief_name

CRYPTO_DATA_DIR = Path(__file__).parent.parent / "data" / "crypto"
# 2048 keeps the deeply-generic Rust and C++ demangled names in the
# rule scan without opening the regex engine to unbounded inputs.
MAX_PATTERN_STRING_LENGTH = 2048

SYMBOL_BUCKETS = ("symtab_symbols", "dynamic_symbols", "imports", "functions")

# The prefix the identity string carries decides the registry family, for
# the strings whose family is not the literal head of the name ("SHA-256"
# belongs to the SHA-2 family, "DES-EDE3-CBC" to 3DES). A name the
# registry's own variant tables list ("RSA" is a RSASSA-PKCS1 variant,
# "SM4-GCM" an SM4 one) is matched exactly first, so only the shaped
# names fall through to prefixes. The most specific prefix comes first.
_FAMILY_BY_PREFIX: tuple[tuple[str, str], ...] = (
    ("SHA3-", "SHA-3"),
    ("SHAKE", "SHA-3"),
    ("SHA-1", "SHA-1"),
    ("SHA-", "SHA-2"),
    ("DES-EDE3", "3DES"),
    ("DES-", "DES"),
    ("AES-", "AES"),
    ("AES", "AES"),
    ("ML-KEM", "ML-KEM"),
    ("ML-DSA", "ML-DSA"),
    ("SLH-DSA", "SLH-DSA"),
    ("HashSLH-DSA", "SLH-DSA"),
    ("FN-DSA", "FN-DSA"),
    # The round-3 submissions keep families of their own: Kyber is not
    # FIPS 203 ML-KEM and Falcon is not the draft FIPS 206 FN-DSA.
    ("Kyber", "Kyber"),
    ("Falcon", "Falcon"),
    ("HQC-", "HQC"),
    ("ChaCha20-Poly1305", "ChaCha20-Poly1305"),
    ("ChaCha20", "ChaCha20"),
    ("Ed25519", "EdDSA"),
    ("Ed448", "EdDSA"),
    ("Streebog", "Streebog"),
    ("Kuznyechik", "Kuznyechik"),
    ("Magma", "Magma"),
    ("Camellia", "Camellia"),
    ("ARIA", "ARIA"),
    ("SM4", "SM4"),
    ("SM3", "SM3"),
    ("SM2", "SM2"),
    ("Blowfish", "Blowfish"),
    ("Salsa20", "Salsa20"),
    ("Poly1305", "Poly1305"),
    ("X25519", "X25519"),
    ("X448", "X448"),
    ("ECDSA", "ECDSA"),
    ("ECDH", "ECDH"),
    ("EC", "ECDSA"),
    ("RSA-PSS", "RSASSA-PSS"),
    ("RSA-OAEP", "RSAES-PKCS1"),
    ("RSA", "RSASSA-PKCS1"),
    ("DSA", "DSA"),
    ("MD5", "MD5"),
    ("RC4", "RC4"),
)


# The block-cipher modes a variant name can end in.
_MODES = frozenset({"ECB", "CBC", "OFB", "CFB", "CFB1", "CFB8", "CTR", "GCM", "CCM", "XTS", "WRAP", "OCB"})


@lru_cache(maxsize=1)
def _variant_index() -> dict[str, str]:
    """The registry's concrete variant names, each mapped to its family.

    Placeholder keys (``RSA-{keyLength}`` and the like) stay out: only a
    name the registry lists as-is names its family outright.
    """
    index: dict[str, str] = {}
    for family, entry in (_load_registry().get("families", {})).items():
        for variant in (entry.get("variants") or entry.get("variant_oids") or {}):
            if "{" not in variant:
                index.setdefault(variant, family)
    return index


@lru_cache(maxsize=1)
def _load_rules() -> tuple[dict[str, Any], ...]:
    """The compiled rules of symbol_algorithms.yml, in file order."""
    document = yaml.safe_load((CRYPTO_DATA_DIR / "symbol_algorithms.yml").read_text())
    compiled: list[dict[str, Any]] = []
    for family_record in document.get("rules") or []:
        citation = family_record.get("citation", "")
        libraries = family_record.get("libraries") or []
        for rule in family_record.get("patterns") or []:
            pattern = rule.get("pattern")
            if not pattern:
                continue
            compiled.append(
                {
                    "regex": re.compile(pattern),
                    "algorithm": rule.get("algorithm"),
                    "family": rule.get("family"),
                    "libraries": libraries,
                    "citation": citation,
                }
            )
    return tuple(compiled)


@lru_cache(maxsize=1)
def _load_registry() -> dict[str, Any]:
    return json.loads((CRYPTO_DATA_DIR / "algorithm_registry.json").read_text())


@cache
def _identity_of(algorithm: str, groups: tuple[tuple[str, str | None], ...]) -> dict[str, Any]:
    """The registry identity one filled algorithm string names.

    Returns the family, the variant name, the parameter set, the mode and
    the variant OID, with a note when the registry carries no family for
    the string. ``groups`` are the rule's named capture groups (sorted for
    hashability), whose ``keyLength``, ``digestLength``, ``mode`` and
    ``parameterSet`` values fill the identity fields.
    """
    group_map = dict(groups)
    # The rules name the parameter set by what it is in each family: a
    # key length, a digest length or a named parameter set all fill the
    # same identity field, which the security-level tables key on.
    parameter_set = (
        group_map.get("parameterSet")
        or group_map.get("keyLength")
        or group_map.get("digestLength")
    )
    raw_mode = group_map.get("mode")
    # The symbol names print the mode lowercase; the registry carries the
    # upper-case names, so the identity normalizes the case without
    # changing the name itself.
    if raw_mode:
        algorithm = algorithm.replace(raw_mode, raw_mode.upper())
    mode = (raw_mode or "").upper() or None
    if mode == "CFB128":
        # OpenSSL's cfb128 ciphers are the full-block CFB the CSOR OIDs
        # name (EVP_aes_128_cfb is EVP_aes_128_cfb128).
        algorithm = algorithm[: -len("CFB128")] + "CFB"
        mode = "CFB"
    if mode is None:
        # A rule that spells the mode in its template (nettle's
        # AES-{keyLength}-GCM) still states it.
        tail = algorithm.rpartition("-")[2]
        if algorithm.count("-") >= 1 and tail in _MODES:
            mode = tail

    family_name = _variant_index().get(algorithm)
    if family_name is None:
        for prefix, family in _FAMILY_BY_PREFIX:
            if algorithm == prefix or algorithm.startswith(prefix):
                family_name = family
                break
    registry = _load_registry()
    families = registry.get("families", {})
    record: dict[str, Any] = {
        "algorithm": family_name,
        "variant": algorithm,
        "parameter_set": parameter_set,
        "mode": mode,
        "oid": None,
        "note": None,
    }
    if family_name is None or family_name not in families:
        record["note"] = f"the registry carries no family for {algorithm}"
        return record
    identities = registry.get("cdxgen_identities", {})
    candidates = [algorithm]
    if parameter_set and mode:
        candidates.append(f"{family_name}-{parameter_set}-{mode}")
    elif mode:
        candidates.append(f"{family_name}-{mode}")
    elif parameter_set:
        candidates.append(f"{family_name}-{parameter_set}")
    for candidate in candidates:
        if candidate in identities:
            record["variant"] = candidate
            record["oid"] = identities[candidate].get("oid")
            record["cdxgen"] = identities[candidate]
            return record
    entry = families[family_name]
    variants = entry.get("variants") or entry.get("variant_oids") or {}
    for candidate in candidates:
        # A key length alone never stands in for a key length and a mode:
        # ARIA-128-GCM and ARIA-128-CBC are two assets, not one ARIA-128.
        if candidate in variants:
            record["variant"] = candidate
            record["oid"] = variants[candidate]
            break
    return record


def _match_rules(name: str) -> list[dict[str, Any]]:
    """Every rule one name matches, with the identity it fills."""
    if not name or len(name) > MAX_PATTERN_STRING_LENGTH:
        return []
    matches = []
    for rule in _load_rules():
        found = rule["regex"].search(name)
        if not found:
            continue
        groups = tuple(sorted(found.groupdict().items()))
        if rule.get("algorithm"):
            template = rule["algorithm"]
            for group_name, value in groups:
                template = template.replace("{" + group_name + "}", value or "")
            record = {
                "name": name,
                "identity": _identity_of(template, groups),
                "libraries": rule["libraries"],
                "citation": rule["citation"],
            }
        else:
            record = {
                "name": name,
                "use": rule.get("family"),
                "libraries": rule["libraries"],
                "citation": rule["citation"],
            }
        matches.append(record)
    return matches


# A symbol the parser qualifies with the library that provides it: a PE
# import reads ``dll::symbol`` and a Mach-O import reads
# ``/usr/lib/libcrypto.46.dylib::_EVP_aes_128_cbc``. Only a qualifier that
# names a file is split off, so a demangled C++ or Rust path
# (``Botan::AES_128``, ``ring::aead``) keeps its own separators.
_LIBRARY_QUALIFIER_RE = re.compile(
    r"^(?:[^:]*/[^:]*|[^:/]+\.(?:dll|DLL|Dll|exe|EXE|sys|drv|ocx|cpl|so(?:\.[0-9]+)*|dylib|tbd))::(?P<symbol>.+)$"
)


def normalized_symbol(name: str, macho: bool = False) -> str:
    """The symbol name the rules read, as the source spelled it.

    The library qualifier the parser adds is dropped, and on Mach-O the
    one leading underscore the C compiler adds to every external name is
    dropped too (``_EVP_aes_256_gcm`` is ``EVP_aes_256_gcm`` in the
    source), so one rule matches the same function on every format.
    """
    if not name:
        return name
    if "::" in name:
        found = _LIBRARY_QUALIFIER_RE.match(name)
        if found:
            name = found.group("symbol")
    if macho and name.startswith("_") and len(name) > 1:
        name = name[1:]
    return name


def _address_value(address: Any) -> int | None:
    """The integer value of an address the metadata prints, or None."""
    if address is None or address == "":
        return None
    if isinstance(address, int):
        return address
    text = str(address).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def is_macho(metadata: dict) -> bool:
    """Whether the metadata describes a Mach-O image."""
    return metadata.get("binary_type") == "MachO" or bool(metadata.get("macho_filetype"))


_NON_SYMBOL_TYPES = frozenset({"FILE", "SECTION"})


def is_code_symbol_entry(item) -> bool:
    """Whether a symbol-table entry names code or data, not a file or section.

    ELF ``STT_FILE`` entries carry the source file name (``sha256.c``)
    and stripped Go binaries list their pclntab file table the same way
    (``crypto/internal/fips140/mlkem/mlkem768.go``); neither is a symbol
    the binary defines, so the symbol rules must not read them.
    """
    return not (isinstance(item, dict) and str(item.get("type") or "").upper() in _NON_SYMBOL_TYPES)


def _bucket_entries(metadata: dict, bucket: str, image_base: int = 0) -> list[tuple[str, str | None]]:
    """The (name, address) pairs of one metadata symbol bucket.

    The symbol tables keep the address under ``value`` (the ELF/PE term)
    and the function list under ``address``; both name the virtual
    address the CBOM occurrence maps to a file offset. Names come back
    normalised (:func:`normalized_symbol`).
    """
    macho = is_macho(metadata)
    entries = []
    for item in metadata.get(bucket) or []:
        if not is_code_symbol_entry(item):
            continue
        if isinstance(item, dict):
            name = item.get("name")
            address = item.get("address", item.get("value"))
            export_info = item.get("export_info")
            if _address_value(address) == 0 and isinstance(export_info, dict):
                # A Mach-O symbol read from the export trie carries no
                # symbol-table value; the trie records the offset from the
                # image base instead.
                offset = _address_value(export_info.get("address"))
                if offset:
                    address = hex(image_base + offset)
            if isinstance(name, str) and name:
                entries.append((normalized_symbol(name, macho), str(address) if address else None))
        elif isinstance(item, str) and item:
            entries.append((normalized_symbol(item, macho), None))
    return entries


def _rule_names(name: str) -> list[str]:
    """The names one symbol is matched against, raw first.

    A Rust v0 or legacy-mangled symbol carries the crate path only after
    demangling, so the demangled form is a second candidate when the raw
    name matches nothing. Names that start like no Rust mangling skip
    the demangler, which keeps the pass cheap on large symbol tables.
    """
    if not name or not name.startswith(("__R", "_R", "__ZN", "_ZN")):
        return [name]
    with contextlib.suppress(Exception):
        from blint.lib.utils import demangle_symbolic_name

        demangled = demangle_symbolic_name(name, name_only=True)
        if demangled and demangled != name:
            return [name, demangled]
    return [name]


# A crate source path as rustc writes it for a panic location: the crate
# directory carries the crate name and its version, then src/ and the
# module file. The scan looks for the "/src/" separator first and reads the
# bounded window around it, so a large file costs one bytes.find pass.
_CRATE_PATH_RE = re.compile(
    rb"(?:^|(?<=[^A-Za-z0-9_.+-]))([A-Za-z0-9_][A-Za-z0-9_.+-]{0,80}-[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?/src/[A-Za-z0-9_./-]{1,200}?\.rs)"
)
_CRATE_PATH_WINDOW = 320
MAX_CRATE_PATHS = 4096
MAX_CRATE_SCAN_BYTES = 512 * 1024 * 1024


def crate_source_paths(path: str | None) -> list[tuple[str, int]]:
    """The Rust crate source paths in the file's bytes, with their offsets.

    rustc keeps the file name of every panic location (``core::panic::
    Location``) as a string, so a stripped Rust binary still names the
    crate modules whose code it links:
    ``ring-0.17.14/src/aead/aes_gcm.rs``. Each distinct path is returned
    once, the part from the crate directory on, with the file offset
    where that part starts. A file that cannot be read gives an empty list.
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
                return _scan_crate_paths(data, min(len(data), MAX_CRATE_SCAN_BYTES))
            finally:
                data.close()
    except OSError:
        return []


def _scan_crate_paths(data, limit: int) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    seen: set[str] = set()
    position = 0
    while len(found) < MAX_CRATE_PATHS:
        hit = data.find(b"/src/", position, limit)
        if hit < 0:
            break
        position = hit + 5
        start = max(0, hit - 120)
        window = bytes(data[start : min(limit, hit + _CRATE_PATH_WINDOW)])
        for match in _CRATE_PATH_RE.finditer(window):
            if match.start(1) <= hit - start < match.end(1):
                value = match.group(1).decode("ascii")
                if value not in seen:
                    seen.add(value)
                    found.append((value, start + match.start(1)))
                break
    return found


def identify_algorithms(
    metadata: dict, image_base: int = 0, crate_paths: list[tuple[str, int]] | None = None
) -> list[dict[str, Any]]:
    """Every algorithm observation the symbol tables and strings give.

    One record per (name, rule) pair, each carrying the registry
    identity, the evidence kind (``symbol`` for the symbol and function
    tables, ``import`` for import entries, ``string`` for string
    matches), the rule's libraries and its citation. A Rust-mangled
    symbol is matched again through its demangled crate path, and the
    record names the demangled form the rule read. The ``uses`` records
    (interface use without an algorithm) are returned separately by
    :func:`identify_uses`.
    """
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for bucket in SYMBOL_BUCKETS:
        kind = "import" if bucket == "imports" else "symbol"
        for name, address in _bucket_entries(metadata, bucket, image_base):
            for candidate in _rule_names(name):
                matched = False
                for match in _match_rules(candidate):
                    if "identity" not in match:
                        continue
                    marker = (match["name"], match["identity"]["variant"])
                    if marker in seen:
                        continue
                    seen.add(marker)
                    records.append({**match, "evidence": kind, "address": address})
                    matched = True
                if matched:
                    break
    for entry in metadata.get("exported_functions") or []:
        name = entry.get("name") if isinstance(entry, dict) else entry
        if not isinstance(name, str):
            continue
        name = normalized_symbol(name, is_macho(metadata))
        for candidate in _rule_names(name):
            matched = False
            for match in _match_rules(candidate):
                if "identity" not in match:
                    continue
                marker = (match["name"], match["identity"]["variant"])
                if marker in seen:
                    continue
                seen.add(marker)
                records.append({**match, "evidence": "symbol", "address": entry.get("address")})
                matched = True
            if matched:
                break
    for entry in metadata.get("strings") or []:
        # The strings bucket holds dicts with a "value" key on every
        # native format; plain strings are accepted so a hand-built
        # metadata dict works the same way.
        value = entry.get("value") if isinstance(entry, dict) else entry
        # The string rules match crate paths, which all carry a slash;
        # skipping the rest keeps the scan cheap on large binaries.
        if not isinstance(value, str) or "/" not in value:
            continue
        for match in _match_rules(value):
            if "identity" not in match:
                continue
            marker = (match["name"], match["identity"]["variant"])
            if marker in seen:
                continue
            seen.add(marker)
            records.append({**match, "evidence": "string", "address": None})
    for value, offset in crate_paths or []:
        # A crate path read from the file bytes: the record carries the
        # file offset of the string itself, which is where a reader finds
        # the evidence; it has no virtual address of its own.
        for match in _match_rules(value):
            if "identity" not in match:
                continue
            marker = (match["name"], match["identity"]["variant"])
            if marker in seen:
                continue
            seen.add(marker)
            records.append({**match, "evidence": "string", "address": None, "offset": offset})
    return records


def identify_uses(metadata: dict, image_base: int = 0) -> list[dict[str, Any]]:
    """The cryptography interface uses the rules record without a name.

    The export table counts as a symbol table here as it does for the
    algorithms: a stripped PE library names its interface only there.
    """
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for bucket in (*SYMBOL_BUCKETS, "exported_functions"):
        kind = "import" if bucket == "imports" else "symbol"
        for name, address in _bucket_entries(metadata, bucket, image_base):
            for match in _match_rules(name):
                if "use" not in match:
                    continue
                marker = (match["name"], match["use"])
                if marker in seen:
                    continue
                seen.add(marker)
                records.append({**match, "evidence": kind, "address": address})
    return records


def _go_functions(parsed_obj: Any, metadata: dict | None) -> dict[int, str]:
    """A Go binary's pclntab functions, address to name, or an empty map."""
    from blint.lib.languages import anchor_addresses, read_go_pclntab

    if parsed_obj is None:
        return {}
    try:
        return read_go_pclntab(parsed_obj, anchors=anchor_addresses(metadata or {}, parsed_obj))
    except Exception:
        return {}


def _go_package(name: str) -> str:
    """The import path of a Go function name.

    The path ends at the first dot after its last slash; a method
    receiver or a generic instantiation (``crypto/ecdsa.signFIPS[go.shape.
    *crypto/internal/fips140/nistec.P521Point]``) comes after that and may
    carry slashes of its own.
    """
    head = re.split(r"[\[(]", name, maxsplit=1)[0]
    dot = head.find(".", head.rfind("/") + 1)
    return head[:dot] if dot >= 0 else head


def go_crypto_packages(
    parsed_obj: Any, metadata: dict | None = None, functions: dict[int, str] | None = None
) -> list[dict[str, Any]]:
    """The crypto package paths a Go binary's pclntab names.

    The Go rules match the function names the pclntab keeps (a stripped
    Go binary names every function it was built from), so the observation
    carries the package path as the name and the pclntab evidence kind.
    The table is read by the same reader the language attribution uses,
    with the function starts the binary names as anchors for the entry
    base, so the address is the function's virtual address.
    """
    if functions is None:
        functions = _go_functions(parsed_obj, metadata)
    records = []
    seen: set[str] = set()
    for address, name in sorted(functions.items()):
        for match in _match_rules(name):
            if "identity" not in match:
                continue
            # One record per package and identity: the first function of
            # crypto/rsa states RSA as well as the hundredth does.
            marker = (_go_package(name), match["identity"]["variant"])
            if marker in seen:
                continue
            seen.add(marker)
            records.append({**match, "evidence": "go-path", "address": address})
    return records


def _relocatable_kind(parsed_obj: Any) -> str | None:
    """``elf``, ``macho`` or ``coff`` for a relocatable object, else None."""
    import lief

    if isinstance(parsed_obj, lief.COFF.Binary):
        return "coff"
    if not isinstance(parsed_obj, (lief.ELF.Binary, lief.MachO.Binary)):
        return None
    with contextlib.suppress(AttributeError, TypeError, ValueError), warnings.catch_warnings():
        # lief warns when a damaged header holds a file type its enum
        # lacks; such a file is not a relocatable object either way.
        warnings.simplefilter("ignore", RuntimeWarning)
        file_type = str(parsed_obj.header.file_type).rsplit(".", 1)[-1]
        if isinstance(parsed_obj, lief.ELF.Binary) and file_type == "REL":
            return "elf"
        if isinstance(parsed_obj, lief.MachO.Binary) and file_type == "OBJECT":
            return "macho"
    return None


def _coff_symbol_metadata(parsed_obj: Any, metadata: dict) -> dict:
    """The metadata the symbol rules read, with a COFF object's symbols.

    The rules read the raw names of the external symbols, while the COFF
    reader lists demangled and normalised names, static symbols included. A
    copy of the metadata therefore carries the raw defined symbols as its
    symbol table and the undefined ones as its imports, in place of the
    lists the reader built, so no symbol is seen twice. The copy names no
    architecture, because version functions are not decoded in a COFF
    object. The exported metadata is left as the parser wrote it.
    """
    defined: list[dict] = []
    undefined: list[dict] = []
    # The COFF reader bounds the names it lists. LIEF does not.
    listed = metadata.get("binary_type") == "COFF"
    for entry in (metadata.get("symtab_symbols") or []) if listed else []:
        name = entry.get("raw_name") or entry["name"]
        if entry["storage_class"] != "EXTERNAL" or name.startswith((".", "@", "$")):
            continue
        if entry["is_imported"]:
            undefined.append({"name": name})
        elif entry["id"] not in ("UNDEFINED", "ABSOLUTE", "DEBUG"):
            defined.append({"name": name, "value": entry["value"]})
    for symbol in [] if listed else getattr(parsed_obj, "symbols", None) or []:
        with contextlib.suppress(AttributeError, TypeError, ValueError):
            name = symbol.name
            if not name or name.startswith((".", "@", "$")) or symbol.is_file_record:
                continue
            if not symbol.is_external:
                continue
            if int(symbol.section_idx) > 0:
                defined.append({"name": name, "value": int(symbol.value)})
            elif symbol.is_undefined:
                undefined.append({"name": name})
    return {
        **metadata,
        "symtab_symbols": defined,
        "imports": undefined,
        "functions": [],
        "llvm_target_tuple": "",
    }


class _AddressMap:
    """Virtual addresses to file byte offsets and section names.

    The file-backed ranges come from the loadable segments (ELF program
    headers, Mach-O segments, PE sections), so an image with no section
    headers still maps, and a range covers only the bytes the file holds:
    an address in ``.bss`` or past a PE section's raw data has no file
    offset. A Mach-O slice of a universal file adds the slice's offset in
    the fat file. PE addresses arrive both as virtual addresses (the Go
    pclntab) and as RVAs (the export table); an address below the image
    base is read as an RVA.

    A relocatable object (an ELF ``ET_REL`` file, a Mach-O ``MH_OBJECT``
    or a COFF ``.obj``, the members of a static archive) has no image:
    an ELF or COFF symbol value is an offset into the symbol's own
    section, and every section of an ELF object starts at address 0. The
    ``symbols`` map then gives each defined symbol its file offset (the
    section's file offset plus the symbol value) and its section name,
    and :meth:`locate_symbol` reads it by name.
    """

    def __init__(self, parsed_obj: Any):
        self.ranges: list[tuple[int, int, int]] = []
        self.names: list[tuple[int, int, str]] = []
        self.image_base = 0
        self.is_pe = False
        self.symbols: dict[str, tuple[int, str | None]] = {}
        self.relocatable = False
        self.macho = False
        if parsed_obj is None:
            return
        kind = _relocatable_kind(parsed_obj)
        self.relocatable = kind is not None
        self.macho = kind == "macho" or type(parsed_obj).__module__.endswith("MachO")
        if kind == "coff":
            self._coff_symbols(parsed_obj)
            return
        with contextlib.suppress(AttributeError, TypeError, ValueError):
            self.image_base = int(parsed_obj.optional_header.imagebase)
            self.is_pe = True
        if self.is_pe:
            self._pe(parsed_obj)
        else:
            self._segments(parsed_obj)
        self.ranges.sort()
        self.names.sort()
        if kind == "elf":
            self._elf_symbols(parsed_obj)
        elif kind == "macho":
            self._macho_symbols(parsed_obj)

    def _add_symbol(self, name: Any, offset: int | None, section: str | None) -> None:
        if not isinstance(name, str) or not name or offset is None:
            return
        normalized = normalized_symbol(name, self.macho)
        for key in {name, normalized, *_rule_names(normalized)}:
            self.symbols.setdefault(key, (offset, section))

    def _elf_symbols(self, parsed_obj: Any) -> None:
        for symbol in getattr(parsed_obj, "symtab_symbols", None) or []:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if str(symbol.type).rsplit(".", 1)[-1] not in ("FUNC", "OBJECT", "NOTYPE"):
                    continue
                section = symbol.section
                if section is None or str(section.type).endswith("NOBITS"):
                    continue
                value = int(symbol.value)
                if value >= int(section.size):
                    continue
                self._add_symbol(symbol.name, int(section.file_offset) + value, section.name)

    def _macho_symbols(self, parsed_obj: Any) -> None:
        # An MH_OBJECT keeps one unnamed segment that maps every section,
        # and its symbol values are addresses in that layout, so the
        # segment ranges place them.
        for symbol in getattr(parsed_obj, "symbols", None) or []:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                if not str(symbol.type).endswith("SECTION"):
                    continue
                offset, section = self.locate(int(symbol.value))
                self._add_symbol(symbol.name, offset, section)

    def _coff_symbols(self, parsed_obj: Any) -> None:
        for symbol in getattr(parsed_obj, "symbols", None) or []:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                section = symbol.section
                if section is None or int(symbol.section_idx) <= 0:
                    continue
                value = int(symbol.value)
                if not int(section.pointerto_raw_data) or value >= int(section.sizeof_raw_data):
                    continue
                self._add_symbol(
                    decode_lief_name(symbol.name),
                    int(section.pointerto_raw_data) + value,
                    decode_lief_name(section.name),
                )

    def locate_symbol(self, name: Any) -> tuple[int | None, str | None]:
        """The (file offset, section name) of one symbol of a relocatable object."""
        if not isinstance(name, str):
            return None, None
        return self.symbols.get(name, (None, None))

    def _pe(self, parsed_obj: Any) -> None:
        for section in getattr(parsed_obj, "sections", None) or []:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                start = self.image_base + int(section.virtual_address)
                raw_size = int(section.sizeof_raw_data)
                virtual_size = int(section.virtual_size) or raw_size
                name = decode_lief_name(getattr(section, "name", "")) or ""
                self.names.append((start, start + max(raw_size, virtual_size), name))
                backed = min(raw_size, virtual_size)
                if backed > 0:
                    self.ranges.append((start, start + backed, int(section.pointerto_raw_data)))

    def _segments(self, parsed_obj: Any) -> None:
        fat_offset = 0
        with contextlib.suppress(AttributeError, TypeError, ValueError):
            fat_offset = int(getattr(parsed_obj, "fat_offset", 0) or 0)
        for segment in getattr(parsed_obj, "segments", None) or []:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                segment_type = str(getattr(segment, "type", ""))
                if segment_type and "LOAD" not in segment_type and hasattr(segment, "physical_size"):
                    # ELF: only PT_LOAD maps file bytes into the image.
                    continue
                start = int(segment.virtual_address)
                if hasattr(segment, "physical_size"):
                    size = int(segment.physical_size)
                else:
                    size = int(segment.file_size)
                if size > 0:
                    self.ranges.append((start, start + size, fat_offset + int(segment.file_offset)))
        for section in getattr(parsed_obj, "sections", None) or []:
            with contextlib.suppress(AttributeError, TypeError, ValueError):
                start = int(section.virtual_address)
                size = int(section.size)
                # An ELF section at address 0 is not loaded (.comment, the
                # debug sections), but a Mach-O object lays its sections
                # out from address 0, so the first one starts there.
                if (start or self.macho) and size > 0:
                    self.names.append((start, start + size, getattr(section, "name", "") or ""))

    def locate(self, address: int) -> tuple[int | None, str | None]:
        """The (file offset, section name) of one virtual address."""
        if self.is_pe and address < self.image_base:
            address += self.image_base
        offset = None
        for start, end, base in self.ranges:
            if start <= address < end:
                offset = base + (address - start)
                break
        name = None
        for start, end, section_name in self.names:
            if start <= address < end:
                name = section_name
                break
        return offset, name


def _apk_signatures(exe_path: str) -> dict[str, Any] | None:
    """The signature schemes of an Android package, read defensively.

    An APK is a zip: the v1 (JAR) scheme shows in the entry names of
    ``META-INF``, the v2, v3 and v3.1 schemes in the APK Signing Block
    before the central directory, and the v4 scheme in the ``.idsig``
    file beside the package. Anything that does not parse records its
    state (``absent`` or ``malformed``) rather than raising, and a file
    that is not a package names nothing.
    """
    from blint.lib.apk_signature import parse_idsig, parse_signing_block, parse_v1_signatures

    path = Path(exe_path)
    if not path.is_file() or path.suffix.lower() != ".apk":
        return None
    data = path.read_bytes()
    signatures: dict[str, Any] = {"signing_block": parse_signing_block(data)}
    with contextlib.suppress(Exception), zipfile.ZipFile(path) as archive:
        signatures["v1"] = parse_v1_signatures(archive.namelist())
    # apksigner writes the v4 file beside the package, appended to the
    # whole name (``app.apk.idsig``); a bare stem swap covers the tools
    # that write ``app.idsig``.
    idsig = next(
        (
            candidate
            for candidate in (path.with_name(path.name + ".idsig"), path.with_suffix(".idsig"))
            if candidate.is_file()
        ),
        None,
    )
    if idsig is not None:
        signatures["v4"] = parse_idsig(idsig.read_bytes())
    return signatures


def _native_signatures(parsed_obj: Any, exe_path: str) -> dict[str, Any]:
    """The signatures the binary itself carries, by format.

    PE: the Authenticode signatures, nested ones included, with each
    signer's digest and public-key algorithms and each certificate's
    signature algorithm with key size or curve. Mach-O: the
    CodeDirectory hash types of every slice and the CMS signer.
    .NET: the strong-name public key. MSIX and kernel modules: the
    signature blobs their formats append, read through the shared DER
    walker. Every reader is bounded and records its state; a format the
    binary does not carry names nothing.
    """
    from blint.lib import crypto_signatures
    from blint.lib.kernel_signature import parse_kernel_module_signature

    path = Path(exe_path)
    result: dict[str, Any] = {}
    try:
        if hasattr(parsed_obj, "code_signature"):
            # Every slice of a universal file carries its own signature, so
            # the whole file is read rather than the slice the parse kept.
            source = parsed_obj
            with contextlib.suppress(Exception):
                import lief

                fat = lief.MachO.parse(str(path))
                if fat is not None and not isinstance(fat, lief.lief_errors) and len(fat) > 1:
                    source = fat
            result["macho"] = crypto_signatures.macho_hash_types(source)
        elif hasattr(parsed_obj, "signatures"):
            result["authenticode"] = crypto_signatures.authenticode_algorithms(parsed_obj)
            with contextlib.suppress(OSError):
                result["dotnet_strongname"] = crypto_signatures.dotnet_strongname(
                    path.read_bytes()
                )
        if path.suffix.lower() in (".msix", ".appx"):
            # The bundle is a zip whose signature lives in the
            # AppxSignature.p7x member.
            with (
                contextlib.suppress(OSError, zipfile.BadZipFile, KeyError),
                zipfile.ZipFile(path) as archive,
            ):
                result["msix"] = crypto_signatures.msix_signature(
                    archive.read("AppxSignature.p7x")
                )
        elif path.suffix.lower() == ".p7x":
            # The member extracted on its own reads the same way.
            with contextlib.suppress(OSError):
                result["msix"] = crypto_signatures.msix_signature(path.read_bytes())
        elif path.suffix.lower() in (".ko", ".o"):
            # The module reader walks the PKCS#7 itself and stores the
            # walk under "cms", the same key the Mach-O reader uses.
            result["kernel_module"] = parse_kernel_module_signature(path.read_bytes())
    except (AttributeError, TypeError, ValueError) as e:
        result["parse_error"] = type(e).__name__
    return result or {}


def _function_code(
    metadata: dict, symbol: str, address_map: _AddressMap, image_base: int = 0, size: int = 16
) -> tuple[bytes, bool] | None:
    """The first bytes of one defined function and whether they are Thumb code.

    The address comes from the symbol tables, the file offset from the
    loadable segments; an ARM symbol with the low bit set is a Thumb
    function whose code starts one byte lower.
    """
    arch = str(metadata.get("llvm_target_tuple") or "")
    if address_map.relocatable:
        # An object file places a symbol through its own section. Code
        # sections are at least 2-aligned, so an odd ARM offset is a
        # Thumb symbol's low bit.
        offset, _ = address_map.locate_symbol(symbol)
        thumb = arch.startswith(("arm", "thumb")) and offset is not None and bool(offset & 1)
        if thumb:
            offset -= 1
        return _read_at(metadata.get("file_path"), offset, size, thumb)
    address = None
    for bucket in ("dynamic_symbols", "symtab_symbols", "exported_functions", "functions"):
        for name, value in _bucket_entries(metadata, bucket, image_base):
            if name == symbol and _address_value(value):
                address = _address_value(value)
                break
        if address:
            break
    if not address:
        return None
    thumb = arch.startswith(("arm", "thumb")) and bool(address & 1)
    if thumb:
        address -= 1
    offset, _ = address_map.locate(address)
    return _read_at(metadata.get("file_path"), offset, size, thumb)


def _read_at(path: str | None, offset: int | None, size: int, thumb: bool) -> tuple[bytes, bool] | None:
    if offset is None or not path:
        return None
    try:
        with open(path, "rb") as handle:
            handle.seek(offset)
            return handle.read(size), thumb
    except OSError:
        return None


def _place_coff_records(records: list[dict[str, Any]], functions: list[dict]) -> None:
    """Replace the ``address`` of every record of a COFF object by its place.

    The symbol table of an object states an offset into a section where that of
    an image states an address. Nothing in the object has an address, so the
    field is None, and a function the object defines gets the
    ``section_location`` that other evidence about an object has.
    """
    places = {
        normalized_symbol(str(entry.get("raw_name") or entry["name"]), False): entry
        for entry in functions
    }
    for record in records:
        if record.get("address") is None:
            continue
        record["address"] = None
        if entry := places.get(record.get("name")):
            record["section_location"] = {
                "section": entry["section"],
                "section_index": entry["section_index"],
                "section_offset": entry["section_offset"],
                "synthetic_address": None,
            }


def build_crypto_block(parsed_obj: Any, metadata: dict) -> dict[str, Any]:
    """The ``crypto`` metadata block: libraries, algorithms, uses and Go.

    The libraries come from the inventory module, the algorithms from the
    symbol rules plus the Go package paths, and the Go FIPS state from
    the library records. Every record with a virtual address gains the
    section name and the file byte offset the CBOM occurrences carry. An
    Android package gains its signature schemes. Nothing here is a
    guess: every record cites the evidence it was read from.
    """
    from blint.lib.crypto_inventory import (
        apply_version_numbers,
        identify_libraries,
        identify_rust_crates,
        library_source_paths,
        rust_crate_of,
        version_strings,
    )

    functions = metadata.get("functions") or []
    if parsed_obj is not None and _relocatable_kind(parsed_obj) == "coff":
        metadata = _coff_symbol_metadata(parsed_obj, metadata)
    go_functions = _go_functions(parsed_obj, metadata)
    libraries = identify_libraries(
        metadata,
        file_strings=version_strings(metadata.get("file_path")) if parsed_obj is not None else None,
        go_function_names=sorted(set(go_functions.values())),
        source_paths=(
            library_source_paths(metadata.get("file_path")) if parsed_obj is not None else None
        ),
    )
    image_base = 0
    if is_macho(metadata):
        # The export trie records offsets from the image base (the __TEXT
        # segment's address), which the symbol records turn into addresses.
        with contextlib.suppress(AttributeError, TypeError, ValueError):
            image_base = int(parsed_obj.imagebase)
    address_map = _AddressMap(parsed_obj)
    if parsed_obj is not None and libraries:
        apply_version_numbers(
            libraries,
            metadata,
            lambda symbol: _function_code(metadata, symbol, address_map, image_base),
        )
    crate_paths = crate_source_paths(metadata.get("file_path")) if parsed_obj is not None else []
    rust_names = [
        candidate
        for bucket in SYMBOL_BUCKETS
        if bucket != "imports"
        for name, _address in _bucket_entries(metadata, bucket, image_base)
        for candidate in _rule_names(name)
    ]
    crates = identify_rust_crates(crate_paths, rust_names)
    if crates:
        taken = {record["name"] for record in libraries}
        libraries = sorted(
            [*libraries, *(crate for crate in crates if crate["name"] not in taken)],
            key=lambda record: record["name"],
        )
    algorithms = identify_algorithms(metadata, image_base, crate_paths)
    for record in algorithms:
        # The Rust rules cover every crate under one group; the crate the
        # match names joins the record's libraries, so the CBOM links the
        # asset to that crate's library component when the same binary
        # identified the crate.
        if "rust" in (record.get("libraries") or []):
            crate = rust_crate_of(record.get("name"))
            if crate:
                record["libraries"] = [*record["libraries"], crate]
    uses = identify_uses(metadata, image_base)
    go_paths = go_crypto_packages(parsed_obj, metadata, go_functions)
    # The Go package paths are algorithm observations in their own right
    # (each carries the registry identity and the function's address), so
    # they join the algorithm records with the go-path evidence kind and
    # the CBOM sees a stripped Go binary's stack. The go block keeps the
    # same records as the package view beside the FIPS state.
    algorithms.extend(go_paths)
    if address_map.relocatable and metadata.get("binary_type") == "COFF":
        _place_coff_records([*algorithms, *uses], functions)
    for record in [*algorithms, *uses]:
        # The function records print 0x-prefixed addresses, the symbol
        # tables keep decimal integers; both name a virtual address. An
        # import has no address in this image (0), so it maps nowhere.
        value = _address_value(record.get("address"))
        if address_map.relocatable:
            # An object file has no virtual addresses: the symbol's own
            # section places it, and the first symbol of a section has
            # the value 0.
            offset, section = address_map.locate_symbol(record.get("name"))
            if offset is None:
                continue
            record["vaddr"] = None
            record["offset"] = offset
            record["section"] = section
            continue
        if not value:
            continue
        offset, section = address_map.locate(value)
        if address_map.is_pe and value < address_map.image_base:
            value += address_map.image_base
        record["vaddr"] = value
        record["offset"] = offset
        record["section"] = section
    block: dict[str, Any] = {
        "libraries": libraries,
        "algorithms": algorithms,
        "uses": uses,
    }
    if go_paths:
        block["go"] = {"paths": go_paths}
        go_record = next((record for record in libraries if record["name"] == "go"), None)
        if go_record and go_record.get("fips"):
            block["go"]["fips"] = go_record["fips"]
    apk_signatures = _apk_signatures(metadata.get("file_path") or "")
    native_signatures = _native_signatures(parsed_obj, metadata.get("file_path") or "")
    if apk_signatures or native_signatures:
        signatures: dict[str, Any] = {}
        if apk_signatures:
            signatures["apk"] = apk_signatures
        signatures.update(native_signatures)
        block["signatures"] = signatures
    if not any(block.values()):
        # A file that named nothing carries no block: the metadata keeps
        # no crypto key rather than an empty one.
        return None
    return block

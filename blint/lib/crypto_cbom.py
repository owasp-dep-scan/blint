"""The CycloneDX cryptographic-asset components of the crypto block.

Every algorithm observation whose evidence names the algorithm becomes a
``cryptographic-asset`` component: the identity follows the cdxgen
convention (``crypto/algorithm/<family>@<oid>[-<parameter set>]``, the
registry's variant name, the security levels the registry carries), the
occurrences list the file, the byte offset, the section, the virtual
address and the evidence kind, and the identity evidence names the
``binary-analysis`` technique, which is how a reader tells a binary
occurrence from a source one. Uses that name no algorithm (CNG,
CommonCrypto) and hint-grade observations stay out of the CBOM: a hint
never becomes an asset.

An identity with no OID (AES-CTR, the CFB1, CFB8 and OCB modes, ChaCha20,
single DES, Kyber, Falcon, HQC) becomes no asset, the rule cdxgen applies:
``canonicalAlgorithm`` in cdxgen lib/inventory/cryptoIdentity.js returns
nothing without an OID and its producers skip the detection, so a merged
inventory never carries an OID-less algorithm component that the other
tool would key differently. The observation stays in the metadata
``crypto`` block with its evidence.

Each identified crypto library becomes a library component, and every
algorithm asset an identified library provides links to it through the
dependency graph's ``provides`` relationship, so a reader can walk from
the algorithm to the code that implements it.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any
from urllib.parse import quote

from packageurl import PackageURL

from blint.cyclonedx.spec import (
    AlgorithmFamiliesEnum,
    AlgorithmProperties,
    AssetType,
    CertificateProperties,
    Component,
    ComponentEvidence,
    ComponentIdentityEvidence,
    CryptoProperties,
    ExecutionEnvironment,
    FieldModel,
    ImplementationPlatform,
    Method,
    Mode1,
    Occurrence,
    Primitive,
    Property,
    RefType,
    Technique,
    Type,
)

_CONFIDENCE = 0.9

# The families whose registry OID already encodes the parameter set, the
# convention cdxgen states for the post-quantum assets: no suffix.
_PQ_FAMILIES = frozenset({"ML-KEM", "ML-DSA", "SLH-DSA", "FN-DSA", "HQC"})


def _primitive_of(registry: dict[str, Any], family: str | None) -> Primitive | None:
    if not family:
        return None
    value = (registry.get("families", {}).get(family) or {}).get("primitive")
    if not value:
        return None
    try:
        return Primitive(value)
    except ValueError:
        return Primitive.other if hasattr(Primitive, "other") else None


def _family_enum(family: str | None) -> AlgorithmFamiliesEnum | None:
    if not family:
        return None
    try:
        return AlgorithmFamiliesEnum(family)
    except ValueError:
        return None


def _family_and_note(
    registry: dict[str, Any], family: str | None
) -> tuple[AlgorithmFamiliesEnum | None, str | None]:
    """The CycloneDX family of a registry family, with its note on fallback.

    A family the 1.7 enum lacks falls back to the registry's nearest
    family when one exists (Streebog and Kuznyechik to GOST), and the
    note records the substitution; FN-DSA and HQC have no nearest
    family, so the enum stays unset and the note alone explains why.
    """
    family_enum = _family_enum(family)
    if family_enum is not None or not family:
        return family_enum, None
    record = registry.get("families", {}).get(family) or {}
    return _family_enum(record.get("nearest_family")), record.get("nearest_family_note")


def _mode_enum(mode: str | None) -> Mode1 | None:
    """The CycloneDX mode of one evidence mode name.

    The registry carries modes the enum lacks (XTS, WRAP and the CFB
    variants): a real but unnumbered mode reads as ``other``, and the
    variant name keeps the precise form.
    """
    if not mode:
        return None
    lowered = mode.lower()
    try:
        return Mode1(lowered)
    except ValueError:
        return Mode1.other


def _security_levels(registry: dict[str, Any], family: str | None, identity: dict[str, Any]) -> tuple[int | None, int | None]:
    """The (classical, quantum) security levels the registry states.

    The registry keys the levels by parameter set or variant name where
    they differ inside a family, and states one number where they do not.
    """
    if not family:
        return None, None
    entry = registry.get("families", {}).get(family) or {}
    variant = identity.get("variant")
    parameter_set = identity.get("parameter_set")

    def level(table: Any) -> int | None:
        if isinstance(table, int):
            return table
        if isinstance(table, dict):
            return table.get(parameter_set) or table.get(variant)
        return None

    return level(entry.get("classicalSecurityLevel")), level(entry.get("nistQuantumSecurityLevel"))


def _asset_ref(identity: dict[str, Any]) -> str:
    """The bom-ref of one algorithm asset, in the cdxgen shape.

    cdxgen builds the reference from the variant name and the OID
    (``crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46``), with a
    parameter-set suffix only where the OID does not already encode it
    (the post-quantum OIDs carry the set, and the AES name carries the
    key size and mode). An identity without an OID has no reference:
    it becomes no asset (:func:`is_asset_identity`).
    """
    cdxgen = identity.get("cdxgen") or {}
    if cdxgen.get("bomRef"):
        return cdxgen["bomRef"]
    variant = identity.get("variant")
    family = identity.get("algorithm")
    oid = identity.get("oid")
    parameter_set = identity.get("parameter_set")
    if not oid:
        raise ValueError(f"{variant} has no OID and so no asset reference")
    reference = f"crypto/algorithm/{quote(variant, safe='')}@{oid}"
    if parameter_set and family not in _PQ_FAMILIES and f"-{parameter_set}" not in reference:
        reference += f"-{parameter_set}"
    return reference


def is_asset_identity(identity: dict[str, Any]) -> bool:
    """Whether an algorithm identity becomes a CBOM asset.

    It needs a registry family and an OID. cdxgen's canonicalAlgorithm
    returns no identity without an OID and its producers skip the
    detection (cbomutils.js, the ``!algorithmMetadata?.oid`` guards), and
    its validator warns on an algorithm asset without
    ``cryptoProperties.oid``; following the same rule keeps the merged
    inventory free of components the two tools would key differently.
    """
    return bool(identity.get("algorithm")) and not identity.get("note") and bool(identity.get("oid"))


def _occurrence_context(record: dict[str, Any]) -> str:
    """The additionalContext of one occurrence: evidence, section, address."""
    context = f"evidence={record.get('evidence')}; section={record.get('section')}"
    if record.get("vaddr") is not None:
        context += f"; vaddr=0x{record.get('vaddr'):x}"
    if record.get("name"):
        label = "string" if record.get("evidence") == "string" else "symbol"
        context += f"; {label}={record.get('name')}"
    return context


def _location(exe: str | None) -> str | None:
    """The occurrence location of a unit: ``archive.a(member.o)`` for a member."""
    from blint.lib.utils import display_path

    return display_path(exe) if exe else exe


def _archive_of(exe: str) -> str | None:
    """The archive an extracted member came from, or None."""
    from blint.lib.utils import archive_member_origin

    origin = archive_member_origin(exe)
    return origin["archive"] if origin else None


def algorithm_components(metadata: dict, exe: str) -> list[Component]:
    """One component per distinct algorithm identity, occurrences grouped."""
    crypto_block = metadata.get("crypto") or {}
    registry = _registry()
    grouped: dict[str, dict[str, Any]] = {}
    for record in crypto_block.get("algorithms") or []:
        identity = record.get("identity") or {}
        if not is_asset_identity(identity):
            # No registry family or no OID: no asset, the observation
            # stays in the metadata block.
            continue
        reference = _asset_ref(identity)
        group = grouped.setdefault(
            reference,
            {"identity": identity, "occurrences": [], "citation": record.get("citation")},
        )
        offset = record.get("offset")
        if offset is None:
            continue
        group["occurrences"].append(
            Occurrence(location=_location(exe), offset=int(offset), additionalContext=_occurrence_context(record))
        )

    return [
        _algorithm_component(reference, group["identity"], group["occurrences"], registry)
        for reference, group in sorted(grouped.items())
    ]


def _algorithm_component(
    reference: str, identity: dict[str, Any], occurrences: list[Occurrence], registry: dict[str, Any]
) -> Component:
    """One algorithm asset, named and leveled the way cdxgen names it.

    A variant cdxgen resolves takes cdxgen's name, family, parameter set,
    primitive and security levels as they stand (the registry table
    ``cdxgen_identities``), so the two tools' components of one algorithm
    agree field for field. A variant cdxgen has no OID for keeps the
    blint registry's family and levels. The mode is the evidence's own.
    """
    family = identity.get("algorithm")
    cdxgen = identity.get("cdxgen")
    family_enum, family_note = _family_and_note(registry, family)
    if cdxgen:
        name = cdxgen.get("name") or identity.get("variant")
        family_enum = _family_enum(cdxgen.get("algorithmFamily"))
        if family_enum is not None:
            family_note = None
        primitive = _primitive_value(cdxgen.get("primitive")) or _primitive_of(registry, family)
        parameter_set = cdxgen.get("parameterSetIdentifier")
        classical = cdxgen.get("classicalSecurityLevel")
        quantum = cdxgen.get("nistQuantumSecurityLevel")
    else:
        name = identity.get("variant")
        primitive = _primitive_of(registry, family)
        parameter_set = identity.get("parameter_set")
        classical, quantum = _security_levels(registry, family, identity)
    properties = AlgorithmProperties(
        primitive=primitive,
        algorithmFamily=family_enum,
        parameterSetIdentifier=parameter_set,
        mode=_mode_enum(identity.get("mode")),
        classicalSecurityLevel=classical,
        nistQuantumSecurityLevel=quantum,
        executionEnvironment=ExecutionEnvironment.software_plain_ram,
    )
    evidence = ComponentEvidence(
        identity=[
            ComponentIdentityEvidence(
                field=FieldModel.name,
                confidence=_CONFIDENCE,
                concludedValue=name,
                methods=[Method(technique=Technique.binary_analysis, confidence=_CONFIDENCE)],
            )
        ],
        occurrences=occurrences or None,
    )
    component = Component(
        type=Type.cryptographic_asset,
        name=name,
        cryptoProperties=CryptoProperties(
            assetType=AssetType.algorithm,
            algorithmProperties=properties,
            oid=identity.get("oid"),
        ),
        evidence=evidence,
        properties=(
            [Property(name="blint:crypto-family-note", value=family_note)] if family_note else None
        ),
    )
    component.bom_ref = RefType(root=reference)
    return component


def _primitive_value(value: str | None) -> Primitive | None:
    if not value:
        return None
    try:
        return Primitive(value)
    except ValueError:
        return None


@lru_cache(maxsize=1)
def _registry() -> dict[str, Any]:
    from blint.lib.crypto_algorithms import _load_registry

    return _load_registry()






# The crypto blocks process_exe_file records, keyed by the binary path,
# and generate() consumes once the component loop ends. The components
# are built once per run rather than once per binary: the same algorithm
# in several binaries is one asset whose occurrences list every file.
# blint's SBOM generation walks one binary list in one process, so the
# registry is per-run scratch, not state.
_RUN_CRYPTO: dict[str, dict] = {}


def register_crypto_block(exe: str, block: dict) -> None:
    """Record one binary's crypto block for the run-level assembly."""
    _RUN_CRYPTO[exe] = block


def link_crypto_libraries(block: dict, component: Component) -> dict:
    """Point a crypto block at the components that already name its libraries.

    A framework identification can name a library the crypto inventory found
    in the same file: the BoringSSL nested in the Flutter engine is
    ``pkg:github/google/boringssl`` there and ``pkg:generic/boringssl`` here.
    The first stands for both. It takes the crypto library's properties, and
    the returned copy of the block records its bom-ref, so that
    :func:`crypto_components_for_run` emits no second component and the
    provides links start from the first. ``component`` is the file's own
    component; it and its children are searched.
    """
    refs: dict[str, str] = {}
    candidates = [component, *(component.components or [])]
    for record in block.get("libraries") or []:
        for candidate in candidates:
            if _package_name(candidate.purl) != record.get("name") or not candidate.bom_ref:
                continue
            present = {item.name for item in candidate.properties or []}
            candidate.properties = (candidate.properties or []) + [
                item for item in _library_properties(record) if item.name not in present
            ]
            refs[record["name"]] = candidate.bom_ref.root
            break
    return {**block, "component_refs": refs} if refs else block


def link_crypto_crates(block: dict, crates: list[Component]) -> dict:
    """Point a crypto block at the crate components of the same program.

    A symbol names a crypto crate without its version, while the crate list of
    the program has the version. The crate of the list stands for both then,
    as in :func:`link_crypto_libraries`. A record stays on its own when the
    list does not have the crate, when it has several versions of it and the
    record does not say which, and when the versions differ.
    """
    by_name: dict[str, list[Component]] = {}
    for crate in crates:
        by_name.setdefault(crate.name, []).append(crate)
    refs: dict[str, str] = {}
    for record in block.get("libraries") or []:
        if not str(record.get("purl") or "").startswith("pkg:cargo/"):
            continue
        version = record.get("version")
        candidates = [
            crate
            for crate in by_name.get(record.get("name") or "", [])
            if not version or str(crate.version.root if crate.version else "") == version
        ]
        if len({crate.bom_ref.root for crate in candidates}) != 1:
            continue
        crate = candidates[0]
        crate.properties = (crate.properties or []) + _library_properties(record)
        refs[record["name"]] = crate.bom_ref.root
    if not refs:
        return block
    return {**block, "component_refs": {**(block.get("component_refs") or {}), **refs}}


def _package_name(purl: str | None) -> str | None:
    try:
        return PackageURL.from_string(purl or "").name
    except ValueError:
        return None


def _library_properties(record: dict[str, Any]) -> list[Property]:
    """The properties that mark a component as an identified crypto library."""
    properties = [Property(name="blint:crypto-library", value=record["name"])]
    if fips := record.get("fips"):
        properties.append(
            Property(
                name="blint:crypto-fips-module",
                value=f"{fips.get('module')} {fips.get('version') or ''}".strip(),
            )
        )
    return properties


def drain_registered_blocks() -> dict[str, dict]:
    """Take the registry's contents out (a pool worker's hand-off).

    Under ``--jobs N`` the per-binary work runs in worker processes,
    where a module-global registry would die with the worker. The worker
    drains what it registered into its result envelope, and the parent
    hands the blocks back through :func:`register_crypto_blocks`.
    """
    blocks = dict(_RUN_CRYPTO)
    _RUN_CRYPTO.clear()
    return blocks


def register_crypto_blocks(blocks: dict[str, dict]) -> None:
    """Fold a worker's drained blocks into the parent's registry."""
    _RUN_CRYPTO.update(blocks)


def clear_run_registry() -> None:
    """Empty the registry so a second generate() in one process starts clean.

    The registry is per-run scratch; nothing clears it on its own, so the
    SBOM entry point resets it rather than carrying one run's assets
    into the next.
    """
    _RUN_CRYPTO.clear()


def crypto_components_for_run() -> tuple[list[Component], list[dict]]:
    """The crypto components of every binary in the run, occurrences merged.

    One algorithm asset per identity with the occurrences of every binary
    that named it; one library component per identified library with the
    evidence of every binary that identified it; and the provides links
    from the libraries to the assets their rules named.

    A provides link joins a library and an asset only when one binary
    identified the library and named the asset through a rule of that
    library: an AES asset found in an application is not provided by an
    OpenSSL build that a different binary in the run carries. Each
    binary's links come from its own block alone, so the links do not
    depend on the order of the binaries or on their names. The members
    of one static archive count as one binary: Mbed TLS names itself in
    version.c.o while its algorithms sit in aes.c.o and the other
    members, so a library one member identifies provides the assets the
    other members of the same archive name. Two archives never share
    their libraries, even when they hold the same file.

    A library that a framework component of the same file already names
    (:func:`link_crypto_libraries`) gets no component of its own, and its
    provides links start from that one.
    """
    registry = _registry()
    algorithms_by_ref: dict[str, dict[str, Any]] = {}
    libraries_by_ref: dict[str, dict[str, Any]] = {}
    provides_by_library: dict[str, set[str]] = {}
    archives = {exe: _archive_of(exe) for exe in _RUN_CRYPTO}
    archive_libraries: dict[str, dict[str, set[str]]] = {}
    for exe, block in _RUN_CRYPTO.items():
        if archives[exe] is None:
            continue
        shared = archive_libraries.setdefault(archives[exe], {})
        for record in block.get("libraries") or []:
            if record.get("name"):
                shared.setdefault(record["name"], set()).add(
                    record.get("purl") or f"crypto/library/{record['name']}"
                )
    # Sorted by the location the output shows, so the order does not depend
    # on the temporary directory an archive was extracted to.
    for exe, block in sorted(_RUN_CRYPTO.items(), key=lambda item: (_location(item[0]), item[0])):
        own_libraries: dict[str, set[str]] = {
            name: set(refs) for name, refs in archive_libraries.get(archives[exe] or "", {}).items()
        }
        for record in block.get("libraries") or []:
            name = record.get("name")
            if not name:
                continue
            if component_ref := (block.get("component_refs") or {}).get(name):
                own_libraries.setdefault(name, set()).add(component_ref)
                continue
            ref = record.get("purl") or f"crypto/library/{name}"
            existing = libraries_by_ref.setdefault(ref, {**record, "evidence": []})
            for item in record.get("evidence") or []:
                # Two binaries of one build carry the same evidence; the
                # component lists each distinct piece once.
                if item not in existing["evidence"]:
                    existing["evidence"].append(item)
            if not existing.get("fips") and record.get("fips"):
                existing["fips"] = record["fips"]
            own_libraries.setdefault(name, set()).add(ref)
        for record in block.get("algorithms") or []:
            identity = record.get("identity") or {}
            if not is_asset_identity(identity):
                continue
            reference = _asset_ref(identity)
            group = algorithms_by_ref.setdefault(
                reference, {"identity": identity, "occurrences": []}
            )
            for library in record.get("libraries") or []:
                for lib_ref in own_libraries.get(library, ()):
                    provides_by_library.setdefault(lib_ref, set()).add(reference)
            offset = record.get("offset")
            if offset is None:
                continue
            group["occurrences"].append(
                Occurrence(location=_location(exe), offset=int(offset), additionalContext=_occurrence_context(record))
            )

    components: list[Component] = []
    for ref, entry in sorted(libraries_by_ref.items()):
        component = Component(
            type=Type.library,
            name=entry["name"],
            version=entry.get("version"),
            purl=None if entry.get("purl_is_reference_only") else (entry.get("purl") or None),
            evidence=ComponentEvidence(
                identity=[
                    ComponentIdentityEvidence(
                        field=FieldModel.name,
                        confidence=_CONFIDENCE if item.get("strength") == "strong" else 0.5,
                        concludedValue=item.get("detail") or item.get("kind") or "",
                        methods=[
                            Method(technique=Technique.binary_analysis, confidence=_CONFIDENCE)
                        ],
                    )
                    for item in entry["evidence"]
                ]
            )
            if entry["evidence"]
            else None,
            properties=_library_properties(entry),
        )
        component.bom_ref = RefType(root=ref)
        components.append(component)

    for reference, group in sorted(algorithms_by_ref.items()):
        components.append(
            _algorithm_component(reference, group["identity"], group["occurrences"], registry)
        )

    dependencies = [
        {"ref": lib_ref, "provides": sorted(assets)}
        for lib_ref, assets in sorted(provides_by_library.items())
    ]
    return components, dependencies


# The signature-algorithm OIDs and the names cdxgen gives them
# (SIGNATURE_NAMES_BY_OID and the RSASSA-PSS case in cdxgen
# lib/inventory/cryptoIdentity.js), with the CycloneDX family of each.
_SIGNATURE_NAMES_BY_OID: dict[str, tuple[str, str | None]] = {
    "1.2.840.113549.1.1.4": ("MD5-RSA", "RSASSA-PKCS1"),
    "1.2.840.113549.1.1.5": ("SHA1-RSA", "RSASSA-PKCS1"),
    "1.2.840.113549.1.1.11": ("SHA256-RSA", "RSASSA-PKCS1"),
    "1.2.840.113549.1.1.12": ("SHA384-RSA", "RSASSA-PKCS1"),
    "1.2.840.113549.1.1.13": ("SHA512-RSA", "RSASSA-PKCS1"),
    "1.2.840.113549.1.1.14": ("SHA224-RSA", "RSASSA-PKCS1"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "RSASSA-PSS"),
    "1.2.840.10045.4.1": ("ECDSA-SHA1", "ECDSA"),
    "1.2.840.10045.4.3.1": ("ECDSA-SHA224", "ECDSA"),
    "1.2.840.10045.4.3.2": ("ECDSA-SHA256", "ECDSA"),
    "1.2.840.10045.4.3.3": ("ECDSA-SHA384", "ECDSA"),
    "1.2.840.10045.4.3.4": ("ECDSA-SHA512", "ECDSA"),
    "1.2.840.10040.4.3": ("DSA-SHA1", "DSA"),
    "2.16.840.1.101.3.4.3.2": ("DSA-SHA256", "DSA"),
}

# A signer names its digest and its key's algorithm apart (a CMS
# SignerInfo with rsaEncryption); the pair is one signature OID (RFC 8017
# appendix A.2.4, RFC 5758 section 3.2, RFC 3279 section 2.2.2).
_SIGNATURE_OID_BY_DIGEST_AND_KEY: dict[tuple[str, str], str] = {
    ("md5", "rsa"): "1.2.840.113549.1.1.4",
    ("sha1", "rsa"): "1.2.840.113549.1.1.5",
    ("sha224", "rsa"): "1.2.840.113549.1.1.14",
    ("sha256", "rsa"): "1.2.840.113549.1.1.11",
    ("sha384", "rsa"): "1.2.840.113549.1.1.12",
    ("sha512", "rsa"): "1.2.840.113549.1.1.13",
    ("sha1", "ec"): "1.2.840.10045.4.1",
    ("sha224", "ec"): "1.2.840.10045.4.3.1",
    ("sha256", "ec"): "1.2.840.10045.4.3.2",
    ("sha384", "ec"): "1.2.840.10045.4.3.3",
    ("sha512", "ec"): "1.2.840.10045.4.3.4",
    ("sha1", "dsa"): "1.2.840.10040.4.3",
    ("sha256", "dsa"): "2.16.840.1.101.3.4.3.2",
}

# The key algorithm OIDs a key record names, by the family the record
# states.
_KEY_OID_BY_TYPE = {
    "rsa": "1.2.840.113549.1.1.1",
    "ec": "1.2.840.10045.2.1",
    "dsa": "1.2.840.10040.4.1",
}
_KEY_TYPE_BY_OID = {oid: key_type for key_type, oid in _KEY_OID_BY_TYPE.items()}

# The named curves cdxgen spells in a key's name and reference
# (lib/inventory/ecCurves.js): short name, CycloneDX ellipticCurve value
# and the SP 800-57 strength.
_CURVES: dict[str, tuple[str, str | None, int | None]] = {
    "1.2.840.10045.3.1.1": ("P192", "nist/P-192", 80),
    "1.3.132.0.33": ("P224", "nist/P-224", 112),
    "1.2.840.10045.3.1.7": ("P256", "nist/P-256", 128),
    "1.3.132.0.34": ("P384", "nist/P-384", 192),
    "1.3.132.0.35": ("P521", "nist/P-521", 256),
    "1.3.132.0.10": ("secp256k1", "secg/secp256k1", 128),
    # The brainpool curves (RFC 5639) by their registry names. cdxgen's
    # resolveEllipticCurve aliases only the 256, 384 and 512-bit curves to
    # an ellipticCurve value, so the 160, 192, 224 and 320-bit curves keep
    # the name in the asset and reference but no ellipticCurve and no
    # strength, as canonicalAlgorithm returns them.
    "1.3.36.3.3.2.8.1.1.1": ("brainpoolP160r1", None, None),
    "1.3.36.3.3.2.8.1.1.2": ("brainpoolP160t1", None, None),
    "1.3.36.3.3.2.8.1.1.3": ("brainpoolP192r1", None, None),
    "1.3.36.3.3.2.8.1.1.4": ("brainpoolP192t1", None, None),
    "1.3.36.3.3.2.8.1.1.5": ("brainpoolP224r1", None, None),
    "1.3.36.3.3.2.8.1.1.6": ("brainpoolP224t1", None, None),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", "brainpool/brainpoolP256r1", 128),
    "1.3.36.3.3.2.8.1.1.8": ("brainpoolP256t1", "brainpool/brainpoolP256t1", 128),
    "1.3.36.3.3.2.8.1.1.9": ("brainpoolP320r1", None, None),
    "1.3.36.3.3.2.8.1.1.10": ("brainpoolP320t1", None, None),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", "brainpool/brainpoolP384r1", 192),
    "1.3.36.3.3.2.8.1.1.12": ("brainpoolP384t1", "brainpool/brainpoolP384t1", 192),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", "brainpool/brainpoolP512r1", 256),
    "1.3.36.3.3.2.8.1.1.14": ("brainpoolP512t1", "brainpool/brainpoolP512t1", 256),
}

# SP 800-57 part 1 table 2: the strength of a modulus, the lower row when
# the size falls between two.
_MODULUS_STRENGTH = ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80))

# The APK signature algorithm IDs (apksigner SignatureAlgorithm) as the
# reader names them, to the signature OID of the same digest and scheme.
_APK_SIGNATURE_OIDS = {
    ("RSASSA-PKCS1", "SHA-256"): "1.2.840.113549.1.1.11",
    ("RSASSA-PKCS1", "SHA-512"): "1.2.840.113549.1.1.13",
    ("RSASSA-PSS", "SHA-256"): "1.2.840.113549.1.1.10",
    ("RSASSA-PSS", "SHA-512"): "1.2.840.113549.1.1.10",
    ("ECDSA", "SHA-256"): "1.2.840.10045.4.3.2",
    ("ECDSA", "SHA-512"): "1.2.840.10045.4.3.4",
    ("DSA", "SHA-256"): "2.16.840.1.101.3.4.3.2",
}

# The Mach-O CodeDirectory hash types (xnu cs_blobs.h) as the reader names
# them, to the hash variant the registry table identifies.
_CD_HASH_VARIANTS = {
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha256-truncated": "SHA-256",
    "sha256_truncated": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
}


def _modulus_strength(bits: int | None) -> int | None:
    if not bits:
        return None
    for size, strength in _MODULUS_STRENGTH:
        if bits >= size:
            return strength
    return None


def _signature_oid(record: dict[str, Any]) -> str | None:
    """The signature OID one signer or certificate record names."""
    for key in ("signature_algorithm_oid", "encryption_algorithm_oid"):
        oid = record.get(key)
        if oid in _SIGNATURE_NAMES_BY_OID:
            return oid
    digest = (record.get("digest_algorithm") or "").replace("-", "").lower()
    key_type = (record.get("key") or {}).get("key_type")
    if not key_type:
        for key in ("encryption_algorithm_oid", "signature_algorithm_oid"):
            key_type = _KEY_TYPE_BY_OID.get(record.get(key) or "") or key_type
    if not key_type:
        name = (record.get("encryption_algorithm") or record.get("signature_algorithm") or "").lower()
        key_type = {"rsa": "rsa", "rsaencryption": "rsa", "ecdsa": "ec", "dsa": "dsa"}.get(name)
    return _SIGNATURE_OID_BY_DIGEST_AND_KEY.get((digest, key_type or ""))


def _signature_asset(oid: str) -> tuple[str, Component]:
    name, family = _SIGNATURE_NAMES_BY_OID[oid]
    reference = f"crypto/algorithm/{quote(name, safe='')}@{oid}"
    component = _asset(
        name,
        reference,
        oid,
        AlgorithmProperties(
            primitive=Primitive.signature,
            algorithmFamily=_family_enum(family),
            nistQuantumSecurityLevel=0,
            executionEnvironment=ExecutionEnvironment.software_plain_ram,
        ),
    )
    return reference, component


def _key_asset(key: dict[str, Any]) -> tuple[str, Component] | None:
    """The key algorithm asset of one key record, cdxgen's identity.

    RSA and DSA split by modulus length and an EC key by named curve,
    never a size the record does not state; Ed25519 and Ed448 are their
    own algorithms. An EC key on a curve outside the table keeps the
    curve-less identity.
    """
    key_type = key.get("key_type") or _KEY_TYPE_BY_OID.get(key.get("oid") or "")
    oid = key.get("oid") or _KEY_OID_BY_TYPE.get(key_type or "")
    bits = key.get("key_size_bits")
    if oid in ("1.3.101.112", "1.3.101.113"):
        name = "Ed25519" if oid == "1.3.101.112" else "Ed448"
        properties = AlgorithmProperties(
            primitive=Primitive.signature,
            algorithmFamily=_family_enum("EdDSA"),
            classicalSecurityLevel=128 if oid == "1.3.101.112" else 224,
            nistQuantumSecurityLevel=0,
            executionEnvironment=ExecutionEnvironment.software_plain_ram,
        )
        return f"crypto/algorithm/{name}@{oid}", _asset(name, f"crypto/algorithm/{name}@{oid}", oid, properties)
    if key_type in ("rsa", "dsa") and oid:
        base = "RSA" if key_type == "rsa" else "DSA"
        name = f"{base}-{bits}" if bits else base
        reference = f"crypto/algorithm/{name}@{oid}" + (f"-{bits}" if bits else "")
        properties = AlgorithmProperties(
            algorithmFamily=_family_enum("DSA") if key_type == "dsa" else None,
            parameterSetIdentifier=str(bits) if bits else None,
            classicalSecurityLevel=_modulus_strength(bits),
            nistQuantumSecurityLevel=0,
            executionEnvironment=ExecutionEnvironment.software_plain_ram,
        )
        return reference, _asset(name, reference, oid, properties)
    if key_type == "ec" and oid:
        curve = _CURVES.get(key.get("curve_oid") or "")
        if curve:
            short, elliptic_curve, strength = curve
            name = f"ECDSA-{short}"
            reference = f"crypto/algorithm/EC-{short}@{oid}-{short}"
        else:
            name, reference, elliptic_curve, strength = "ECDSA", f"crypto/algorithm/EC@{oid}", None, None
        properties = AlgorithmProperties(
            algorithmFamily=_family_enum("ECDSA"),
            ellipticCurve=elliptic_curve,
            classicalSecurityLevel=strength,
            nistQuantumSecurityLevel=0,
            executionEnvironment=ExecutionEnvironment.software_plain_ram,
        )
        return reference, _asset(name, reference, oid, properties)
    return None


def _asset(name: str, reference: str, oid: str | None, properties: AlgorithmProperties) -> Component:
    component = Component(
        type=Type.cryptographic_asset,
        name=name,
        cryptoProperties=CryptoProperties(
            assetType=AssetType.algorithm, algorithmProperties=properties, oid=oid
        ),
        evidence=_signature_evidence(name, None),
    )
    component.bom_ref = RefType(root=reference)
    return component


def _signature_evidence(name: str, exe: str | None, context: str = "evidence=signature") -> ComponentEvidence:
    return ComponentEvidence(
        identity=[
            ComponentIdentityEvidence(
                field=FieldModel.name,
                confidence=_CONFIDENCE,
                concludedValue=name,
                methods=[Method(technique=Technique.binary_analysis, confidence=_CONFIDENCE)],
            )
        ],
        occurrences=[Occurrence(location=_location(exe), additionalContext=context)] if exe else None,
    )


def _signature_shapes(signatures: dict[str, Any]) -> list[dict[str, Any]]:
    """Every signature as ``{signers, certificates, detail}``.

    The CMS walks (kernel module, MSIX, Mach-O), the Authenticode records
    and the APK signers agree on this shape once read: a signer names its
    digest, its algorithm and its own key, and each certificate names its
    own signature algorithm (made with the issuer's key) and the subject
    key it certifies.
    """
    shapes: list[dict[str, Any]] = []
    authenticode = signatures.get("authenticode") or {}
    for signature in authenticode.get("signatures") or []:
        shapes.append(
            {
                "signers": signature.get("signers") or [],
                "certificates": signature.get("certificates") or [],
                "detail": f"authenticode={signature.get('role') or 'primary'}",
            }
        )
    for key in ("msix", "kernel_module"):
        source = signatures.get(key) or {}
        cms = source if source.get("signer_infos") else source.get("cms")
        if isinstance(cms, dict) and cms.get("signer_infos"):
            shapes.append(
                {"signers": cms["signer_infos"], "certificates": cms.get("certificates") or [], "detail": key}
            )
    macho = signatures.get("macho") or {}
    cms_list = [macho.get("cms")] + [entry.get("cms") for entry in macho.get("slices") or []]
    seen_cms: set[int] = set()
    for cms in cms_list:
        if isinstance(cms, dict) and cms.get("signer_infos") and id(cms) not in seen_cms:
            seen_cms.add(id(cms))
            shapes.append(
                {"signers": cms["signer_infos"], "certificates": cms.get("certificates") or [], "detail": "macho"}
            )
    apk = signatures.get("apk") or {}
    for scheme in (apk.get("signing_block") or {}).get("schemes") or []:
        for signer in scheme.get("signers") or []:
            signers = []
            for algorithm in signer.get("signature_algorithms") or []:
                oid = _APK_SIGNATURE_OIDS.get((algorithm.get("algorithm"), algorithm.get("digest")))
                signers.append(
                    {
                        "signature_algorithm_oid": oid,
                        "key": signer.get("public_key") or {},
                        "detail": f"scheme={scheme.get('scheme')}; id={algorithm.get('id')}",
                    }
                )
            shapes.append(
                {
                    "signers": signers,
                    "certificates": signer.get("certificates") or [],
                    "detail": f"apk {scheme.get('scheme')}",
                }
            )
    return shapes


def signature_components(crypto: dict, exe: str) -> list[Component]:
    """The assets for the algorithms that sign the binary.

    Named the way cdxgen names them: one signature-algorithm asset per
    signature OID (``SHA256-RSA@1.2.840.113549.1.1.11``, no key size, as
    cdxgen keeps one component per signature OID), one key asset per key
    the signers and certificates carry (``RSA-3072@1.2.840.113549.1.1.1-3072``,
    ``EC-P384@1.2.840.10045.2.1-P384``), and one certificate asset per
    certificate, linked to the signature algorithm it was signed with.
    A key size is always the size of the key that record carries: a
    signer's from its own key, a certificate's from its subject key,
    never one record's key on another's algorithm. The Mach-O
    CodeDirectory hash types become hash assets. A signature whose
    algorithm cannot be read produces no asset. Takes the binary's
    crypto block, the same dict build_crypto_block returns.
    """
    signatures = crypto.get("signatures") or {}
    if not signatures:
        return []
    assets: dict[str, Component] = {}
    contexts: dict[str, list[str]] = {}

    def add(reference: str, component: Component, context: str) -> None:
        assets.setdefault(reference, component)
        if context not in contexts.setdefault(reference, []):
            contexts[reference].append(context)

    for shape in _signature_shapes(signatures):
        for signer in shape["signers"]:
            context = f"evidence=signature; {signer.get('detail') or shape['detail']}; role=signer"
            oid = _signature_oid(signer)
            if oid:
                add(*_signature_asset(oid), context)
            key = signer.get("key") or {}
            keyed = _key_asset(key) if key else None
            if keyed:
                add(*keyed, context)
        for certificate in shape["certificates"]:
            context = f"evidence=signature; {shape['detail']}; role=certificate"
            oid = _signature_oid({"signature_algorithm_oid": certificate.get("signature_algorithm_oid")})
            signature_ref = None
            if oid:
                signature_ref, component = _signature_asset(oid)
                add(signature_ref, component, context)
            key = certificate.get("key") or {}
            keyed = _key_asset(key) if key else None
            if keyed:
                add(*keyed, context)
            serial = certificate.get("serial_hex")
            if not serial:
                continue
            reference = f"crypto/certificate/{serial}"
            component = Component(
                type=Type.cryptographic_asset,
                name=f"certificate {serial}",
                cryptoProperties=CryptoProperties(
                    assetType=AssetType.certificate,
                    # cdxgen writes both fields as unknown on every
                    # certificate asset (lib/inventory/certificates.js,
                    # the assetType "certificate" component), and its deep
                    # validator warns on a certificate without them.
                    algorithmProperties=AlgorithmProperties(
                        executionEnvironment=ExecutionEnvironment.unknown,
                        implementationPlatform=ImplementationPlatform.unknown,
                    ),
                    certificateProperties=CertificateProperties(
                        serialNumber=serial,
                        signatureAlgorithmRef=RefType(root=signature_ref) if signature_ref else None,
                    ),
                ),
                evidence=_signature_evidence(f"certificate {serial}", None),
            )
            component.bom_ref = RefType(root=reference)
            add(reference, component, context)
    macho = signatures.get("macho") or {}
    registry = _registry()
    for entry in macho.get("hash_types") or []:
        variant = _CD_HASH_VARIANTS.get((entry.get("hash_type") or "").lower())
        identity = (registry.get("cdxgen_identities") or {}).get(variant or "")
        if not identity:
            continue
        context = f"evidence=signature; macho code directory; slot={entry.get('slot_type')}"
        if entry.get("slice") is not None:
            context += f"; slice={entry['slice']}"
        family = "SHA-1" if variant == "SHA-1" else "SHA-2"
        component = _algorithm_component(
            identity["bomRef"],
            {"algorithm": family, "variant": variant, "oid": identity["oid"], "cdxgen": identity},
            [],
            registry,
        )
        add(identity["bomRef"], component, context)
    components = []
    for reference, component in assets.items():
        component.evidence.occurrences = [
            Occurrence(location=_location(exe), additionalContext=context) for context in contexts[reference]
        ]
        components.append(component)
    return components

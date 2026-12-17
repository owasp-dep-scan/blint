"""Signature algorithms, key sizes and curves from blint's existing parses.

The crypto block needs, for a signed binary, the answers a signature
carries: which digest signed it, which public-key algorithm and key size
or named curve backs it, and which algorithm identifiers the certificates
declare. This module reads those from parse results blint already
produces, without re-parsing a binary: the lief Authenticode objects
binary_pe collected, the Mach-O SuperBlob codesign_macho collected, the PE
bytes for the .NET strong-name directory, and the ``AppxSignature.p7x``
blob msix collected.

Every OID outside the maps is recorded as "unknown" with its dotted string
alongside, never guessed. Malformed input records ``parse_status`` and
never raises. Nothing here verifies a signature or evaluates trust.
"""

import struct

from blint.lib.codesign_macho import (
    BLOB_HEADER_LEN,
    CD_HASH_TYPE_RANK,
    CSMAGIC_BLOBWRAPPER,
    CSSLOT_SIGNATURESLOT,
    SUPERBLOB_HEADER_LEN,
    SUPERBLOB_MAGIC,
)
from blint.lib.kernel_signature import (
    SIGNATURE_OIDS,
    certificate_der_facts,
    walk_cms_algorithms,
)

# lief.PE.ALGORITHMS member names, as digest or encryption algorithm names.
ALGORITHM_ENUM_NAMES = {
    "UNKNOWN": "unknown",
    "SHA_512": "sha512",
    "SHA_384": "sha384",
    "SHA_256": "sha256",
    "SHA_1": "sha1",
    "MD5": "md5",
    "MD4": "md4",
    "MD2": "md2",
    "RSA": "rsa",
    "EC": "ec",
    "MD5_RSA": "md5-rsa",
    "SHA1_DSA": "sha1-dsa",
    "SHA1_RSA": "sha1-rsa",
    "SHA_256_RSA": "sha256-rsa",
    "SHA_384_RSA": "sha384-rsa",
    "SHA_512_RSA": "sha512-rsa",
    "SHA1_ECDSA": "sha1-ecdsa",
    "SHA_256_ECDSA": "sha256-ecdsa",
    "SHA_384_ECDSA": "sha384-ecdsa",
    "SHA_512_ECDSA": "sha512-ecdsa",
}

# lief.PE.x509 KEY_TYPES member names to the key-type names reported here.
KEY_TYPE_NAMES = {
    "NONE": "unknown",
    "RSA": "rsa",
    "ECKEY": "ec",
    "ECKEY_DH": "ec",
    "ECDSA": "ec",
    "RSA_ALT": "rsa",
    "RSASSA_PSS": "rsa",
}

# Certificate signature algorithm OIDs, for the lief certificates' dotted
# strings and for the DER walks. Same table as the kernel module's CMS
# walker: RFC 3370, RFC 4055, RFC 5758, X9.57.
CERTIFICATE_SIGNATURE_OIDS = dict(SIGNATURE_OIDS)

# CALG_* identifiers (wincrypt.h; bcrypt.h carries the same values): the
# signature ALG_ID opens a .NET assembly public key blob, the hash ALG_ID
# follows it. Empirically confirmed against the SDK assemblies.
CALG_IDS = {
    0x2400: "calg_rsa_sign",
    0x2200: "calg_dss_sign",
    0x8003: "calg_md5",
    0x8004: "calg_sha1",
    0x800C: "calg_sha256",
    0x800D: "calg_sha384",
    0x800E: "calg_sha512",
}

# .NET data directory index of the CLI header
# (IMAGE_DIRECTORY_ENTRY_COMHEADER, ECMA-335 partition II section 25.2.3).
CLI_HEADER_DIRECTORY_INDEX = 14
# Offsets inside the CLI header (ECMA-335 partition II section 25.2.3.3):
# Flags at 0x10, StrongNameSignatureDirectory (RVA + size) at 0x20.
CLI_HEADER_FLAGS_OFFSET = 0x10
CLI_HEADER_STRONGNAME_OFFSET = 0x20
COMIMAGE_FLAGS_STRONGNAMESIGNED = 0x00000008
# Public key blob of the assembly (ECMA-335 partition II, Assembly table
# Public Key column; empirically confirmed): signature ALG_ID, hash ALG_ID,
# byte count, then the CryptoAPI PUBLICKEYBLOB whose RSAPUBKEY magic is
# "RSA1" for a public key (wincrypt.h).
PUBLICKEYBLOB_HEADER_SIZE = 12
RSAPUBKEY_MAGIC_OFFSET = 8
RSAPUBKEY_BITLEN_OFFSET = 12
RSA_MAGICS = (b"RSA1", b"RSA2")

# The p7x magic of AppxSignature.p7x (msix.py carries the same constant).
P7X_MAGIC = b"PKCX"


def algorithm_enum_name(value: object) -> str:
    """A lief.PE.ALGORITHMS value (enum or string) as a lowercase name."""
    if value is None:
        return "unknown"
    member = str(value).rsplit(".", maxsplit=1)[-1]
    return ALGORITHM_ENUM_NAMES.get(member, "unknown")


# Nesting ceiling for the Authenticode walk: a primary signature, the
# nested signatures its signer carries (signtool /as appends each one to
# the first signer) and their countersignatures. lief hands back objects
# for every level the file encodes, so the cap is what bounds the walk.
MAX_SIGNATURE_DEPTH = 4
MAX_SIGNATURES = 32


def _certificate_key_facts(cert: object) -> dict:
    """Key type, size and curve of one lief certificate, read from its DER.

    The certificate's own subjectPublicKeyInfo is the source: the RSA
    modulus length in bits, or the EC named-curve OID with the curve's
    size (RFC 5480 section 2.1.1). lief's ``key_type`` names the family
    only when the DER does not parse; nothing is inferred from the
    signature algorithm.
    """
    facts: dict = {
        "key_type": "unknown",
        "key_size_bits": None,
        "curve": None,
        "curve_oid": None,
        "oid": None,
        "source": "unavailable",
    }
    try:
        raw = bytes(cert.raw)
    except (AttributeError, TypeError, ValueError):
        raw = b""
    walked = certificate_der_facts(raw) if raw else {"key": None}
    key = walked.get("key")
    if key:
        facts.update(
            {
                "key_type": key.get("key_type") or "unknown",
                "key_size_bits": key.get("key_size_bits"),
                "curve": key.get("curve"),
                "curve_oid": key.get("curve_oid"),
                "oid": key.get("oid"),
                "source": "der",
            }
        )
        return facts
    try:
        member = str(cert.key_type).rsplit(".", maxsplit=1)[-1]
        facts["key_type"] = KEY_TYPE_NAMES.get(member, "unknown")
        facts["source"] = "lief"
    except (AttributeError, TypeError, ValueError):
        pass
    return facts


def _walked_key(key: dict | None) -> dict | None:
    """A key from the DER walk in the shape of ``_certificate_key_facts``.

    A named curve the table does not list keeps its OID with no name or
    size, so the curve is present but unknown rather than missing.
    """
    if not key:
        return None
    return {
        "key_type": key.get("key_type") or "unknown",
        "key_size_bits": key.get("key_size_bits"),
        "curve": key.get("curve"),
        "curve_oid": key.get("curve_oid"),
        "oid": key.get("oid"),
        "source": "der",
    }


def _lief_certificate_entry(cert: object) -> dict:
    """One lief certificate as a record of algorithms and key facts."""
    entry: dict = {
        "signature_algorithm": "unknown",
        "signature_algorithm_oid": None,
        "key": None,
        "serial_hex": None,
        "role": "chain",
        "parse_error": None,
    }
    try:
        oid = str(cert.signature_algorithm)
        entry["signature_algorithm_oid"] = oid
        entry["signature_algorithm"] = CERTIFICATE_SIGNATURE_OIDS.get(oid, "unknown")
        entry["serial_hex"] = bytes(cert.serial_number).hex()
        entry["key"] = _certificate_key_facts(cert)
    except (AttributeError, TypeError, ValueError) as e:
        entry["parse_error"] = type(e).__name__
    return entry


def _same_certificate(left: object, right: object) -> bool:
    """Whether two lief certificates are the same one, by DER bytes."""
    try:
        return bytes(left.raw) == bytes(right.raw)
    except (AttributeError, TypeError, ValueError):
        return False


def _issued_as(cert: object, issuer_serial: tuple[str, bytes]) -> bool:
    """Whether a lief certificate carries the issuer and serial given."""
    try:
        return (
            bytes(cert.serial_number) == issuer_serial[1] and str(cert.issuer) == issuer_serial[0]
        )
    except (AttributeError, TypeError, ValueError):
        return False


def _lief_signer_entry(signer: object, depth: int, walk: dict) -> dict:
    """One lief SignerInfo's digest and encryption algorithms, its own
    certificate's key facts, and the signature objects it carries as
    unauthenticated attributes.

    lief resolves the certificate the SignerInfo's issuer and serial
    name (``signer.cert``); its key facts are the signer's. The
    countersignatures (``MsCounterSign`` for RFC 3161 timestamps,
    ``PKCS9CounterSignature`` for the older form) sign the timestamp,
    not the binary, and stay under the signer. A nested Authenticode
    signature (``MsSpcNestedSignature``, OID 1.3.6.1.4.1.311.2.4.1)
    signs the binary again; it joins the top-level list with role
    "nested" and the signer records its index there.
    """
    entry: dict = {
        "digest_algorithm": None,
        "digest_algorithm_oid": None,
        "encryption_algorithm": None,
        "encryption_algorithm_oid": None,
        "key": None,
        "certificate_index": None,
        "countersignatures": [],
        "nested_signatures": [],
        "parse_error": None,
    }
    try:
        entry["digest_algorithm"] = algorithm_enum_name(signer.digest_algorithm)
        entry["encryption_algorithm"] = algorithm_enum_name(signer.encryption_algorithm)
        signer_cert = getattr(signer, "cert", None)
        if signer_cert is not None:
            entry["key"] = _certificate_key_facts(signer_cert)
            entry["_cert"] = signer_cert
        else:
            # lief leaves ``cert`` unset for a countersignature's signer;
            # its issuer and serial still name the certificate.
            entry["_issuer_serial"] = (
                str(getattr(signer, "issuer", "")),
                bytes(getattr(signer, "serial_number", b"") or b""),
            )
        for attribute in getattr(signer, "unauthenticated_attributes", None) or []:
            kind = type(attribute).__name__
            if kind == "MsSpcNestedSignature":
                nested = getattr(attribute, "signature", None)
                if nested is not None:
                    index = _append_signature(nested, depth + 1, "nested", walk)
                    if index is not None:
                        entry["nested_signatures"].append(index)
            elif kind == "MsCounterSign":
                entry["countersignatures"].append(
                    {"kind": "rfc3161", **_signature_facts(attribute, depth + 1, walk)}
                )
            elif kind == "PKCS9CounterSignature":
                counter_signer = getattr(attribute, "signer", None)
                if counter_signer is not None and depth + 1 <= MAX_SIGNATURE_DEPTH:
                    entry["countersignatures"].append(
                        {
                            "kind": "pkcs9",
                            "signers": [_lief_signer_entry(counter_signer, depth + 1, walk)],
                            "certificates": [],
                            "digest_algorithm": None,
                            "parse_error": None,
                        }
                    )
    except (AttributeError, TypeError, ValueError) as e:
        entry["parse_error"] = type(e).__name__
    return entry


def _signature_facts(signature: object, depth: int, walk: dict) -> dict:
    """Algorithms and certificates of one lief signature object.

    Each signer's own certificate is marked ``role`` "signer" in the
    certificate list and its index rides on the signer record; the other
    certificates are the chain, whose signature algorithms belong to the
    issuers rather than to the binary's signer. The OIDs come from a DER
    walk of the same PKCS#7 (lief names an algorithm it does not know
    UNKNOWN and drops its OID), matched to lief's signers by position.
    """
    fact: dict = {
        "signers": [],
        "certificates": [],
        "digest_algorithm": None,
        "parse_error": None,
    }
    if depth > MAX_SIGNATURE_DEPTH:
        fact["parse_error"] = "nesting_exceeds_cap"
        return fact
    certificates: list = []
    try:
        certificates = list(getattr(signature, "certificates", None) or [])
        for cert in certificates:
            fact["certificates"].append(_lief_certificate_entry(cert))
        for signer in getattr(signature, "signers", None) or []:
            fact["signers"].append(_lief_signer_entry(signer, depth, walk))
        content_info = getattr(signature, "content_info", None)
        if content_info is not None:
            fact["digest_algorithm"] = algorithm_enum_name(
                getattr(content_info, "digest_algorithm", None)
            )
        raw_der = getattr(signature, "raw_der", None)
        cms = walk_cms_algorithms(bytes(raw_der)) if raw_der else None
    except (AttributeError, TypeError, ValueError) as e:
        fact["parse_error"] = type(e).__name__
        cms = None
    if not certificates and (cms or {}).get("certificates"):
        # lief drops a certificate whose key its X.509 reader rejects (a
        # brainpoolP224r1 key, for one), leaving the signer without a
        # certificate. The DER walk of the same PKCS#7 still reads the
        # certificate's algorithms and its named-curve OID.
        for walked in cms["certificates"]:
            entry = {
                "signature_algorithm": walked.get("signature_algorithm") or "unknown",
                "signature_algorithm_oid": walked.get("signature_algorithm_oid"),
                "key": _walked_key(walked.get("key")),
                "serial_hex": walked.get("serial_hex"),
                "role": "chain",
                "parse_error": walked.get("parse_error"),
            }
            fact["certificates"].append(entry)
        for position, signer in enumerate(fact["signers"]):
            cms_signers = cms.get("signer_infos") or []
            index = cms_signers[position].get("certificate_index") if position < len(cms_signers) else None
            if isinstance(index, int) and 0 <= index < len(fact["certificates"]):
                signer["certificate_index"] = index
                fact["certificates"][index]["role"] = "signer"
                if signer["key"] is None:
                    signer["key"] = fact["certificates"][index]["key"]
    for position, signer in enumerate(fact["signers"]):
        signer_cert = signer.pop("_cert", None)
        issuer_serial = signer.pop("_issuer_serial", None)
        for index, cert in enumerate(certificates):
            if signer_cert is not None:
                matched = _same_certificate(cert, signer_cert)
            else:
                matched = bool(issuer_serial and issuer_serial[1]) and _issued_as(
                    cert, issuer_serial
                )
            if matched:
                signer["certificate_index"] = index
                fact["certificates"][index]["role"] = "signer"
                if signer["key"] is None:
                    signer["key"] = fact["certificates"][index]["key"]
                break
        cms_signers = (cms or {}).get("signer_infos") or []
        if position < len(cms_signers):
            # SignerInfo.digestEncryptionAlgorithm: the OID lief's
            # encryption_algorithm names (rsaEncryption, ecdsa-with-SHA256).
            signer["digest_algorithm_oid"] = cms_signers[position].get("digest_algorithm_oid")
            signer["encryption_algorithm_oid"] = cms_signers[position].get(
                "signature_algorithm_oid"
            )
    return fact


def _append_signature(signature: object, depth: int, role: str, walk: dict) -> int | None:
    """Add one signature to the flat list and return its index there."""
    if len(walk["signatures"]) >= MAX_SIGNATURES:
        walk["truncated"] = True
        return None
    index = len(walk["signatures"])
    record: dict = {"role": role, "nesting_depth": depth}
    walk["signatures"].append(record)
    record.update(_signature_facts(signature, depth, walk))
    return index


def authenticode_algorithms(parsed_obj: object) -> dict:
    """Authenticode algorithms, key sizes and curves from lief's parses.

    Accepts a parsed lief PE binary (the ``signatures`` attribute is read)
    or a list of lief ``Signature`` objects. Every signature that signs
    the binary is one entry of ``signatures``: the primary ones (role
    "primary") and the nested ones their signers carry (role "nested",
    with ``nesting_depth``). Each entry carries every signer's digest and
    encryption algorithms with the signer certificate's key facts, and
    every certificate's signature algorithm OID with its key facts (RSA
    size in bits, EC curve) and its role, "signer" or "chain". OIDs
    outside the map record as "unknown" with the dotted OID beside them.
    """
    result: dict = {"parse_status": "absent", "signatures": [], "parse_error": None}
    signatures: list | None = None
    if isinstance(parsed_obj, list):
        signatures = parsed_obj
    elif parsed_obj is not None and hasattr(parsed_obj, "signatures"):
        try:
            raw = parsed_obj.signatures
            if raw and not isinstance(raw, list) and not hasattr(raw, "__len__"):
                raw = None
            signatures = list(raw) if raw else None
        except (AttributeError, TypeError, ValueError) as e:
            result["parse_status"] = "parse_failed"
            result["parse_error"] = type(e).__name__
            return result
    if not signatures:
        return result
    result["parse_status"] = "parsed"
    walk: dict = {"signatures": result["signatures"], "truncated": False}
    for signature in signatures:
        _append_signature(signature, 0, "primary", walk)
    if walk["truncated"]:
        result["parse_error"] = "signature_count_exceeds_cap"
    return result


def _superblob_cms_der(blob: bytes) -> bytes | None:
    """The CMS DER bytes of a SuperBlob's signature slot.

    SuperBlob layout per cs_blobs.h: magic, length, count, then an index
    of (slot type, offset) pairs. The CMS sits in a 0xfade0b01
    BlobWrapper in slot 0x10000, its DER after the 8-byte blob header.
    """
    if len(blob) < SUPERBLOB_HEADER_LEN:
        return None
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != SUPERBLOB_MAGIC or length > len(blob):
        return None
    if count > (len(blob) - SUPERBLOB_HEADER_LEN) // (2 * BLOB_HEADER_LEN):
        return None
    for index in range(count):
        if SUPERBLOB_HEADER_LEN + 8 * (index + 1) > len(blob):
            return None
        slot_type, offset = struct.unpack_from(">II", blob, SUPERBLOB_HEADER_LEN + 8 * index)
        if slot_type != CSSLOT_SIGNATURESLOT or offset + BLOB_HEADER_LEN > len(blob):
            continue
        blob_magic, blob_length = struct.unpack_from(">II", blob, offset)
        if blob_magic == CSMAGIC_BLOBWRAPPER and blob_length > BLOB_HEADER_LEN:
            # An ad-hoc signature carries an empty signature slot (length
            # 8, header only); anything past its declared end is padding.
            end = min(offset + blob_length, len(blob))
            return bytes(blob[offset + BLOB_HEADER_LEN : end])
        return None
    return None


def macho_hash_types(parsed_obj: object) -> dict:
    """CodeDirectory hash types and CMS signer algorithms for a Mach-O.

    Accepts the SuperBlob bytes (lief's ``code_signature.content``, or the
    bytes codesign_macho parsed), a codesign_macho result dict (the
    ``parse_superblob`` detail or the per-slice ``signature_summary``
    shape), or a lief Mach-O binary. Hash types are the CS_HASHTYPE codes
    (1 SHA-1, 2 SHA-256, 3 SHA-256 truncated, 4 SHA-384, xnu cs_blobs.h)
    mapped through codesign_macho's own table; every CodeDirectory,
    alternates included, contributes one record. The CMS blob of the
    signature slot, when the bytes are available, is walked for the
    signer's digest and signature algorithms and the certificate key
    facts.
    """
    result: dict = {
        "parse_status": "absent",
        "hash_types": [],
        "effective_hash_type": None,
        "cms": None,
        "parse_error": None,
    }
    blob: bytes | None = None
    directories: list[dict] = []
    summary_hash_type = None
    if _is_fat_binary(parsed_obj):
        return _fat_hash_types(parsed_obj, result)
    if isinstance(parsed_obj, (bytes, bytearray)):
        blob = bytes(parsed_obj)
    elif hasattr(parsed_obj, "has_code_signature"):
        try:
            if parsed_obj.has_code_signature and parsed_obj.code_signature is not None:
                blob = bytes(parsed_obj.code_signature.content)
        except (AttributeError, TypeError, ValueError) as e:
            result["parse_error"] = type(e).__name__
    elif isinstance(parsed_obj, dict):
        detail = parsed_obj.get("superblob") or parsed_obj
        directories = detail.get("code_directories") or []
        summary_hash_type = parsed_obj.get("hash_type")
        if not directories and summary_hash_type is None:
            result["parse_error"] = "unrecognized_shape"
            return result
    if blob is not None:
        from blint.lib.codesign_macho import parse_superblob

        try:
            detail = parse_superblob(blob)
        except Exception as e:
            # The SuperBlob reader parses the entitlements plist too, and
            # plistlib raises ExpatError (not a ValueError) on a corrupt
            # XML payload; the hash types must not take the crypto block
            # down with it.
            detail = {"parse_status": "malformed", "parse_error": type(e).__name__}
        if detail.get("parse_status") == "parsed":
            directories = detail.get("code_directories") or []
        else:
            result["parse_status"] = "malformed"
            result["parse_error"] = detail.get("parse_error") or "superblob_unparsed"
    for directory in directories:
        result["hash_types"].append(
            {
                "slot_type": directory.get("slot_type"),
                "hash_type": directory.get("hash_type"),
            }
        )
    if summary_hash_type is not None:
        result["hash_types"].append(
            {"slot_type": "code_directory", "hash_type": summary_hash_type}
        )
    if result["hash_types"]:
        result["parse_status"] = "parsed"
        strongest = [
            entry for entry in result["hash_types"] if entry["hash_type"] not in (None, "none")
        ]
        # The codesign reader's own strength order (sha384 over sha256
        # over the truncated and sha1 directories).
        best = max(
            strongest,
            key=lambda entry: CD_HASH_TYPE_RANK.get(entry["hash_type"] or "", 0),
            default=None,
        )
        result["effective_hash_type"] = best["hash_type"] if best else None
    if blob is not None:
        cms_der = _superblob_cms_der(blob)
        if cms_der is not None:
            result["cms"] = walk_cms_algorithms(cms_der)
    return result


def _is_fat_binary(parsed_obj: object) -> bool:
    """Whether the object is a lief universal (fat) Mach-O container."""
    return type(parsed_obj).__name__ == "FatBinary" and hasattr(parsed_obj, "at")


def _fat_hash_types(fat: object, result: dict) -> dict:
    """Every slice of a universal binary, each read on its own.

    Each slice carries its own SuperBlob, so the slices can disagree (one
    signed with SHA-256 alone, another with SHA-1 and SHA-256). The
    per-slice records sit under ``slices`` with the slice's CPU type and
    its offset in the file; the top-level hash types are every slice's,
    tagged with the slice index, and the CMS is the first slice's that
    carries one.
    """
    slices = []
    try:
        count = int(fat.size)
    except (AttributeError, TypeError, ValueError):
        count = 0
    for index in range(min(count, 64)):
        try:
            binary = fat.at(index)
            cpu_type = str(binary.header.cpu_type).rsplit(".", maxsplit=1)[-1]
            fat_offset = getattr(binary, "fat_offset", None)
        except (AttributeError, TypeError, ValueError):
            continue
        record = macho_hash_types(binary)
        record["slice"] = index
        record["cpu_type"] = cpu_type
        record["fat_offset"] = fat_offset
        slices.append(record)
        for entry in record["hash_types"]:
            result["hash_types"].append({**entry, "slice": index})
        if result["cms"] is None and record.get("cms"):
            result["cms"] = record["cms"]
    result["slices"] = slices
    if result["hash_types"]:
        result["parse_status"] = "parsed"
        result["effective_hash_type"] = max(
            (entry["hash_type"] for entry in result["hash_types"] if entry["hash_type"]),
            key=lambda name: CD_HASH_TYPE_RANK.get(name, 0),
            default=None,
        )
    return result


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int]]) -> int | None:
    """File offset of an RVA, given (virtual_address, virtual_size,
    pointer_to_raw_data) per section (PE/COFF specification section 3.2)."""
    for virtual_address, virtual_size, raw_pointer in sections:
        if virtual_address <= rva < virtual_address + max(virtual_size, 1):
            return raw_pointer + (rva - virtual_address)
    return None


def _cli_header_offset(data: bytes) -> int | None:
    """File offset of the IMAGE_COR20_HEADER, from the PE data directories.

    Walk: DOS header e_lfanew (MZ), PE signature, COFF header, optional
    header (PE32 magic 0x10b or PE32+ magic 0x20b), data directory index
    14, then the directory entry's RVA through the section table. Malformed
    or non-.NET input returns None.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if (
        not e_lfanew
        or e_lfanew + 24 + 96 > len(data)
        or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00"
    ):
        return None
    coff_offset = e_lfanew + 4
    if coff_offset + 20 > len(data):
        return None
    num_sections = struct.unpack_from("<H", data, coff_offset + 2)[0]
    size_of_optional_header = struct.unpack_from("<H", data, coff_offset + 16)[0]
    optional_offset = coff_offset + 20
    if size_of_optional_header < 96 or optional_offset + 96 > len(data):
        return None
    optional_magic = struct.unpack_from("<H", data, optional_offset)[0]
    if optional_magic not in (0x10B, 0x20B):
        return None
    # PE32 carries its 16 data directories from offset 0x60 of the
    # optional header; PE32+ from 0x70.
    directories_offset = optional_offset + (0x60 if optional_magic == 0x10B else 0x70)
    if directories_offset + (CLI_HEADER_DIRECTORY_INDEX + 1) * 8 > len(data):
        return None
    cli_rva, _cli_size = struct.unpack_from(
        "<II", data, directories_offset + CLI_HEADER_DIRECTORY_INDEX * 8
    )
    if not cli_rva:
        return None
    section_table = optional_offset + size_of_optional_header
    sections = []
    for index in range(num_sections):
        entry = section_table + 40 * index
        if entry + 40 > len(data):
            break
        virtual_size, virtual_address, _raw_size, raw_pointer = struct.unpack_from(
            "<IIII", data, entry + 8
        )
        sections.append((virtual_address, virtual_size, raw_pointer))
    return _rva_to_offset(cli_rva, sections)


def dotnet_strongname(data: bytes, public_key: bytes | None = None) -> dict:
    """The .NET strong-name facts of a PE image, read from its bytes.

    The CLI header's StrongNameSignatureDirectory (ECMA-335 partition II
    section 25.2.3.3) gives the signature's presence and size; an RSA
    signature is exactly modulus-length, so the size infers the key size.
    The assembly's public key blob (the Assembly table Public Key column,
    passed by the caller when the metadata reader has it) carries the
    signature ALG_ID, the hash ALG_ID and the CryptoAPI PUBLICKEYBLOB with
    its key size in bits; both fields map through CALG_IDS, unknown values
    record as "unknown".
    """
    result: dict = {
        "parse_status": "absent",
        "strongname_signature": {
            "present": False,
            "size_bytes": None,
            "inferred_key_size_bits": None,
        },
        "public_key": None,
        "cli_header_flags": None,
        "strongname_flag_set": None,
        "parse_error": None,
    }
    cli_offset = _cli_header_offset(data) if data else None
    if cli_offset is None or cli_offset + CLI_HEADER_STRONGNAME_OFFSET + 8 > len(data):
        if not data or data[:2] == b"MZ":
            # A PE image without a COM descriptor directory is simply not
            # a .NET assembly.
            result["parse_status"] = "absent"
        else:
            result["parse_status"] = "malformed"
            result["parse_error"] = "not_a_pe_image"
        return result
    result["parse_status"] = "parsed"
    result["cli_header_flags"] = struct.unpack_from(
        "<I", data, cli_offset + CLI_HEADER_FLAGS_OFFSET
    )[0]
    result["strongname_flag_set"] = bool(
        result["cli_header_flags"] & COMIMAGE_FLAGS_STRONGNAMESIGNED
    )
    signature_rva, signature_size = struct.unpack_from(
        "<II", data, cli_offset + CLI_HEADER_STRONGNAME_OFFSET
    )
    result["strongname_signature"]["present"] = bool(signature_rva and signature_size)
    if signature_size:
        result["strongname_signature"]["size_bytes"] = signature_size
        # An RSA strong-name signature is exactly modulus-length, so the
        # directory size infers the key size. The public key blob, when the
        # caller has it, is the exact answer.
        result["strongname_signature"]["inferred_key_size_bits"] = signature_size * 8
    if public_key:
        result["public_key"] = _public_key_blob_facts(public_key)
    return result


def _public_key_blob_facts(blob: bytes) -> dict:
    """Algorithm and key size from a .NET assembly public key blob.

    Layout (ECMA-335 partition II, Assembly table Public Key column;
    confirmed against SDK assemblies): signature ALG_ID (4, little-endian),
    hash ALG_ID (4), key blob byte count (4), then the CryptoAPI
    PUBLICKEYBLOB whose RSAPUBKEY carries magic "RSA1" (public) or "RSA2"
    (private) and the key size in bits. Non-RSA keys record their ALG_ID
    names without a size guess.
    """
    facts: dict = {
        "signature_algorithm": "unknown",
        "signature_algorithm_id": None,
        "hash_algorithm": "unknown",
        "hash_algorithm_id": None,
        "key_size_bits": None,
        "kind": None,
        "parse_error": None,
    }
    if len(blob) < PUBLICKEYBLOB_HEADER_SIZE:
        facts["parse_error"] = "blob_too_short"
        return facts
    signature_alg_id, hash_alg_id, key_blob_size = struct.unpack_from("<III", blob, 0)
    facts["signature_algorithm_id"] = f"0x{signature_alg_id:04x}"
    facts["hash_algorithm_id"] = f"0x{hash_alg_id:04x}"
    facts["signature_algorithm"] = CALG_IDS.get(signature_alg_id, "unknown")
    facts["hash_algorithm"] = CALG_IDS.get(hash_alg_id, "unknown")
    if key_blob_size > len(blob) - PUBLICKEYBLOB_HEADER_SIZE:
        facts["parse_error"] = "key_blob_size_beyond_input"
        key_blob_size = len(blob) - PUBLICKEYBLOB_HEADER_SIZE
    key_blob = blob[PUBLICKEYBLOB_HEADER_SIZE : PUBLICKEYBLOB_HEADER_SIZE + key_blob_size]
    magic_offset = RSAPUBKEY_MAGIC_OFFSET
    if len(key_blob) < magic_offset + 4:
        return facts
    magic = key_blob[magic_offset : magic_offset + 4]
    if magic in RSA_MAGICS:
        facts["kind"] = "rsa"
        if len(key_blob) >= RSAPUBKEY_BITLEN_OFFSET + 4:
            facts["key_size_bits"] = struct.unpack_from("<I", key_blob, RSAPUBKEY_BITLEN_OFFSET)[0]
    else:
        facts["kind"] = "unknown"
    return facts


def msix_signature(file_bytes: bytes) -> dict:
    """Signature algorithms of an ``AppxSignature.p7x`` blob.

    The p7x format is the four-byte ``PKCX`` magic ahead of a DER PKCS#7
    ContentInfo (msix.py reads the same blob for signer names). The DER is
    walked with the shared CMS walker: content type, digest algorithms,
    per-signer digest and signature algorithms, and the certificate keys
    (RSA size in bits, EC named curve). Unknown OIDs record as "unknown".
    """
    result: dict = {"parse_status": "absent", "parse_error": None}
    if not file_bytes:
        return result
    if file_bytes[:4] != P7X_MAGIC:
        result["parse_status"] = "malformed"
        result["parse_error"] = "missing_p7x_magic"
        return result
    der = bytes(file_bytes[4:])
    if not der:
        result["parse_status"] = "malformed"
        result["parse_error"] = "empty_content_info"
        return result
    walked = walk_cms_algorithms(der)
    result.update(walked)
    result["parse_status"] = "malformed" if walked.get("parse_error") else "parsed"
    return result

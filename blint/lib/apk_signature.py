"""The APK Signing Block and the v4 signature file (.idsig).

An APK is a zip; the v2, v3 and v3.1 signature schemes live in a block the
signing tools write between the zip entries and the central directory,
``APK Sig Block 42``: a 64-bit block size, ID-value pairs, the size again
and a 16-byte magic. The v1 (JAR) scheme signs files inside the archive's
``META-INF`` directory and needs no block. The v4 scheme signs the zip's
content digests into a separate ``.idsig`` file beside the APK.

The length conventions are the ones AOSP's apksig library reads
(``ApkSigningBlockUtils.getLengthPrefixedSlice`` and the pair walker):
every u32 length inside the signer records counts the bytes that follow
it, never the four length bytes themselves, while each ID-value pair's
u64 counts the u32 ID and the value together, and the block's own u64
sizes exclude the leading field and cover everything up to and
including the trailing size and magic. Every length is read as an upper
bound and checked against the bytes actually present, never trusted: a
truncated or hand-built block reports itself unreadable instead of
raising, and no certificate or key material leaves this module beyond
counts and the DER the scheme's own records contain (the signing
certificate is public key material; nothing in an APK signature is
private).
"""

import struct

from blint.lib.kernel_signature import Asn1Error, certificate_der_facts, der_read, spki_key_info

_BLOCK_MAGIC = b"APK Sig Block 42"
_EOCD_MAGIC = b"PK\x05\x06"
_MAX_BLOCK_SIZE = 1 << 30  # one gigabyte; the zip is smaller than this
_EOCD_MIN_SIZE = 22
_EOCD_MAX_COMMENT = 0xFFFF
# Certificates whose key facts are read per signer; the rest are counted.
MAX_CERTIFICATES_READ = 16

# The scheme IDs the format assigns (Android source, apksig SchemeV2BlockID
# and constants of the same shape for v3 and v3.1).
SCHEME_V2_ID = 0x7109871A
SCHEME_V3_ID = 0xF05368C0
SCHEME_V3_1_ID = 0x1B93AD61

# Signature algorithm identifiers of the v2/v3/v4 signers, with what each
# one signs with (apksig SignatureAlgorithm: the 0x0101-0x0301 ranges and
# the verity range 0x0421-0x0425). The identifier pins the digest and the
# key family, never the key size or the curve: apksig picks ECDSA with
# SHA-256 for EC keys up to 256 bits and ECDSA with SHA-512 above that
# (P-384 and P-521 both sign as 0x0202), and RSA keys of any size share
# 0x0103. The size and the curve come from the signer's public key.
SIGNATURE_ALGORITHMS: dict[int, dict] = {
    0x0101: {"signature": "RSASSA-PSS", "digest": "SHA-256", "salt": 32},
    0x0102: {"signature": "RSASSA-PSS", "digest": "SHA-512", "salt": 64},
    0x0103: {"signature": "RSASSA-PKCS1", "digest": "SHA-256"},
    0x0104: {"signature": "RSASSA-PKCS1", "digest": "SHA-512"},
    0x0201: {"signature": "ECDSA", "digest": "SHA-256"},
    0x0202: {"signature": "ECDSA", "digest": "SHA-512"},
    0x0301: {"signature": "DSA", "digest": "SHA-256"},
    # The verity padding algorithms sign the root hash of the Merkle tree
    # the installed block map carries, not the archive bytes.
    0x0421: {"signature": "RSASSA-PKCS1", "digest": "SHA-256", "verity": True},
    0x0422: {"signature": "RSASSA-PKCS1", "digest": "SHA-512", "verity": True},
    0x0423: {"signature": "ECDSA", "digest": "SHA-256", "verity": True},
    0x0424: {"signature": "ECDSA", "digest": "SHA-512", "verity": True},
    0x0425: {"signature": "DSA", "digest": "SHA-256", "verity": True},
}

# The v4 hashing info's algorithm and block size codes (apksig
# V4Signature: HASHING_ALGORITHM_SHA256 = 1, LOG2_BLOCK_SIZE_4096_BYTES).
V4_HASH_ALGORITHMS = {1: "SHA-256"}


def _read_u32(data: bytes, offset: int) -> int | None:
    if offset + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, offset)[0]


def _find_eocd(data: bytes) -> int | None:
    """The end of central directory record's offset, or None.

    The record is 22 bytes plus a comment whose u16 length it carries; a
    candidate counts only when that length reaches the end of the file
    exactly, so the magic bytes inside a comment do not pass for the
    record (apksig ZipUtils.findZipEndOfCentralDirectoryRecord reads the
    same way).
    """
    if len(data) < _EOCD_MIN_SIZE:
        return None
    lowest = max(0, len(data) - _EOCD_MIN_SIZE - _EOCD_MAX_COMMENT)
    position = len(data) - _EOCD_MIN_SIZE
    while position >= lowest:
        position = data.rfind(_EOCD_MAGIC, lowest, position + 4)
        if position < 0:
            return None
        comment_length = struct.unpack_from("<H", data, position + 20)[0]
        if position + _EOCD_MIN_SIZE + comment_length == len(data):
            return position
        position -= 1
    return None


def find_signing_block(data: bytes) -> tuple[int, int] | None:
    """The byte range of the signing block, or None when there is none.

    The range covers the whole block: the leading 64-bit size field, the
    ID-value pairs, and ends before the trailing size field and the 16-byte
    magic. The end of central directory record names the central directory's
    offset; the block's footer sits 24 bytes before it. The EOCD itself is
    found from the end of the file, allowing for the archive comment.
    """
    eocd_offset = _find_eocd(data)
    if eocd_offset is None:
        return None
    cd_offset = struct.unpack_from("<I", data, eocd_offset + 16)[0]
    if cd_offset < 32 or cd_offset > len(data):
        return None
    footer_start = cd_offset - 24
    if footer_start < 0:
        return None
    block_size = struct.unpack_from("<Q", data, footer_start)[0]
    if data[footer_start + 8 : footer_start + 24] != _BLOCK_MAGIC:
        return None
    if block_size > _MAX_BLOCK_SIZE or block_size + 8 > cd_offset:
        return None
    block_start = cd_offset - 8 - block_size
    if block_start < 0:
        return None
    leading_size = struct.unpack_from("<Q", data, block_start)[0]
    if leading_size != block_size:
        return None
    return block_start, footer_start


def _length_prefixed(data: bytes, offset: int) -> tuple[bytes, int] | None:
    """One u32-length-prefixed record, with the offset past it.

    The length counts the payload bytes alone, the way AOSP's
    ``getLengthPrefixedSlice`` reads every length in the signer records.
    An unbounded length names nothing.
    """
    length = _read_u32(data, offset)
    if length is None or offset + 4 + length > len(data):
        return None
    return data[offset + 4 : offset + 4 + length], offset + 4 + length


def _algorithm_record(algorithm_id: int) -> dict:
    """One signature algorithm ID as the table names it, or unknown."""
    info = SIGNATURE_ALGORITHMS.get(algorithm_id)
    if not info:
        return {"id": f"0x{algorithm_id:04x}", "algorithm": "unknown", "digest": "unknown"}
    record = {
        "id": f"0x{algorithm_id:04x}",
        "algorithm": info["signature"],
        "digest": info["digest"],
    }
    if info.get("verity"):
        record["verity"] = True
    return record


def _algorithm_records(entries: bytes) -> tuple[list[dict], bool]:
    """The algorithm-ID records of a digests or signatures sequence.

    Each entry is a length-prefixed record whose payload is the u32
    algorithm ID followed by a length-prefixed value, the format's own
    nesting (a signature or a digest is itself length-prefixed as a
    whole). The second return says whether the whole sequence parsed.
    """
    records: list[dict] = []
    offset = 0
    while offset < len(entries):
        entry = _length_prefixed(entries, offset)
        if entry is None:
            return records, False
        record_bytes, offset = entry
        algorithm_id = _read_u32(record_bytes, 0)
        if algorithm_id is None or _length_prefixed(record_bytes, 4) is None:
            return records, False
        records.append(_algorithm_record(algorithm_id))
    return records, True


def _certificates(certificates: bytes | None) -> tuple[int, list[dict]] | None:
    """The certificates of a signed-data record: the count and the key
    facts of the first few, each read from its own DER.

    The sequence is length-prefixed X.509 DER certificates (apksig
    ``readCertificates``); a record that runs past the sequence makes the
    whole list unreadable rather than a shorter one.
    """
    if certificates is None:
        return None
    count = 0
    facts: list[dict] = []
    offset = 0
    while offset < len(certificates):
        record = _length_prefixed(certificates, offset)
        if record is None:
            return None
        certificate, offset = record
        if len(facts) < MAX_CERTIFICATES_READ:
            facts.append(certificate_der_facts(certificate))
        count += 1
    return count, facts


def public_key_facts(spki_der: bytes) -> dict:
    """Key type, size and curve of a DER SubjectPublicKeyInfo.

    The v2, v3 and v4 signer records carry the signer's public key in
    this encoding (X.509 SubjectPublicKeyInfo, header included). A key
    that does not parse records ``parse_error`` and no size.
    """
    facts: dict = {"key_type": "unknown", "key_size_bits": None, "curve": None, "oid": None}
    try:
        tag, content, _ = der_read(spki_der, 0, len(spki_der))
        if tag != 0x30:
            raise Asn1Error("SubjectPublicKeyInfo is not a SEQUENCE")
        facts.update(spki_key_info(content))
        facts["parse_error"] = None
    except Asn1Error as e:
        facts["parse_error"] = f"asn1:{e}"
    return facts


def parse_signer_sequence(sequence: bytes, sdk_bounds: bool = False) -> list[dict]:
    """The signers of one scheme block, each with its algorithms and keys.

    The pair value is a length-prefixed sequence of length-prefixed signer
    records. A v2 signer holds, in order: signed data
    (length-prefixed), signatures (length-prefixed) and a public key
    (length-prefixed SubjectPublicKeyInfo); the v3 and v3.1 records carry
    their SDK rotation bounds, two u32s, between the signed data and the
    signatures. The signed data carries the digests and the certificate
    list, each again length-prefixed. The signatures, the certificates and
    the public key are read independently, so one unreadable field leaves
    the others' evidence standing. Anything that does not parse marks the
    signer unreadable rather than guessing.
    """
    signers: list[dict] = []
    outer = _length_prefixed(sequence, 0)
    if outer is None:
        return [{"parse_status": "malformed"}]
    payload, _ = outer
    offset = 0
    while offset < len(payload):
        record = _length_prefixed(payload, offset)
        if record is None:
            signers.append({"parse_status": "malformed"})
            break
        signer_data, offset = record
        signer: dict = {
            "parse_status": "parsed",
            "signature_algorithms": [],
            "certificate_count": 0,
            "certificates": [],
            "public_key": None,
        }
        signers.append(signer)
        signed_data = _length_prefixed(signer_data, 0)
        if signed_data is None:
            signer["parse_status"] = "malformed"
            continue
        after_signed = signed_data[1]
        if sdk_bounds:
            # The rotation bounds the v3 signer record carries between
            # its signed data and its signatures.
            min_sdk = _read_u32(signer_data, after_signed)
            max_sdk = _read_u32(signer_data, after_signed + 4)
            if min_sdk is None or max_sdk is None:
                signer["parse_status"] = "malformed"
                continue
            signer["min_sdk"] = min_sdk
            signer["max_sdk"] = max_sdk
            after_signed += 8
        signatures = _length_prefixed(signer_data, after_signed)
        if signatures is None:
            signer["parse_status"] = "malformed"
            continue
        signature_records, signatures_ok = _algorithm_records(signatures[0])
        signer["signature_algorithms"] = signature_records
        if not signatures_ok:
            signer["parse_status"] = "malformed"
        public_key = _length_prefixed(signer_data, signatures[1])
        if public_key is None:
            signer["parse_status"] = "malformed"
        else:
            signer["public_key"] = public_key_facts(public_key[0])
        digests = _length_prefixed(signed_data[0], 0)
        certificates = (
            _length_prefixed(signed_data[0], digests[1]) if digests is not None else None
        )
        read = _certificates(certificates[0] if certificates else None)
        if read is None:
            signer["parse_status"] = "malformed"
        else:
            signer["certificate_count"], signer["certificates"] = read
    return signers


def parse_signing_block(data: bytes) -> dict:
    """The signature schemes an APK carries, as the crypto block reads them.

    The v1 (JAR) scheme is not readable from the zip container's raw bytes
    without unpacking META-INF entries; the caller passes those names in
    when it has them, through ``jar_entries``. ``block_offset`` is where
    the block's leading size field sits in the file. A scheme ID that
    appears twice counts once, the first pair, the one apksig's
    ``findApkSignatureSchemeBlock`` returns; the repeats are listed in
    ``duplicate_ids`` and mark the block malformed.
    """
    result: dict = {
        "available": False,
        "parse_status": "absent",
        "schemes": [],
    }
    span = find_signing_block(data)
    if not span:
        return result
    block_start, footer_start = span
    result["available"] = True
    result["parse_status"] = "parsed"
    result["block_offset"] = block_start
    block = data[block_start:footer_start]
    # The pairs sit between the leading size field and the trailing size
    # and magic, each a u64 length (the u32 ID and the value) and the ID.
    offset = 8
    parsed_any_signer = False
    seen: set[int] = set()
    duplicates: list[str] = []
    while offset < len(block):
        if offset + 12 > len(block):
            result["parse_status"] = "malformed"
            break
        pair_size = struct.unpack_from("<Q", block, offset)[0]
        if pair_size < 4 or pair_size > len(block) - offset - 8:
            result["parse_status"] = "malformed"
            break
        pair_id = struct.unpack_from("<I", block, offset + 8)[0]
        value = block[offset + 12 : offset + 8 + pair_size]
        offset += 8 + pair_size
        scheme = {SCHEME_V2_ID: "v2", SCHEME_V3_ID: "v3", SCHEME_V3_1_ID: "v3.1"}.get(pair_id)
        if not scheme:
            continue
        if pair_id in seen:
            duplicates.append(f"0x{pair_id:08x}")
            result["parse_status"] = "malformed"
            continue
        seen.add(pair_id)
        signers = parse_signer_sequence(value, sdk_bounds=scheme != "v2")
        if any(s.get("parse_status") != "parsed" for s in signers) or not signers:
            result["parse_status"] = "malformed"
        parsed_any_signer = parsed_any_signer or any(
            s.get("parse_status") == "parsed" for s in signers
        )
        result["schemes"].append(
            {
                "scheme": scheme,
                "id": f"0x{pair_id:08x}",
                "signers": signers,
            }
        )
    if duplicates:
        result["duplicate_ids"] = duplicates
    if result["schemes"] and not parsed_any_signer:
        result["parse_status"] = "malformed"
    return result


def parse_v1_signatures(jar_entries: list[str]) -> dict:
    """Whether the archive carries JAR signatures, from its entry names.

    The v1 scheme is manifest-first: a ``META-INF/MANIFEST.MF`` signed by
    ``META-INF/<alias>.SF`` and ``.RSA``/``.DSA``/``.EC`` blocks. The entry
    names alone tell which signature format the archive was signed with;
    the digest algorithms live in the block contents, which the caller
    reads when the entries are available.
    """
    result: dict = {"scheme": "v1", "available": False, "signature_files": []}
    extensions = {".RSA": "RSASSA-PKCS1", ".DSA": "DSA", ".EC": "ECDSA"}
    normalized_entries = [(entry.replace("\\", "/").upper(), entry) for entry in jar_entries or []]
    for normalized, entry in normalized_entries:
        if not normalized.startswith("META-INF/"):
            continue
        for extension, algorithm in extensions.items():
            if normalized.endswith(extension):
                result["available"] = True
                result["signature_files"].append({"entry": entry, "algorithm": algorithm})
    if any(normalized.startswith("META-INF/MANIFEST.MF") for normalized, _ in normalized_entries):
        if result["signature_files"]:
            result["digest_manifest"] = "META-INF/MANIFEST.MF"
    return result


def parse_idsig(data: bytes) -> dict:
    """The v4 signature file beside an APK, read defensively.

    The format has no magic (apksig ``V4Signature``): a little-endian
    version u32 leads, then the hashing info and the signing info, each
    u32-length-prefixed, then the Merkle tree, length-prefixed too. The
    hashing info is the hash algorithm (u32, 1 for SHA-256), the log2 of
    the block size (one byte), the salt and the root hash (both
    length-prefixed). The signing info is the APK digest, the signer's
    certificate, the additional data and the public key (each
    length-prefixed), the signature algorithm ID (u32, the v2/v3 table)
    and the signature; version 2 may follow it with further signing-info
    blocks, which are not read.
    """
    result: dict = {"available": bool(data), "parse_status": "absent"}
    if not data:
        return result
    result["parse_status"] = "malformed"
    version = _read_u32(data, 0)
    if version is None or version not in (1, 2):
        return result
    result["version"] = version
    hashing = _length_prefixed(data, 4)
    if hashing is None:
        return result
    signing = _length_prefixed(data, hashing[1])
    if signing is None:
        return result
    result["hashing_info_size"] = len(hashing[0])
    result["signing_info_size"] = len(signing[0])
    tree = _length_prefixed(data, signing[1])
    if tree is None or tree[1] != len(data):
        return result
    result["merkle_tree_size"] = len(tree[0])
    hashing_info = _v4_hashing_info(hashing[0])
    signing_info = _v4_signing_info(signing[0])
    if hashing_info is None or signing_info is None:
        return result
    result.update(hashing_info)
    result.update(signing_info)
    result["parse_status"] = "parsed"
    return result


def _v4_hashing_info(chunk: bytes) -> dict | None:
    """The hash algorithm and block size of a v4 hashing info chunk."""
    algorithm = _read_u32(chunk, 0)
    if algorithm is None or len(chunk) < 5:
        return None
    salt = _length_prefixed(chunk, 5)
    root_hash = _length_prefixed(chunk, salt[1]) if salt else None
    if root_hash is None or root_hash[1] != len(chunk):
        return None
    log2_block_size = chunk[4]
    return {
        "hash_algorithm": V4_HASH_ALGORITHMS.get(algorithm, "unknown"),
        "hash_algorithm_id": algorithm,
        "block_size": 1 << log2_block_size if log2_block_size < 32 else None,
        "root_hash_size": len(root_hash[0]),
    }


def _v4_signing_info(chunk: bytes) -> dict | None:
    """The signature algorithm, certificate and key of a v4 signing info."""
    offset = 0
    fields = []
    for _ in range(4):  # apkDigest, certificate, additionalData, publicKey
        field = _length_prefixed(chunk, offset)
        if field is None:
            return None
        fields.append(field[0])
        offset = field[1]
    algorithm_id = _read_u32(chunk, offset)
    if algorithm_id is None or _length_prefixed(chunk, offset + 4) is None:
        return None
    return {
        "signature_algorithms": [_algorithm_record(algorithm_id)],
        "certificates": [certificate_der_facts(fields[1])],
        "public_key": public_key_facts(fields[3]),
    }

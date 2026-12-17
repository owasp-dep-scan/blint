"""Parser for Linux kernel module signatures and a bounded CMS/DER walker.

A signed kernel module ends with, in order: the module data, the PKCS#7
message, a 12-byte ``module_signature`` information block and the marker
``~Module signature appended~\\n``. The loader finds the marker at the end
of the file, truncates it, reads the trailer off the new end and takes
``sig_len`` bytes of PKCS#7 from before the trailer (kernel/module/signing.c,
``mod_verify_sig``, and include/uapi/linux/module_signature.h).

The trailer is 12 bytes: algorithm (1), hash (1), key identifier type (1),
signer name length (1), key identifier length (1), padding (3) and the
big-endian ``sig_len`` (4). Every length is read as an upper bound and
checked against the bytes actually present; a truncated or malformed
trailer records ``parse_status`` "malformed" and never raises.

The PKCS#7 message is walked as DER with the helpers in this module: the
CMS ContentInfo content type OID, the SignedData digestAlgorithms OIDs and
each SignerInfo's digestAlgorithm and digestEncryptionAlgorithm OIDs, plus
the certificate key facts (RSA modulus size, EC named curve). OIDs outside
the small map below are recorded as "unknown", never guessed.

This parser reports what the module claims; it does not verify the
signature (that is the kernel's job, with the module's own keyring).
"""

import struct

# include/uapi/linux/module_signature.h. In stripped ARM and x86-64
# modules the tilde byte is rare enough to scan for.
MODULE_SIGNATURE_MARKER = b"~Module signature appended~\n"
TRAILER_SIZE = 12
MAX_CMS_BYTES = 16 * 1024 * 1024
# Nesting ceiling for the recursive DER walkers. Real CMS messages nest a
# handful of levels; the cap keeps hostile nesting from becoming a
# RecursionError that the callers' exception tuples do not catch.
MAX_BER_DEPTH = 32
MAX_CERTIFICATES = 16
MAX_SIGNER_INFOS = 16
MAX_DIGEST_ALGORITHMS = 16

# enum pkey_algo (include/crypto/public_key.h as it stood when the trailer
# byte was defined, kernel v4.4; kmod's libkmod-signature.c carries the same
# table copied from the 3.7 sources). Modern producers leave the byte zero:
# sign-file.c writes only the id_type field, and kernel/module/signing.c
# rejects a nonzero algo byte for PKCS#7 signatures.
PKEY_ALGO_NAMES = {0: "dsa", 1: "rsa"}

# enum hash_algo (include/uapi/linux/hash_info.h) with the names kmod's
# libkmod-signature.c prints for each value. Like the algo byte, the hash
# byte must be zero for a PKCS#7 signature to load.
HASH_ALGO_NAMES = {
    0: "md4",
    1: "md5",
    2: "sha1",
    3: "rmd160",
    4: "sha256",
    5: "sha384",
    6: "sha512",
    7: "sha224",
    8: "rmd128",
    9: "rmd256",
    10: "rmd320",
    11: "wp256",
    12: "wp384",
    13: "wp512",
    14: "tgr128",
    15: "tgr160",
    16: "tgr192",
    17: "sm3",
    18: "streebog256",
    19: "streebog512",
    20: "sha3-256",
    21: "sha3-384",
    22: "sha3-512",
}

# enum pkey_id_type (include/crypto/public_key.h; kmod libkmod-signature.c).
# The uapi header names MODULE_SIGNATURE_TYPE_PKCS7 = 2 for the same slot.
PKEY_ID_TYPE_NAMES = {0: "pgp", 1: "x509", 2: "pkcs7"}

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"  # RFC 5652 section 4
OID_DATA = "1.2.840.113549.1.7.1"

# Digest algorithm OIDs. RFC 3370 section 2.1 (SHA-1, MD5), RFC 5754
# (SHA-2 family), GM/T 0006 (SM3).
DIGEST_OIDS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "2.16.840.1.101.3.4.2.4": "sha224",
    "1.2.840.113549.2.5": "md5",
    "1.2.156.10197.1.401": "sm3",
}

# Public-key and signature algorithm OIDs. RFC 8017 appendix A.2
# (rsaEncryption, RSASSA-PSS), RFC 3370 section 2.2 (md5/sha1WithRSA),
# RFC 4055 (sha224/384/512WithRSA), RFC 5758 section 3 (ECDSA, DSA-SHA-256),
# X9.57 (DSA, dsa-with-sha1).
SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassa-pss",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.10040.4.1": "dsa",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
    "1.2.840.10045.2.1": "ecPublicKey",
    "1.2.840.10045.4.1": "ecdsa-with-sha1",
    "1.2.840.10045.4.3.2": "ecdsa-with-sha256",
    "1.2.840.10045.4.3.3": "ecdsa-with-sha384",
    "1.2.840.10045.4.3.4": "ecdsa-with-sha512",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    "1.2.156.10197.1.501": "sm2-with-sm3",
}

# Named curves of RFC 5480 section 2.1.1 (SECG and ANSI X9.62 names).
EC_CURVE_OIDS = {
    "1.2.840.10045.3.1.7": ("prime256v1", 256),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.132.0.33": ("secp224r1", 224),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    # RFC 5639 section 4.1 (brainpool) and GM/T 0006 (SM2).
    "1.3.36.3.3.2.8.1.1.1": ("brainpoolP160r1", 160),
    "1.3.36.3.3.2.8.1.1.2": ("brainpoolP160t1", 160),
    "1.3.36.3.3.2.8.1.1.3": ("brainpoolP192r1", 192),
    "1.3.36.3.3.2.8.1.1.4": ("brainpoolP192t1", 192),
    "1.3.36.3.3.2.8.1.1.5": ("brainpoolP224r1", 224),
    "1.3.36.3.3.2.8.1.1.6": ("brainpoolP224t1", 224),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256),
    "1.3.36.3.3.2.8.1.1.8": ("brainpoolP256t1", 256),
    "1.3.36.3.3.2.8.1.1.9": ("brainpoolP320r1", 320),
    "1.3.36.3.3.2.8.1.1.10": ("brainpoolP320t1", 320),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.12": ("brainpoolP384t1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
    "1.3.36.3.3.2.8.1.1.14": ("brainpoolP512t1", 512),
    "1.2.156.10197.1.301": ("sm2", 256),
}

# RSA key OIDs whose subjectPublicKey is an RSAPublicKey (RFC 8017
# appendix A.1.1): rsaEncryption and the RSASSA-PSS key of RFC 4055.
RSA_KEY_OIDS = ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10")
OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"  # RFC 5280 section 4.2.1.2


class Asn1Error(ValueError):
    """Raised when a DER structure cannot be walked safely."""


def der_read(data: bytes, pos: int, end: int, depth: int = 0) -> tuple[int, bytes, int]:
    """Read one DER TLV; returns (tag, content, next_pos).

    Handles the definite and indefinite (0x80, terminated by 00 00) length
    forms. Raises :class:`Asn1Error` on truncation or nesting beyond
    ``MAX_BER_DEPTH``. Never reads past ``end``.
    """
    if depth > MAX_BER_DEPTH:
        raise Asn1Error("der nesting exceeds cap")
    if pos + 2 > end:
        raise Asn1Error("truncated TLV header")
    tag = data[pos]
    length_byte = data[pos + 1]
    pos += 2
    if length_byte < 0x80:
        length = length_byte
        if pos + length > end:
            raise Asn1Error("truncated definite-length content")
        return tag, data[pos : pos + length], pos + length
    if length_byte == 0x80:
        content_start = pos
        while True:
            if pos + 2 > end:
                raise Asn1Error("unterminated indefinite length")
            if data[pos] == 0 and data[pos + 1] == 0:
                return tag, data[content_start:pos], pos + 2
            _, _, pos = der_read(data, pos, end, depth + 1)
    num_octets = length_byte & 0x7F
    if num_octets > 4 or pos + num_octets > end:
        raise Asn1Error("unsupported or truncated long-form length")
    length = int.from_bytes(data[pos : pos + num_octets], "big")
    pos += num_octets
    if pos + length > end:
        raise Asn1Error("truncated long-form content")
    return tag, data[pos : pos + length], pos + length


def der_oid_decode(content: bytes) -> str:
    """Decode an OBJECT IDENTIFIER value into dotted-decimal form.

    RFC 2578 section 3.5: the first subidentifier combines the first two
    arcs (x*40+y, so arc 2 values offset by 80), and any subidentifier may
    span several base-128 bytes.
    """
    if not content:
        raise Asn1Error("empty OID")
    components: list[int] = []
    value = 0
    for byte in content:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            components.append(value)
            value = 0
    if value or not components:
        raise Asn1Error("truncated OID component")
    first = components.pop(0)
    if first < 40:
        parts = ["0", str(first)]
    elif first < 80:
        parts = ["1", str(first - 40)]
    else:
        parts = ["2", str(first - 80)]
    return ".".join(parts + [str(component) for component in components])


def der_algorithm_identifier(content: bytes) -> str:
    """The OID of one AlgorithmIdentifier, as a name.

    AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER,
    parameters ANY OPTIONAL } (RFC 5280 section 4.1.1.2). ``content`` is
    the SEQUENCE's own content, the TLV header already consumed. Unknown
    OIDs map to "unknown"; the caller carries the raw OID alongside when
    it matters.
    """
    oid_tag, oid_value, _ = der_read(content, 0, len(content))
    if oid_tag != 0x06:
        raise Asn1Error("algorithm identifier without OID")
    return der_oid_decode(oid_value)


def spki_key_info(spki_content: bytes) -> dict:
    """Key type, size and curve from one SubjectPublicKeyInfo content.

    SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
    subjectPublicKey BIT STRING } (RFC 5280 section 4.1.2.7). ``spki_content``
    is the SEQUENCE's own content, the TLV header already consumed. For RSA
    the bit string carries an RSAPublicKey SEQUENCE (RFC 8017 section A.1.1)
    and the modulus length is the key size in bits. For an EC key the
    algorithm parameters name the curve (RFC 5480 section 2.1.1). Anything
    else is recorded as its OID with no size guess.
    """
    info: dict = {"key_type": "unknown", "key_size_bits": None, "curve": None, "oid": None}
    pos = 0
    end = len(spki_content)
    oid = None
    parameters_tag: int | None = None
    parameters: bytes | None = None
    key_bits: bytes | None = None
    while pos < end:
        tag, field, pos = der_read(spki_content, pos, end)
        if tag == 0x30 and oid is None:
            # AlgorithmIdentifier content: the OID first, then parameters.
            # The parameters TLV's content and tag are kept: for a named
            # curve the tag is 0x06 (an OBJECT IDENTIFIER), NULL is 0x05
            # and a SEQUENCE is 0x30.
            field_pos = 0
            field_end = len(field)
            while field_pos < field_end:
                alg_tag, alg_field, field_pos = der_read(field, field_pos, field_end)
                if alg_tag == 0x06 and oid is None:
                    oid = der_oid_decode(alg_field)
                elif parameters is None:
                    parameters_tag = alg_tag
                    parameters = alg_field
        elif tag == 0x03 and key_bits is None:
            if not field:
                raise Asn1Error("empty BIT STRING")
            key_bits = field[1:]  # the leading byte counts unused bits; DER keys use 0
    if oid is None:
        raise Asn1Error("SubjectPublicKeyInfo without algorithm OID")
    info["oid"] = oid
    if oid in RSA_KEY_OIDS and key_bits is not None:
        info["key_type"] = "rsa"
        seq_tag, rsa_key, _ = der_read(key_bits, 0, len(key_bits))
        if seq_tag != 0x30:
            raise Asn1Error("RSAPublicKey is not a SEQUENCE")
        int_tag, modulus, _ = der_read(rsa_key, 0, len(rsa_key))
        if int_tag != 0x02:
            raise Asn1Error("RSAPublicKey without modulus")
        info["key_size_bits"] = int.from_bytes(modulus, "big").bit_length()
    elif oid == "1.2.840.10045.2.1":
        info["key_type"] = "ec"
        if parameters is not None and parameters_tag == 0x06:
            # namedCurve: the parameters carry the curve OID's
            # subidentifier bytes (RFC 5480 section 2.1.1).
            curve_oid = der_oid_decode(parameters)
            info["curve_oid"] = curve_oid
            curve = EC_CURVE_OIDS.get(curve_oid)
            if curve:
                info["curve"] = curve[0]
                info["key_size_bits"] = curve[1]
    elif oid in ("1.3.101.112", "1.3.101.113"):
        info["key_type"] = "eddsa"
        info["key_size_bits"] = 256 if oid == "1.3.101.112" else 456
    elif oid == "1.2.840.10040.4.1":
        info["key_type"] = "dsa"
    return info


def _certificate_facts(certificate_content: bytes) -> dict:
    """Signature algorithm and key facts from one X.509 Certificate content.

    Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
    signatureValue } (RFC 5280 section 4.1). ``certificate_content`` is the
    outer SEQUENCE's content, its TLV header already consumed. The
    signature algorithm is the AlgorithmIdentifier SEQUENCE inside
    TBSCertificate (the first after the optional [0] version and the
    serialNumber INTEGER) and the outer one carries the same value.
    subjectPublicKeyInfo is the fifth SEQUENCE. The serial number, the
    issuer Name and the subjectKeyIdentifier extension identify the
    certificate a SignerInfo's sid names (RFC 5652 section 5.3).
    """
    out: dict = {
        "signature_algorithm": None,
        "signature_algorithm_oid": None,
        "key": None,
        "serial_hex": None,
        "subject_key_identifier_hex": None,
        "parse_error": None,
    }
    try:
        tag, tbs, _ = der_read(certificate_content, 0, len(certificate_content))
        if tag != 0x30:
            raise Asn1Error("Certificate is not a SEQUENCE")
        sig_alg = _nth_sequence_content(tbs, 1)
        if sig_alg is not None:
            oid = der_algorithm_identifier(sig_alg)
            out["signature_algorithm_oid"] = oid
            out["signature_algorithm"] = SIGNATURE_OIDS.get(oid, "unknown")
        identity = _tbs_identity(tbs)
        out["serial_hex"] = identity["serial_hex"]
        out["subject_key_identifier_hex"] = identity["subject_key_identifier_hex"]
        out["_issuer"] = identity["issuer"]
        spki = _nth_sequence_content(tbs, 5)
        if spki is not None:
            out["key"] = spki_key_info(spki)
    except Asn1Error as e:
        out["parse_error"] = f"asn1:{e}"
    return out


def certificate_der_facts(certificate_der: bytes) -> dict:
    """The facts of :func:`_certificate_facts` for a whole DER certificate.

    The input is the complete encoding, outer SEQUENCE header included
    (what lief's ``x509.raw`` and an APK signer's certificate list hold).
    """
    try:
        tag, content, _ = der_read(certificate_der, 0, len(certificate_der))
        if tag != 0x30:
            raise Asn1Error("Certificate is not a SEQUENCE")
    except Asn1Error as e:
        return {
            "signature_algorithm": None,
            "signature_algorithm_oid": None,
            "key": None,
            "serial_hex": None,
            "subject_key_identifier_hex": None,
            "parse_error": f"asn1:{e}",
        }
    facts = _certificate_facts(content)
    facts.pop("_issuer", None)
    return facts


def _tbs_identity(tbs: bytes) -> dict:
    """The serialNumber, the issuer Name bytes and the subjectKeyIdentifier
    of one TBSCertificate content (RFC 5280 sections 4.1.2.2, 4.1.2.4 and
    4.2.1.2)."""
    identity: dict = {"serial_hex": None, "issuer": None, "subject_key_identifier_hex": None}
    pos = 0
    end = len(tbs)
    sequences = 0
    while pos < end:
        tag, value, pos = der_read(tbs, pos, end)
        if tag == 0x02 and identity["serial_hex"] is None and sequences == 0:
            identity["serial_hex"] = value.hex()
        elif tag == 0x30:
            sequences += 1
            if sequences == 2:
                identity["issuer"] = bytes(value)
        elif tag == 0xA3:
            identity["subject_key_identifier_hex"] = _subject_key_identifier(value)
    return identity


def _subject_key_identifier(extensions_wrapper: bytes) -> str | None:
    """The keyIdentifier of the subjectKeyIdentifier extension, as hex.

    ``extensions_wrapper`` is the [3] EXPLICIT content: a SEQUENCE OF
    Extension { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET
    STRING }, the SKID extnValue wrapping one OCTET STRING.
    """
    tag, extensions, _ = der_read(extensions_wrapper, 0, len(extensions_wrapper))
    if tag != 0x30:
        return None
    pos = 0
    end = len(extensions)
    while pos < end:
        tag, extension, pos = der_read(extensions, pos, end)
        if tag != 0x30:
            continue
        oid_tag, oid_value, inner = der_read(extension, 0, len(extension))
        if oid_tag != 0x06 or der_oid_decode(oid_value) != OID_SUBJECT_KEY_IDENTIFIER:
            continue
        while inner < len(extension):
            value_tag, value, inner = der_read(extension, inner, len(extension))
            if value_tag == 0x04:
                key_tag, key_id, _ = der_read(value, 0, len(value))
                return key_id.hex() if key_tag == 0x04 else None
    return None


def _nth_sequence_content(tbs: bytes, index: int) -> bytes | None:
    """The content of the index'th SEQUENCE (1-based) of TBSCertificate.

    The fields before the SEQUENCEs are the optional [0] EXPLICIT version
    and the serialNumber INTEGER, and the optional [3] extensions and [1]
    revocations after subjectPublicKeyInfo carry their own context tags,
    so counting only the plain SEQUENCEs lands on the fields RFC 5280
    orders as: signature, issuer, validity, subject,
    subjectPublicKeyInfo.
    """
    pos = 0
    end = len(tbs)
    seen = 0
    while pos < end:
        tag, value, pos = der_read(tbs, pos, end)
        if tag != 0x30:
            continue
        seen += 1
        if seen == index:
            return value
    return None


def walk_cms_algorithms(der: bytes) -> dict:
    """Algorithm facts from a DER CMS ContentInfo, read without verification.

    Walks ContentInfo, then for signedData (RFC 5652 section 5) the
    digestAlgorithms set, each SignerInfo's digestAlgorithm and
    digestEncryptionAlgorithm, and the certificate set's signature
    algorithms and public keys. Unknown OIDs record as "unknown"; the
    dotted OID string travels alongside every name so nothing is lost.
    Malformed DER records a ``parse_error`` and returns what was read.
    """
    out: dict = {
        "content_type": None,
        "content_type_oid": None,
        "digest_algorithms": [],
        "signer_infos": [],
        "certificates": [],
        "parse_error": None,
    }
    if not der:
        out["parse_error"] = "empty_input"
        return out
    if len(der) > MAX_CMS_BYTES:
        out["parse_error"] = f"cms_blob_too_large:{len(der)}"
        return out
    try:
        tag, content, _ = der_read(der, 0, len(der))
        if tag != 0x30:
            raise Asn1Error(f"expected ContentInfo SEQUENCE, got tag 0x{tag:02x}")
        pos = 0
        content_end = len(content)
        signed_data: bytes | None = None
        while pos < content_end:
            tag, value, pos = der_read(content, pos, content_end)
            if tag == 0x06 and out["content_type_oid"] is None:
                out["content_type_oid"] = der_oid_decode(value)
                out["content_type"] = (
                    "signedData" if out["content_type_oid"] == OID_SIGNED_DATA else "unknown"
                )
            elif tag == 0xA0 and signed_data is None:
                inner_tag, signed_data, _ = der_read(value, 0, len(value))
                if inner_tag != 0x30:
                    raise Asn1Error("SignedData is not a SEQUENCE")
        if out["content_type_oid"] is None:
            raise Asn1Error("ContentInfo without contentType")
        if signed_data is not None and out["content_type"] == "signedData":
            _walk_signed_data(signed_data, out)
    except Asn1Error as e:
        out["parse_error"] = f"asn1:{e}"
    except (IndexError, RecursionError) as e:
        out["parse_error"] = f"walk:{type(e).__name__}"
    for record in (*out["certificates"], *out["signer_infos"]):
        record.pop("_issuer", None)
        record.pop("_sid", None)
    return out


def _walk_signed_data(signed_data: bytes, out: dict) -> None:
    """digestAlgorithms, certificates and SignerInfos of SignedData content.

    SignedData ::= SEQUENCE { version INTEGER, digestAlgorithms SET OF
    AlgorithmIdentifier, encapContentInfo, certificates [0] IMPLICIT
    CertificateSet OPTIONAL, crls [1] OPTIONAL, signerInfos SET OF
    SignerInfo } (RFC 5652 section 5.1). The two SETs are told apart by
    position: the first is digestAlgorithms, the next is signerInfos.
    Certificates keep their own per-certificate parse_error so one
    unreadable certificate does not discard the signers. The certificate
    the signer's sid names is marked ``role`` "signer" and its key facts
    ride on the signer record; every other certificate is "chain".
    """
    pos = 0
    end = len(signed_data)
    sets_seen = 0
    while pos < end:
        try:
            tag, value, pos = der_read(signed_data, pos, end)
        except Asn1Error as e:
            out["parse_error"] = out["parse_error"] or f"asn1:{e}"
            break
        if tag == 0x31 and sets_seen == 0:
            sets_seen = 1
            inner_pos = 0
            inner_end = len(value)
            while inner_pos < inner_end and len(out["digest_algorithms"]) < MAX_DIGEST_ALGORITHMS:
                try:
                    alg_tag, alg_value, inner_pos = der_read(value, inner_pos, inner_end)
                except Asn1Error as e:
                    out["parse_error"] = out["parse_error"] or f"asn1:{e}"
                    break
                if alg_tag == 0x30:
                    try:
                        oid = der_algorithm_identifier(alg_value)
                        out["digest_algorithms"].append(DIGEST_OIDS.get(oid, "unknown"))
                    except Asn1Error as e:
                        out["parse_error"] = out["parse_error"] or f"digest_alg:{e}"
        elif tag == 0xA0:
            # [0] IMPLICIT certificates: a SET OF Certificate.
            inner_pos = 0
            inner_end = len(value)
            while inner_pos < inner_end:
                if len(out["certificates"]) >= MAX_CERTIFICATES:
                    out["certificates_truncated"] = True
                    break
                try:
                    cert_tag, cert_value, inner_pos = der_read(value, inner_pos, inner_end)
                except Asn1Error as e:
                    out["parse_error"] = out["parse_error"] or f"asn1:{e}"
                    break
                if cert_tag == 0x30:
                    out["certificates"].append(_certificate_facts(cert_value))
        elif tag == 0x31 and sets_seen == 1:
            sets_seen = 2
            _walk_signer_infos(value, out)
    _link_signer_certificates(out)


def _link_signer_certificates(out: dict) -> None:
    """Mark the certificate each SignerInfo's sid names and copy its key
    facts to the signer, then drop the matching keys the output does not
    carry."""
    for certificate in out["certificates"]:
        certificate["role"] = "chain"
    for signer in out["signer_infos"]:
        sid = signer.pop("_sid", None) or {}
        signer["certificate_index"] = None
        signer["key"] = None
        for index, certificate in enumerate(out["certificates"]):
            if sid.get("subject_key_identifier_hex"):
                matched = (
                    certificate.get("subject_key_identifier_hex")
                    == sid["subject_key_identifier_hex"]
                )
            else:
                matched = bool(sid.get("serial_hex")) and (
                    certificate.get("serial_hex") == sid.get("serial_hex")
                    and certificate.get("_issuer") == sid.get("issuer")
                )
            if matched:
                certificate["role"] = "signer"
                signer["certificate_index"] = index
                signer["key"] = certificate.get("key")
                break
        if sid.get("subject_key_identifier_hex"):
            signer["subject_key_identifier_hex"] = sid["subject_key_identifier_hex"]
    for certificate in out["certificates"]:
        certificate.pop("_issuer", None)


def _signer_identifier(field_tag: int, field_value: bytes) -> dict:
    """The SignerIdentifier of a SignerInfo: IssuerAndSerialNumber (a
    SEQUENCE of the issuer Name and the serial INTEGER) or the [0]
    subjectKeyIdentifier (RFC 5652 section 5.3)."""
    sid: dict = {}
    if field_tag == 0x80:
        sid["subject_key_identifier_hex"] = field_value.hex()
    elif field_tag == 0x30:
        issuer_tag, issuer, pos = der_read(field_value, 0, len(field_value))
        serial_tag, serial, _ = der_read(field_value, pos, len(field_value))
        if issuer_tag == 0x30 and serial_tag == 0x02:
            sid["issuer"] = bytes(issuer)
            sid["serial_hex"] = serial.hex()
    return sid


def _walk_signer_infos(signer_set: bytes, out: dict) -> None:
    """Per-signer digest and signature algorithms from the signerInfos SET.

    SignerInfo ::= SEQUENCE { version INTEGER, sid, digestAlgorithm,
    signedAttrs [0] IMPLICIT OPTIONAL, digestEncryptionAlgorithm,
    encryptedDigest OCTET STRING, unsignedAttrs [1] OPTIONAL } (RFC 5652
    section 5.3). The fields are told apart by order: the sid is the
    SEQUENCE (or the [0] subjectKeyIdentifier) after the version INTEGER,
    the next SEQUENCE carries digestAlgorithm, and the SEQUENCE after the
    optional signedAttrs carries digestEncryptionAlgorithm.
    """
    pos = 0
    end = len(signer_set)
    while pos < end:
        if len(out["signer_infos"]) >= MAX_SIGNER_INFOS:
            out["signer_infos_truncated"] = True
            break
        try:
            tag, value, pos = der_read(signer_set, pos, end)
        except Asn1Error as e:
            out["parse_error"] = out["parse_error"] or f"asn1:{e}"
            break
        if tag != 0x30:
            continue
        entry: dict = {
            "digest_algorithm": None,
            "digest_algorithm_oid": None,
            "signature_algorithm": None,
            "signature_algorithm_oid": None,
            "_sid": {},
        }
        state = 0  # 0=version, 1=sid next, 2=digestAlgorithm next, 3=signature next
        inner_pos = 0
        inner_end = len(value)
        while inner_pos < inner_end:
            try:
                field_tag, field_value, inner_pos = der_read(value, inner_pos, inner_end)
                if state == 0 and field_tag == 0x02:
                    state = 1
                    continue
                if state == 1 and (
                    field_tag == 0x30
                    or field_tag == 0xA0
                    # A subjectKeyIdentifier sid is [0] IMPLICIT OCTET
                    # STRING: a primitive context tag whose bytes are the
                    # key id itself, not a further-wrapped structure.
                    or 0x80 <= field_tag <= 0xBF
                ):
                    entry["_sid"] = _signer_identifier(field_tag, field_value)
                    state = 2
                    continue
                if state == 2 and field_tag == 0x30:
                    entry["digest_algorithm_oid"] = der_algorithm_identifier(field_value)
                    state = 3
                    continue
                if state == 3 and field_tag == 0xA0:
                    continue
                if state == 3 and field_tag == 0x30:
                    entry["signature_algorithm_oid"] = der_algorithm_identifier(field_value)
                    break
            except Asn1Error as e:
                out["parse_error"] = out["parse_error"] or f"signer:{e}"
                break
        for field, table in (
            ("digest_algorithm", DIGEST_OIDS),
            ("signature_algorithm", SIGNATURE_OIDS),
        ):
            raw = entry[f"{field}_oid"]
            entry[field] = table.get(raw, "unknown") if raw else "unknown"
        out["signer_infos"].append(entry)


def parse_module_signature_trailer(data: bytes, offset: int) -> dict:
    """The 12-byte module_signature block at ``offset``, bounds-checked.

    struct module_signature (include/uapi/linux/module_signature.h):
    algorithm (1), hash (1), id_type (1), signer_len (1), key_id_len (1),
    __pad (3), sig_len (4, big-endian). Values outside the tables keep the
    raw value and record the name "unknown".
    """
    out: dict = {
        "algorithm_value": None,
        "algorithm": None,
        "hash_value": None,
        "hash": None,
        "id_type_value": None,
        "id_type": None,
        "signer_len": None,
        "key_id_len": None,
        "sig_len": None,
        "parse_error": None,
    }
    if offset < 0 or offset + TRAILER_SIZE > len(data):
        out["parse_error"] = f"truncated_trailer:{max(len(data) - offset, 0)}_of_{TRAILER_SIZE}"
        return out
    algo, hash_algo, id_type, signer_len, key_id_len, sig_len = struct.unpack_from(
        ">BBBBB3xI", data, offset
    )
    out["algorithm_value"] = algo
    out["algorithm"] = PKEY_ALGO_NAMES.get(algo, "unknown")
    out["hash_value"] = hash_algo
    out["hash"] = HASH_ALGO_NAMES.get(hash_algo, "unknown")
    out["id_type_value"] = id_type
    out["id_type"] = PKEY_ID_TYPE_NAMES.get(id_type, "unknown")
    out["signer_len"] = signer_len
    out["key_id_len"] = key_id_len
    out["sig_len"] = sig_len
    return out


def find_module_signature_marker(data: bytes) -> int | None:
    """The offset of the module signature marker, or None when absent.

    The loader and kmod both require the marker at the very end of the
    module image (kernel/module/signing.c compares at ``info->len -
    markerlen``, kmod's libkmod-signature.c at ``size - strlen(SIG_MAGIC)``).
    The same string anywhere else is data: the module loader's own object
    file carries it in its read-only data, and an image with bytes after
    the marker is one neither reader treats as signed.
    """
    if not data or len(data) < len(MODULE_SIGNATURE_MARKER):
        return None
    marker_offset = len(data) - len(MODULE_SIGNATURE_MARKER)
    if data[marker_offset:] != MODULE_SIGNATURE_MARKER:
        return None
    return marker_offset


def parse_kernel_module_signature(data: bytes) -> dict:
    """Parse a signed Linux kernel module image (or any signature suffix).

    Byte order from the end: module data, signer name, key identifier,
    PKCS#7 message (``sig_len`` bytes), the 12-byte trailer, the 28-byte
    marker (kernel/module/signing.c, kmod libkmod-signature.c
    fill_default). The returned dict carries the marker position, the
    algorithm and hash names with their raw values, the signer name, the
    key identifier, the signature byte range and the raw PKCS#7 bytes,
    plus the CMS algorithm walk of those bytes. Malformed input records
    ``parse_status`` "malformed" with a ``parse_error`` reason and never
    raises.
    """
    result: dict = {
        "parse_status": "no_signature",
        "marker_offset": None,
        "module_size": None,
        "algorithm_value": None,
        "algorithm": None,
        "hash_value": None,
        "hash": None,
        "id_type_value": None,
        "id_type": None,
        "signer": None,
        "signer_hex": None,
        "key_id_hex": None,
        "signature_byte_range": None,
        "pkcs7": b"",
        "pkcs7_size": 0,
        "cms": None,
        "loader_compatible": None,
        "parse_error": None,
    }
    marker_offset = find_module_signature_marker(data)
    if marker_offset is None:
        return result
    result["marker_offset"] = marker_offset
    trailer_offset = marker_offset - TRAILER_SIZE
    trailer = parse_module_signature_trailer(data, trailer_offset)
    for key in ("algorithm_value", "algorithm", "hash_value", "hash", "id_type_value", "id_type"):
        result[key] = trailer[key]
    if trailer["id_type_value"] == 2:
        # include/linux/module_signature.h: for a PKCS#7 signature the
        # algorithm and the hash travel inside the PKCS#7 message and the
        # trailer's two bytes are zero. A zero there names no algorithm
        # (the table's 0 entries, DSA and MD4, belong to the pre-PKCS#7
        # format); the CMS walk below carries the real ones.
        for key in ("algorithm", "hash"):
            if trailer[f"{key}_value"] == 0:
                result[key] = None
    signer_len = trailer["signer_len"]
    key_id_len = trailer["key_id_len"]
    sig_len = trailer["sig_len"]
    if trailer["parse_error"]:
        result["parse_status"] = "malformed"
        result["parse_error"] = trailer["parse_error"]
        return result
    # Every field is an upper bound against the bytes between the module
    # data and the trailer. The kernel rejects sig_len beyond the image
    # with -EBADMSG (kernel/module/signing.c); the same bound holds here.
    fields_end = 0
    malformed = None
    for name, length in (
        ("signature_length_beyond_input", sig_len),
        ("key_id_length_beyond_input", key_id_len),
        ("signer_length_beyond_input", signer_len),
    ):
        if length > trailer_offset - fields_end:
            malformed = f"{name}:{length}"
            break
        fields_end += length
    if malformed:
        result["parse_status"] = "malformed"
        result["parse_error"] = malformed
        return result
    sig_end = trailer_offset
    sig_start = sig_end - sig_len
    key_id_start = sig_start - key_id_len
    signer_start = key_id_start - signer_len
    result["module_size"] = signer_start
    if sig_len:
        result["signature_byte_range"] = [sig_start, sig_end]
        result["pkcs7"] = bytes(data[sig_start:sig_end])
        result["pkcs7_size"] = sig_len
    if signer_len:
        raw_signer = data[signer_start:key_id_start]
        try:
            result["signer"] = raw_signer.decode("utf-8")
        except UnicodeDecodeError:
            result["signer_hex"] = raw_signer.hex()
    if key_id_len:
        result["key_id_hex"] = data[key_id_start:sig_start].hex()
    # kernel/module/signing.c mod_verify_sig loads only a PKCS#7 signature
    # whose id_type is PKCS#7, whose other fields are zero, and whose
    # marker sits at the very end of the image (the trailer and marker
    # are the last 12 + 28 bytes; bytes after the marker make an image
    # the loader rejects even when the fields themselves parse).
    result["loader_compatible"] = bool(
        trailer["id_type_value"] == 2
        and trailer["algorithm_value"] == 0
        and trailer["hash_value"] == 0
        and signer_len == 0
        and key_id_len == 0
        and marker_offset + len(MODULE_SIGNATURE_MARKER) == len(data)
    )
    result["parse_status"] = "parsed"
    if result["pkcs7"]:
        result["cms"] = walk_cms_algorithms(result["pkcs7"])
    return result

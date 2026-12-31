# pylint: disable=missing-function-docstring,unused-argument
import os
import re
from typing import Any

from blint.lib.codesign_macho import entitlement_slots
from blint.lib.elf_abi import version_sort_key
from blint.lib.elf_dlopen import imported_loader_entry_points
from blint.lib.provisioning import (
    application_identifier,
    entitlement,
    is_development,
    is_expired,
    is_wildcard,
)
from blint.lib.utils import parse_pe_manifest
from blint.logger import LOG

# The CHECK_ABI_FLOOR baseline can be set per run. The CLI option
# --glibc-baseline writes this variable so there is exactly one resolution
# path; the rule's baseline_version in rules.yml stays the built-in default.
GLIBC_BASELINE_ENV = "BLINT_GLIBC_BASELINE"
_GLIBC_BASELINE_RE = re.compile(r"\d+(\.\d+)*")
_warned_baselines: set[str] = set()


def _user_glibc_baseline() -> str:
    """The user's glibc baseline, or "" when unset or not a dotted version.

    An unparseable value is ignored with one warning: comparing floors
    against it would turn every glibc binary into a medium finding.
    """
    value = os.environ.get(GLIBC_BASELINE_ENV, "").strip()
    if value and not _GLIBC_BASELINE_RE.fullmatch(value):
        if value not in _warned_baselines:
            _warned_baselines.add(value)
            LOG.warning(
                f"Ignoring {GLIBC_BASELINE_ENV}={value!r}: expected a dotted version like 2.28"
            )
        return ""
    return value


def check_nx(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    # NX is a property of a loadable image. An ET_REL object (kernel
    # module, object file) has no program headers at all, so there is no
    # PT_GNU_STACK for has_nx to have read: F0 measured every ET_REL file
    # in the benign corpus firing a critical NX finding on exactly that
    # absence (readelf -l: no GNU_STACK, type REL). Metadata shapes without
    # elf_type keep the pre-gate behavior.
    if (
        str(metadata.get("binary_type") or "").upper() == "ELF"
        and str(metadata.get("elf_type") or "").upper() == "REL"
    ):
        return True
    return metadata.get("has_nx") is not False


def check_wx_segments(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    # A mapping that is writable and executable at the same time turns any
    # memory-write primitive into direct code execution, so the offending
    # segments are reported by name. On a bionic binary the finding belongs
    # to CHECK_ANDROID_WX_LOAD, which carries the loader's API-26
    # enforcement context (ground rule 37) — reporting both would be noise.
    if metadata.get("is_targeting_android"):
        return True
    names = [
        entry.get("name")
        for entry in metadata.get("wx_segments") or []
        if isinstance(entry, dict) and entry.get("name")
    ]
    if not names:
        return True
    return ", ".join(names[:5])


def check_objc_load_methods(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports classes whose ``+load`` runs before ``main``.

    Non-lazy classes are listed in ``__objc_nlclslist`` precisely because the
    runtime must execute their ``+load`` during image setup — code with no
    caller, which is an execution-order and persistence review surface rather
    than a defect.
    """
    objc = metadata.get("objc_metadata") or {}
    names = [entry.get("name") for entry in objc.get("nonlazy_classes") or [] if entry.get("name")]
    if not names:
        return True
    return ", ".join(sorted(names)[:10])


def check_tls_callbacks(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports TLS callbacks, which the loader runs before ``main``.

    The PE sibling of ``check_objc_load_methods``: TLS callbacks execute
    during process and thread setup with no caller in the code, which makes
    them a legitimate hook (CRT use, crash reporting) and the earliest code
    that runs in the process — a persistence and environment-tamper review
    surface. Evidence comes from the ``pre_main_execution`` summary; the
    resolved function names when the callback address matched a discovered
    function, the raw addresses otherwise.
    """
    pre_main = metadata.get("pre_main_execution") or {}
    callbacks = pre_main.get("tls_callbacks") or []
    names = [
        entry.get("function") or entry.get("address")
        for entry in callbacks
        if isinstance(entry, dict) and (entry.get("function") or entry.get("address"))
    ]
    if not names:
        return True
    return ", ".join(str(name) for name in names[:10])


def _is_main_executable(metadata: dict[str, Any]) -> bool:
    """Whether PIE is a meaningful question for this file.

    PIE is a property of main executables: a Mach-O dylib and an ELF shared
    object are position-independent or loaded at a slide by construction,
    and an ET_REL object has no load address at all. F0 measured the PIE
    rule firing on exactly those files 274 of 276 times on the benign
    tier-0 corpus, every finding false by construction (otool -hv filetype
    DYLIB, readelf -h type DYN/REL). The type fields are absent from
    metadata shapes older than this gate; those keep the pre-gate behavior
    (applicable) rather than silently widening the rule.
    """
    binary_type = str(metadata.get("binary_type") or "").upper()
    if binary_type == "MACHO":
        filetype = str(metadata.get("macho_filetype") or "").upper()
        return filetype in ("", "EXECUTE")
    if binary_type == "ELF":
        elf_type = str(metadata.get("elf_type") or "").upper()
        if elf_type in ("", "EXEC"):
            return True
        return elf_type == "DYN" and bool(metadata.get("interpreter"))
    return True


def check_pie(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    if not _is_main_executable(metadata):
        return True
    return metadata.get("is_pie") is not False


def check_relro(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    return metadata.get("relro") != "no"


def check_canary(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    return metadata.get("has_canary") is not False


def check_rpath(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    # Do not recommend setting rpath or runpath. The rule describes the
    # glibc ld.so search order (RPATH inheritance, ld.so.cache, /lib and
    # /usr/lib fallbacks), which bionic does not implement: bionic ignores
    # DT_RPATH outright and resolves DT_RUNPATH only within the loader
    # namespace of the library that named it (android-changes-for-ndk-
    # developers.md, "DT_RUNPATH support"). On bionic binaries the rule's
    # concept does not exist, so it does not run there (ground rule 35;
    # A0.3 tier-0 evidence: the 3 hits included bionic's own linker).
    if (metadata.get("abi_analysis") or {}).get("libc") == "bionic":
        return True
    return not metadata.get("has_rpath") and not metadata.get("has_runpath")


def _parse_mb_limit(raw: Any) -> int | None:
    """Parse a rule limit like ``30MB`` / ``30M`` / ``30`` into MiB, or None."""
    if raw is None:
        return None
    limit = str(raw).replace("MB", "").replace("M", "").strip()
    return int(limit) if limit.isdigit() else None


def check_virtual_size(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    """Reports a mapped memory footprint above the format's calibrated limit.

    The limits are per format because virtual size means something different
    on each (F1b.3): a PE's SizeOfImage over 30 MB is anomalous - the benign
    PE corpus tops out at 6.5 MB - while an ELF's PT_LOAD sum is dominated by
    legitimate whole-runtime reservations: a stock static Go build with
    net/http maps 37.4 MB and is normal, so the ELF limit sits at 128 MB
    (3.4x the benign corpus maximum, 40x its p95). Mach-O produces no
    virtual_size, so the check never runs there. ``limit`` is the default for
    formats without their own entry in ``format_limits``.
    """
    virtual_size = metadata.get("virtual_size")
    if not virtual_size:
        return True
    size_limit = _parse_mb_limit(rule_obj.get("limit")) or 30
    format_limits = rule_obj.get("format_limits") or {}
    binary_type = str(metadata.get("binary_type") or "").upper()
    if binary_type in format_limits:
        if (per_format := _parse_mb_limit(format_limits[binary_type])) is not None:
            size_limit = per_format
    return virtual_size / 1024 / 1024 < size_limit


def check_authenticode(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """Reports files whose authenticity blint could not establish (02/B).

    The verdict follows the ``code_signature`` scope, and the finding states
    which of the three states it fired on:

    - ``scope: "catalog"`` — the file is signed through a catalog directory
      (--catalog-dir); the signer comes from the catalog. Never a finding.
    - ``scope: "none"`` with ``catalog_lookup: "negative"`` — the lookup
      was performed against a complete index and the file is in none of
      its catalogs: the only state from which "unsigned" may actually be
      claimed, so the finding names the directory the negative came from.
    - ``scope: "none"`` with ``catalog_lookup: "not_performed"`` (no
      directory supplied) or ``"index_incomplete"`` (the index refused or
      truncated catalogs) — "unsigned" was not determined, so the rule
      stays silent rather than manufacture the verdict (rule 11).
    - ``scope: "embedded"`` — the legacy verification below: a signature
      blob LIEF cannot verify (or a missing signer on it) is a finding.

    A block from metadata exported before the structured block existed
    takes the legacy path unchanged.
    """
    code_signature = metadata.get("code_signature")
    if isinstance(code_signature, dict):
        scope = code_signature.get("scope")
        if scope == "catalog":
            return True
        if scope == "none":
            lookup = code_signature.get("catalog_lookup")
            if lookup == "negative":
                return (
                    "no embedded signature and no matching member in the "
                    f"catalog directory {code_signature.get('catalog_directory')}"
                )
            # "not_performed" and "index_incomplete": an unsigned verdict
            # was not determined, so it is not reported.
            return True
    if authenticode_obj := metadata.get("authenticode"):
        vf = authenticode_obj.get("verification_flags", "").lower()
        return False if vf != "ok" else bool(authenticode_obj.get("cert_signer"))
    return True


def check_signature_not_timestamped(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports signatures that carry no countersignature timestamp (02/A.1).

    A signature without an RFC 3161 or PKCS#9 timestamp stops being
    verifiable the moment the signing certificate expires — with the
    short-lived certificates some CAs issue, that is days, not years. The
    verdict is per signature, nested ones included: they inherit the outer
    signature's timestamp and say so, so a dual-signed binary is not
    double-counted as untimestamped.
    """
    code_signature = metadata.get("code_signature")
    if not isinstance(code_signature, dict) or code_signature.get("parse_status") != "parsed":
        return True
    signatures = code_signature.get("signatures") or []
    untimestamped = [
        index + 1
        for index, signature in enumerate(signatures)
        if (signature.get("timestamp") or {}).get("present") is not True
    ]
    if not untimestamped:
        return True
    return f"signature(s) {untimestamped} of {code_signature.get('signature_count')} carry no timestamp"


def check_weak_signature_digest(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports files where no signature uses a modern digest (02/A.3).

    Dual signing is the normal shape for anything that must run on older
    Windows: a SHA-1 outer signature with a SHA-256 one nested inside it.
    The block's ``weak_digest_only`` is computed over every signature
    including nested ones, so only a binary with no modern digest anywhere
    is reported — the outer SHA-1 alone would flag ordinary modern
    binaries. It is ``None`` when a truncated walk could not see every
    signature, and an undecided verdict is not a finding.
    """
    code_signature = metadata.get("code_signature")
    if not isinstance(code_signature, dict) or code_signature.get("parse_status") != "parsed":
        return True
    if code_signature.get("weak_digest_only") is not True:
        return True
    return "no signature uses SHA-256 or stronger"


def _parsed_signature_block(metadata: dict[str, Any]) -> dict | None:
    """The ``code_signature`` block when its facts were actually parsed."""
    code_signature = metadata.get("code_signature")
    if isinstance(code_signature, dict) and code_signature.get("parse_status") == "parsed":
        return code_signature
    return None


def _deciding_signer(block: dict) -> dict:
    """The signer of the signature the block's ``signing_class`` came from.

    Every class rule names the same signature the class was derived from —
    ``signing_class_signature`` says which, and naming some other signer in
    the finding would describe a signature the verdict is not about.
    """
    signatures = block.get("signatures") or []
    index = block.get("signing_class_signature", 0)
    if index >= len(signatures):
        return {}
    return signatures[index].get("signer") or {}


def check_self_signed(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """Reports a signature whose signer certificate is its own root (02/C).

    A self-signed signer vouches for itself: no certificate authority
    stands behind the identity the signature states, so nothing anchors it
    to a publisher. Common for internal test signing — and for malware
    that wants a "signed" look — which is why the finding names the
    signer instead of pretending to know which. The verdict follows the
    block's ``signing_class``: withheld when the walk was truncated, so a
    sample can never decide it.
    """
    block = _parsed_signature_block(metadata)
    if not block or block.get("signing_class") != "self_signed":
        return True
    signer = _deciding_signer(block)
    return f"self-signed signer ({signer.get('cn')}): no certificate authority vouches for the identity"


def check_signature_unknown_root(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports a complete chain terminating outside the shipped root
    snapshot (02/C).

    The signature blob carried its whole chain up to a self-signed root,
    and that root's SHA-256 fingerprint is not in blint's shipped anchor
    snapshot (``pe_roots.yml`` — the trusted roots hashed from a Windows
    store, with provenance, at a stated date). This is a statement about
    the file, not a trust verdict: blint performs no trust validation and
    consults no live store, so a root added to Windows after the snapshot,
    or absent from it, reads the same way. A chain that stops below the
    root — the normal Authenticode shape — reports nothing here, because
    absence of a root in the blob is not evidence about the root (rule
    11). The verdict follows ``signing_class`` and is withheld when the
    walk was truncated.
    """
    block = _parsed_signature_block(metadata)
    if not block or block.get("signing_class") != "unknown_root":
        return True
    signature = block["signatures"][block.get("signing_class_signature", 0)]
    return (
        "chain terminates at self-signed root "
        f"{signature.get('chain_terminates_at')} whose fingerprint is outside "
        "the shipped root snapshot"
    )


def check_kernel_signing_class(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports the kernel-mode code-signing class (02/C), informational.

    The signer carries the kernel-mode code signing EKU
    (``1.3.6.1.4.1.311.61.1.1``), meaning the binary is signed for (or
    claims to be signed for) execution as a kernel component. This is a
    posture fact for the analyst — kernel code runs with the operating
    system's privileges — not a defect claim, and the driver lane consumes
    it directly.

    It reads the EKU rather than ``signing_class == "kernel_mode"``: a
    chain fact outranks the leaf's claims in the class, so a kernel-EKU
    driver whose chain terminates outside the shipped snapshot classes as
    ``unknown_root`` — and that is precisely the file whose kernel signing
    the driver lane must still see. The class must have been *determined*
    for this to speak, which keeps the truncation discipline: a walk that
    hit its window yields no class and no finding here.
    """
    block = _parsed_signature_block(metadata)
    if not block or not block.get("signing_class"):
        return True
    if "kernelModeCodeSigning" not in (_deciding_signer(block).get("eku") or []):
        return True
    return f"kernel-mode code signing ({_deciding_signer(block).get('cn')})"


_PUBLISHER_CACHE: dict | None = None


def _publisher_table() -> dict:
    """The claimable-publisher identity table (pe_publisher_identities.yml).

    Generated/judged data with provenance, never hard-coded names: the
    signer-mismatch rule arbitrates only publishers listed here, because a
    name difference between two unknown identities is not a tampering
    signal (the Sysinternals measurement that decided the comparison is
    recorded in the table header)."""
    global _PUBLISHER_CACHE
    if _PUBLISHER_CACHE is None:
        _PUBLISHER_CACHE = _load_yaml_data("pe_publisher_identities.yml")
    return _PUBLISHER_CACHE


def _load_yaml_data(filename: str) -> dict:
    import importlib.resources

    import yaml

    try:
        with importlib.resources.files("blint.data").joinpath(filename).open(
            "r", encoding="utf-8"
        ) as handle:
            return yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError):
        return {}


def check_signer_mismatch(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports a VERSIONINFO company claim the signature does not back (02/C).

    Fires only in the impersonation direction: ``CompanyName`` claims a
    publisher from the identity table, and the signature's signer carries
    none of that publisher's identity tokens. That is how a signed-but-
    repurposed binary looks — re-signed by someone else with the victim's
    version strings left in place. The reverse direction is deliberately
    not a finding: Microsoft signs the Sysinternals suite whose
    CompanyName still says "Sysinternals", and the Python Software
    Foundation signs the OpenSSL DLLs it redistributes — measured 152 of
    178 tier-0/1 files with both facts differ benignly, so a symmetric
    comparison would be wrong, not the corpus. Companies absent from the
    table are never arbitrated, and a missing signer or CompanyName
    determines nothing (rule 11).
    """
    block = _parsed_signature_block(metadata)
    if not block:
        return True
    signer = next(
        (
            sig.get("signer") or {}
            for sig in block.get("signatures") or []
            if (sig.get("signer") or {}).get("cn")
        ),
        {},
    )
    signer_identity = signer.get("o") or signer.get("cn") or ""
    if not signer_identity:
        return True
    version_info = metadata.get("version_info") or {}
    tables = version_info.get("strings") or {}
    companies = sorted(
        {table.get("CompanyName") for table in tables.values() if table.get("CompanyName")}
    )
    if not companies:
        return True
    publishers = _publisher_table().get("publishers") or {}
    for company in companies:
        lowered = company.lower()
        for publisher, facts in publishers.items():
            claim_tokens = facts.get("claim_tokens") or []
            if not any(token in lowered for token in claim_tokens):
                continue
            # The claim is present; the signer must carry the publisher.
            signer_tokens = facts.get("signer_tokens") or []
            if any(token in signer_identity.lower() for token in signer_tokens):
                continue
            return (
                f"CompanyName {company!r} claims the {publisher} publisher, but the "
                f"signature signer is {signer_identity!r}"
            )
    return True


def _host_plugin_contracts(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """The matched host-plugin contracts, or [] when there is nothing to say.

    The block exists only when a contract matched, so an absent block is
    "no evidence of a plugin contract", never "verified not a plugin":
    a binary whose export table blint could not read produces no block and
    an ``export_table_unreadable`` degradation instead (rules 14/32).
    """
    block = metadata.get("host_plugin")
    if isinstance(block, dict):
        contracts = block.get("contracts")
        if isinstance(contracts, list) and contracts:
            return [c for c in contracts if isinstance(c, dict)]
    return []


def check_privileged_host_plugin(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports the privileged-host plugin contracts the export set satisfies.

    This is context, not an accusation: legitimate audio, print and
    authentication software looks exactly like this, which is why the
    severity is informational. What the finding names is the consequence -
    a DLL satisfying one of these export contracts is one admin
    registration away from being loaded into the named host on every boot
    or logon, with no per-load prompt. The contract table and its
    measurement live in blint/data/pe_host_plugin_contracts.yml; bare COM
    in-proc exports never fire this (45% of a stock System32 exports the
    pair), and the two COM contracts require an in-binary registration
    reference and say so in their evidence.
    """
    contracts = _host_plugin_contracts(metadata)
    if not contracts:
        return True
    described = []
    for contract in contracts:
        hosts = contract.get("host_process") or "its host process"
        described.append(f"{contract.get('id')} ({hosts})")
    return "plugin contracts satisfied: " + "; ".join(described)


def _macos_host_plugin(metadata: dict[str, Any]) -> dict[str, Any] | None:
    """The macOS host_plugin block, or None (the PE block carries contracts)."""
    block = metadata.get("host_plugin")
    if isinstance(block, dict) and block.get("kind") and not block.get("contracts"):
        return block
    return None


def check_macos_host_plugin(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports that this bundle is a plugin loaded into a named host (M1.1).

    Context for a reviewer, not an accusation: legitimate audio, camera and
    indexing software looks exactly like this, which is why the severity is
    informational. What the finding names is the consequence the bundle
    suffix + location carry - the host process the plugin loads into, that
    host's privilege, and how the plugin got there (a ``.driver`` installs
    with an administrator password and no dialog; a ``.systemextension`` /
    ``.dext`` activates through a one-time user-approval dialog). The
    block is present only when the kind names a host, so an absent block
    reads as "no host determined from this bundle", never as "verified not
    a plugin".
    """
    block = _macos_host_plugin(metadata)
    if not block:
        return True
    scope = block.get("install_scope") or "no install scope determined (bundle seen out of context)"
    described = (
        f"{block.get('title')} ({block.get('kind')}), loaded into "
        f"{block.get('host')}; host privilege: {block.get('host_privilege')}; "
        f"activation: {block.get('activation')}; install scope: {scope}"
    )
    if app := block.get("containing_app"):
        described += f"; contained by application {app}"
    return described


def check_audio_plugin_network(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports an Audio Server Plug-In declaring network access (M1.1).

    The finding is about a declaration, not observed behaviour: the
    bundle's Info.plist carries ``AudioServerPlugIn_Network`` and blint
    read it statically - blint did not watch the plugin use the network.
    The declaration is a request for the audio plugin host to extend the
    plugin's restrictive base sandbox with network access, which the host
    honours. Measured on a stock system (macOS 15.8: 0 of the 12 Apple HAL
    plugins declare it, including Apple's own network-audio AirPlay.driver
    and AppleAVBAudio.driver, which reach the network through companion
    processes over Mach IPC instead), so the rule is quiet by construction
    on the benign population.
    """
    block = _macos_host_plugin(metadata)
    if not block:
        return True
    declarations = block.get("declarations") or {}
    if declarations.get("network") is not True:
        return True
    return (
        "the bundle's Info.plist declares AudioServerPlugIn_Network - a request "
        "that the audio plugin host extend this plugin's sandbox to allow "
        "network access. This is a declaration blint read from the bundle, not "
        "behaviour it observed; blint did not watch the plugin open any "
        "network connection"
    )


def check_unsigned_host_plugin(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports a host-plugin contract not vouched for by any signer (04/F, M1.1).

    The PE form follows the W2.4 ``signing_class`` exactly: it fires on
    ``unsigned``, ``self_signed`` and ``unknown_root``, and stays silent
    when the class is absent (undetermined - blint's default invocation
    performs no catalog lookup, and absence of a class is neither signed
    nor unsigned) or when the walk was truncated.

    The macOS form (M1.1) fires on a plugin bundle in a system or
    machine-wide install scope that is neither an Apple platform binary
    nor Developer-ID-signed: auto-loaded into the named host on every
    boot, installed once, vouched for by nobody. It stays silent when the
    signature could not be determined (no blob, or a parse failure), when
    the signature is fine but its identity is something blint cannot
    classify, and when the bundle has no install scope - a plugin in a
    downloads folder is not installed anywhere yet, and the finding would
    be a verdict blint did not determine. Trust follows the primary
    slice's parsed signature, the slice whose facts the metadata top level
    carries.
    """
    contracts = _host_plugin_contracts(metadata)
    if contracts:
        block = _parsed_signature_block(metadata)
        signing_class = (block or {}).get("signing_class")
        if signing_class not in ("unsigned", "self_signed", "unknown_root"):
            return True
        contract_ids = ", ".join(sorted({str(c.get("id")) for c in contracts}))
        if signing_class == "unsigned":
            detail = "no signature: a performed, complete catalog lookup found nothing"
        elif signing_class == "self_signed":
            detail = "self-signed: the signer vouches for itself, no authority stands behind it"
        else:
            detail = "chain terminates outside the shipped root snapshot"
        return (
            f"auto-loaded plugin contract(s) {contract_ids} with signing class "
            f"{signing_class} ({detail})"
        )
    macos_block = _macos_host_plugin(metadata)
    if not macos_block:
        return True
    if macos_block.get("install_scope") not in ("system", "machine"):
        return True
    detail = _macos_plugin_identity_verdict(metadata)
    if detail is None:
        return True
    return (
        f"{macos_block.get('title')} in {macos_block.get('install_scope')}-wide install "
        f"scope with no identity vouching for it: {detail}. Auto-loaded into "
        f"{macos_block.get('host')} - {macos_block.get('activation')} - and "
        "nothing stands behind the code that runs there"
    )


def _macos_plugin_identity_verdict(metadata: dict[str, Any]) -> str | None:
    """Why nothing vouches for this Mach-O, or None when undetermined.

    Reads the primary slice's ``code_signature`` block: an Apple platform
    binary (any CodeDirectory carrying a platform identifier, the fact
    ``codesign -dv`` prints as ``Platform identifier``) and a Developer-ID
    signer (the CMS signer common name, what ``spctl -a -vv`` prints as
    the origin) both vouch. An absent signature, an ad-hoc or
    linker-signed blob, and a parsed signature whose signer is neither of
    those do not. A blob blint could not parse determines nothing.
    """
    signature = metadata.get("code_signature")
    if not isinstance(signature, dict):
        return None
    status = signature.get("parse_status")
    if signature.get("available") is False or status == "absent":
        return "the binary carries no code signature at all"
    # A present blob blint could not parse (or a shape with no status at
    # all) determines nothing: undetermined is neither signed nor unsigned.
    if status != "parsed":
        return None
    superblob = signature.get("superblob")
    if not isinstance(superblob, dict):
        return None
    for directory in superblob.get("code_directories") or []:
        if isinstance(directory, dict) and directory.get("platform_id"):
            return None
    provenance = superblob.get("provenance")
    cms = superblob.get("cms")
    if provenance in ("adhoc", "linker_signed"):
        return f"signed {provenance.replace('_', ' ')} - a signature with no identity behind it"
    if provenance == "cms_signed" and isinstance(cms, dict):
        signer_cn = cms.get("signer_cn")
        if isinstance(signer_cn, str) and signer_cn:
            if "Developer ID" in signer_cn:
                return None
            return (
                f"signed by {signer_cn!r}, which is neither an Apple platform "
                "identity nor a Developer ID certificate"
            )
    return None


def check_lsa_plugin(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports the lsass.exe contract that sees passwords in plaintext.

    Only the password-filter / notification-package exports fire this:
    those are the entry points the LSA calls with the account's plaintext
    password on every change, which is what makes the contract the
    classic credential-capture implant surface. ``SpLsaModeInitialize``
    deliberately does not: measured over a full System32 it is on every
    core logon protocol (msv1_0, kerberos, schannel, wdigest, pku2u,
    negoexts, cloudap, TSpkg, SFAPM - nine DLLs), and a high-severity
    finding on the OS's own authentication stack would be noise wearing a
    rule's name; that contract is reported by
    CHECK_PRIVILEGED_HOST_PLUGIN and feeds CHECK_UNSIGNED_HOST_PLUGIN.
    The narrowing and its measurement are recorded in
    blint/data/pe_host_plugin_contracts.yml.
    """
    contracts = _host_plugin_contracts(metadata)
    password_filter = next(
        (c for c in contracts if c.get("id") == "lsa_password_filter"), None
    )
    if not password_filter:
        return True
    exports = ", ".join(password_filter.get("matched_exports") or [])
    return (
        f"password filter exports ({exports}) for lsass.exe (SYSTEM, protected): "
        "loaded via Lsa Notification Packages it receives every account "
        "password change in plaintext"
    )


def check_known_vulnerable_driver(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports a binary whose digest pins it in the vulnerable-driver
    snapshot (04/C.4).

    The snapshot (loldrivers.io plus the Microsoft recommended driver block
    rules) ships as data with provenance; refreshing it is a data PR and
    there is no network call at scan time. Matching is exact-hash only -
    SHA-256 or MD5 - because driver filenames collide across vendors and
    the accusation is specific enough that a name match would be a false
    positive by construction. The finding names the driver entry and the
    source that knows it, so a reviewer can go from blint's line to the
    published advisory directly.
    """
    block = metadata.get("vulnerable_driver")
    if not isinstance(block, dict):
        return True
    matches = block.get("matches") or []
    if block.get("lookup_status") != "matched" or not matches:
        return True
    named = []
    for match in matches[:3]:
        named.append(f"{match.get('driver')} ({match.get('source')}, by {match.get('field')})")
    return "known vulnerable driver: " + "; ".join(named)


def _driver_block(metadata: dict[str, Any]) -> dict[str, Any] | None:
    """The W5.1 ``driver`` block when this image is a driver."""
    block = metadata.get("driver")
    if isinstance(block, dict):
        return block
    return None


def check_hvci_compatible(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """Reports the HVCI conditions a driver fails, with per-condition
    evidence (04/B).

    Memory integrity (HVCI) refuses kernel drivers whose image cannot be
    mapped safely at randomized addresses: x86 code, writable+executable
    pages, sub-page section alignment, stripped relocations. Microsoft's
    own checker is a documented ruleset, so the finding names *which*
    condition failed and why - "not compatible" alone says nothing a
    reviewer can act on. Measured before this rule shipped (ground rule
    34): all 330 drivers on the VM's full System32\\drivers pass every
    condition, so a failure is a signal, not noise. Conditions whose
    source could not be read are ``undetermined``, not failed, and an
    image with any undetermined condition states the gap instead of a
    verdict.
    """
    driver = _driver_block(metadata)
    if not driver:
        return True
    hvci = driver.get("hvci_compatibility") or {}
    failed = hvci.get("failed_conditions") or []
    if failed:
        evidence = hvci.get("failure_evidence") or {}
        detail = "; ".join(
            f"{condition}: {evidence.get(condition, 'failed')}" for condition in failed[:5]
        )
        return f"HVCI-incompatible ({detail})"
    # An undetermined condition does NOT fire this rule. The rule is titled
    # "Driver Incompatible with HVCI" at high severity; rendering "blint
    # could not read the section characteristics" under that title is the
    # two-outcomes-one-rule conflation ground rule 14 forbids, and it would
    # accuse a driver of a violation blint never observed. The gap is not
    # swallowed either: hvci_compatibility.compatible is null and
    # undetermined_conditions names each one, which is where a blind spot
    # belongs (rule 32).
    return True


def check_boot_start_integritycheck(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports a boot-start driver without /INTEGRITYCHECK (04/B).

    ``/INTEGRITYCHECK`` (FORCE_INTEGRITY) is mandatory for boot-start
    drivers - the images winload loads before the kernel can enforce
    signature policy any other way. Boot-start-ness is determined
    statically exactly once: the WINDOWS_BOOT_APPLICATION subsystem. For
    every other driver, StartType lives in the registry blint does not
    read, so the fact is undetermined and this rule stays silent rather
    than assume (rule 11). The flag's absence must be *computed* - a
    driver whose DLL-characteristics source was absent is undetermined
    and passes silently (the key is then not in kernel_hardening).
    """
    driver = _driver_block(metadata)
    if not driver:
        return True
    hardening = driver.get("kernel_hardening") or {}
    if hardening.get("boot_start") is not True:
        return True
    if hardening.get("force_integrity") is False:
        return "/INTEGRITYCHECK (FORCE_INTEGRITY) is absent on a boot-start driver"
    # force_integrity absent from the block means the DLL-characteristics
    # source was unreadable: undetermined, not absent - the rule stays
    # silent (ground rule 32).
    return True


def check_msix_restricted_capability(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports the restricted capabilities an MSIX/Appx manifest declares.

    Restricted capabilities (the ``rescap`` namespace — ``runFullTrust``,
    ``allowElevation``, ``broadFileSystemAccess`` and friends) are the
    declarations that take a packaged application out of the app container:
    each one is named in the finding because each names a different
    capability surface. The verdict follows the declared facts only —
    blint performs no review of the package's store approval — and reads
    the counted total, so a manifest past the listing cap still fires (the
    W3.2 lesson: a listing bound must not become a detection boundary).
    """
    container = metadata.get("container")
    if not isinstance(container, dict):
        return True
    restricted = container.get("capabilities", {}).get("restricted") or []
    counted = container.get("restricted_capability_count") or 0
    if not restricted and not counted:
        return True
    if not restricted:
        # Counted but unlisted. The engine treats any string as a finding,
        # so returning the empty join would have titled it "(...)" with
        # nothing inside — a finding that names nothing (rule 11). The
        # count is what blint determined, so the count is what it says.
        return f"{counted} restricted capabilities"
    return ", ".join(str(name) for name in restricted[:10])


def check_dll_characteristics(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports mandatory DLL characteristics the image does not carry.

    Membership is tested against the structured ``flags`` list decoded from
    the numeric bitfield (pe_constants), never against rendered enum text:
    LIEF 1.0 renders DLL_CHARACTERISTICS members as integers (V1), which made
    every value read as missing. The joined-string fallback keeps metadata
    exported before the structured block existed (parse cache) working.

    An image whose bitfield is zero carries none of the mandatory values, so
    it reports all of them. Keying the decision off the joined string instead
    would let the least hardened PE of all pass silently.
    """
    missing: list[str] = []
    structured = metadata.get("dll_characteristics_structured")
    mandatory_values = rule_obj.get("mandatory_values", [])
    if isinstance(structured, dict) and "flags" in structured:
        flag_names = {str(v).upper() for v in structured.get("flags") or []}
        missing += [c for c in mandatory_values if str(c).upper() not in flag_names]
    elif dll_characteristics := metadata.get("dll_characteristics"):
        missing += [c for c in mandatory_values if c not in dll_characteristics]
    if missing:
        return ", ".join(missing)
    return True


def check_codesign(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    if metadata.get("code_signature"):
        code_signature = metadata.get("code_signature")
        return not code_signature or code_signature.get("available") is not False
    return True


def _hardened_runtime_exception_entitlement(
    metadata: dict[str, Any], key: str
) -> bool:
    """Whether any signature claims this hardened runtime exception entitlement.

    Reads every parsed code signature of the file (the top-level one and,
    for a universal binary, each slice's), and in each both entitlement
    slots through :func:`blint.lib.codesign_macho.entitlement_slots` (no
    second plist parser). The entitlement counts as claimed when any slot
    sets it to true: both slots are hashed into the CodeDirectory, so a
    slot that disagrees with the other was written that way on purpose,
    and a weakening claimed anywhere is reported. False when no slot
    decoded (no signature, an unparsed blob) so the caller stays silent,
    and false for a key set to false or to anything but a boolean true.
    """
    signatures = [metadata.get("code_signature")]
    for slice_summary in metadata.get("slices") or []:
        if isinstance(slice_summary, dict):
            signatures.append(slice_summary.get("code_signature"))
    return any(
        slot.get(key) is True for signature in signatures for slot in entitlement_slots(signature)
    )


def check_macho_allow_jit(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """The com.apple.security.cs.allow-jit hardened runtime exception.

    Apple's Hardened Runtime documentation (developer.apple.com,
    Hardened Runtime, Runtime Exceptions): the entitlement lets the app
    create writable and executable memory through MAP_JIT, which the
    hardened runtime disallows by default because writable code pages turn
    any memory-write primitive into code execution. Legitimate for
    just-in-time compilers, and still a weakening of W^X worth naming.
    """
    if _hardened_runtime_exception_entitlement(metadata, "com.apple.security.cs.allow-jit"):
        return (
            "com.apple.security.cs.allow-jit: the process may create writable "
            "and executable memory (MAP_JIT)"
        )
    return True


def check_macho_allow_unsigned_executable_memory(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """The com.apple.security.cs.allow-unsigned-executable-memory exception.

    Apple's Hardened Runtime documentation: the entitlement lets the app
    create writable and executable memory without MAP_JIT's restrictions,
    and Apple's own text warns it exposes the app to common
    memory-unsafety vulnerabilities.
    """
    if _hardened_runtime_exception_entitlement(
        metadata, "com.apple.security.cs.allow-unsigned-executable-memory"
    ):
        return (
            "com.apple.security.cs.allow-unsigned-executable-memory: the process "
            "may create writable and executable memory without MAP_JIT"
        )
    return True


def check_macho_disable_executable_page_protection(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """The com.apple.security.cs.disable-executable-page-protection exception.

    Apple's Hardened Runtime documentation calls this an extreme
    entitlement: it disables the executable-page code signing protections
    for the process (it encompasses allow-unsigned-executable-memory's
    behavior), so the process's executable pages can be rewritten without
    detection.
    """
    if _hardened_runtime_exception_entitlement(
        metadata, "com.apple.security.cs.disable-executable-page-protection"
    ):
        return (
            "com.apple.security.cs.disable-executable-page-protection: executable-page "
            "code signing protections are disabled for the process"
        )
    return True


def _profile_or_clean(metadata: dict[str, Any]) -> dict[str, Any] | None:
    """The bundle's decoded provisioning profile, or None when nothing is judged.

    A binary without an embedded profile is clean for the profile rules: the
    absence of a profile is the ordinary case (App Store distribution), and
    an unparseable profile is reported through its own ``parse_status``
    rather than guessed at.
    """
    profile = metadata.get("provisioning_profile")
    if isinstance(profile, dict) and profile.get("parse_status") == "parsed":
        return profile
    return None


def check_profile_expired(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Fails when the embedded profile's validity window closed.

    An expired profile stops the app from launching (or blocks distribution
    in the enterprise case), so this reports the date it lapsed.
    """
    profile = _profile_or_clean(metadata)
    if profile is None:
        return True
    if is_expired(profile):
        return f"profile '{profile.get('name')}' expired {profile.get('expires')}"
    return True


def check_profile_development(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Fails when the shipped profile provisions a development build.

    A development profile signs ``get-task-allow``: any process entitled to
    debug can attach to the shipping binary, and the app only runs on the
    devices listed in the profile. Release builds must not carry one.
    """
    profile = _profile_or_clean(metadata)
    if profile is None:
        return True
    if is_development(profile):
        detail = f"get-task-allow in profile '{profile.get('name')}'"
        if entitlement(profile, "aps-environment") == "development":
            detail += ", development APNs environment"
        return detail
    return True


def check_profile_wildcard(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Fails when the profile's application identifier is a wildcard.

    A ``<team-id>.*`` identifier lets the signing identity cover any bundle
    ID, which weakens what the signature attests.
    """
    profile = _profile_or_clean(metadata)
    if profile is None:
        return True
    if is_wildcard(profile):
        return f"wildcard application identifier '{application_identifier(profile)}'"
    return True


def check_trust_info(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    if (resources := metadata.get("resources")) and (manifest := resources.get("manifest")):
        attribs_dict = parse_pe_manifest(manifest)
        if not attribs_dict:
            return True
        allowed_values = rule_obj.get("allowed_values", {})
        for k, v in allowed_values.items():
            manifest_k = attribs_dict.get(k)
            if isinstance(v, dict) and isinstance(manifest_k, dict):
                for vk, vv in v.items():
                    if str(manifest_k.get(vk)).lower() != str(vv).lower():
                        return f"{vk}:{manifest_k.get(vk)}"
    return True


def check_build_path_leak(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports a CodeView PDB reference that leaks a build-machine path.

    The PDB path is embedded so the linker can find symbols; it names the
    build agent's directory tree, and CI runs leak usernames and internal
    hostnames with it (``D:\\a\\1\\b\\...`` is Azure DevOps' work tree). A
    bare filename or a relative path leaks no structure and passes; an
    absolute path (drive letter or UNC) is the finding, carried as the
    evidence.
    """
    codeview = (metadata.get("debug") or {}).get("codeview") or {}
    pdb_path = str(codeview.get("pdb_path") or "")
    if not pdb_path:
        return True
    if (len(pdb_path) >= 2 and pdb_path[1] == ":") or pdb_path.startswith("\\\\"):
        return pdb_path
    return True


def check_libc_portability(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports interfaces that bind the binary to one C library implementation.

    Availability is measured per symbol (see INTERFACE_LIBC_AVAILABILITY in
    elf_abi): an interface both glibc 2.41 and musl 1.2.6 export is a
    non-standard extension but NOT a portability block, so it is not a
    finding. What fires is the interface the binary's own libc does not share
    with the other one - glibc-only interfaces on a glibc binary, musl-only
    interfaces on a musl binary - and the evidence names which libc it
    measured, so musl's own interface is never called glibc-specific. When
    the libc cannot be identified, any implementation-specific binding is
    named with its provider rather than guessed at.

    Bionic is out of scope (ground rule 35): the measurement spans glibc and
    musl only, and judging a bionic binary by it calls bionic-exported
    interfaces "glibc-specific" - on the tier-0 corpus the driver is
    __register_atfork, which bionic's libc.so exports (A0.3: 604 false
    positives across the three images, zero after this gate).
    """
    abi = metadata.get("abi_analysis") or {}
    features = abi.get("features") or {}
    libc = abi.get("libc")
    if libc == "bionic":
        return True
    if libc == "glibc":
        specific = features.get("glibc_specific_imports") or []
        if not specific:
            return True
        return (
            f"glibc-specific (measured against glibc 2.41 / musl 1.2.6): "
            f"{', '.join(specific[:10])}"
        )
    if libc == "musl":
        specific = features.get("musl_specific_imports") or []
        if not specific:
            return True
        return (
            f"musl-specific (measured against musl 1.2.6 / glibc 2.41): "
            f"{', '.join(specific[:10])}"
        )
    by_provider = []
    if glibc_only := features.get("glibc_specific_imports") or []:
        by_provider.append(f"glibc-specific: {', '.join(glibc_only[:5])}")
    if musl_only := features.get("musl_specific_imports") or []:
        by_provider.append(f"musl-specific: {', '.join(musl_only[:5])}")
    if not by_provider:
        return True
    return "; ".join(by_provider)


def check_abi_floor(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str | dict:
    """Reports a GLIBC symbol-version floor above the deployment baseline.

    The baseline is the user's deployment target when one was set through
    ``--glibc-baseline`` / ``BLINT_GLIBC_BASELINE``, and the rule's built-in
    default otherwise. The provenance changes what the finding means: a floor
    above a baseline somebody chose is a deployment error (``medium``), a
    floor above a built-in default nobody chose is a note (``info``), and the
    finding says which of the two it used.

    Only GLIBC floors are compared - a glibc baseline says nothing about the
    GLIBCXX/libstdc++ floor or any other provider, whose requirements stay in
    ``abi_analysis.requirements``. musl and bionic binaries carry no GLIBC
    version nodes, so the rule cannot apply to them (ground rule 35: a rule
    must not fire where its concept does not exist).
    """
    abi = metadata.get("abi_analysis") or {}
    if abi.get("libc") in ("musl", "bionic"):
        return True
    required = abi.get("min_glibc_version")
    if not required:
        return True
    user_baseline = _user_glibc_baseline()
    baseline = user_baseline or str(rule_obj.get("baseline_version") or "").strip()
    if not baseline:
        return True
    if version_sort_key(required) <= version_sort_key(baseline):
        return True
    if user_baseline:
        return {
            "severity": "medium",
            "evidence": (
                f"GLIBC floor {required} exceeds the configured baseline {baseline} "
                f"({GLIBC_BASELINE_ENV})"
            ),
        }
    return {
        "severity": "info",
        "evidence": (
            f"GLIBC floor {required} exceeds the built-in default baseline {baseline}; "
            f"set --glibc-baseline or {GLIBC_BASELINE_ENV} to your deployment target "
            "to make this a policy finding"
        ),
    }


def check_runtime_loading(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Reports library names the binary could load at runtime - as strings.

    The evidence is never an observed load: it is library-name strings from
    the image's data sections, paired with the loader entry points
    (dlopen / LoadLibrary* / NSAddImage / ...) the binary imports. The
    finding states both, so a reader cannot mistake it for a trace.

    With no imported loader entry point the rule is suppressed rather than
    lowered: the binary has no way to open a library by name, so however
    many library-shaped strings it carries (name tables, message catalogs,
    loader manifests), a finding titled "loads libraries" would be a false
    claim at any severity.
    """
    recovered = metadata.get("recovered_dependencies") or []
    confident = [
        entry["name"] for entry in recovered if entry.get("confidence") in ("high", "medium")
    ]
    if not confident:
        return True
    entry_points = imported_loader_entry_points(metadata)
    if not entry_points:
        return True
    names = ", ".join(sorted(confident)[:10])
    loaders = ", ".join(sorted(entry_points))
    return (
        f"library-name strings ({names}) paired with imported loader entry "
        f"points ({loaders}); the strings are evidence, not observed loads"
    )


def check_link_closure(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    # Only meaningful when closure resolution ran; an absent block means the
    # question was never asked, which is not a failure.
    closure = metadata.get("link_closure")
    if not closure:
        return True
    problems = [entry["name"] for entry in closure.get("missing") or []]
    if unresolved := closure.get("unresolved_symbol_count"):
        problems.append(f"{unresolved} unresolved symbols")
    if not problems:
        return True
    return ", ".join(problems[:10])


def check_search_path(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    # A search path entry that is relative or world writable lets a directory
    # outside the package decide which library answers first.
    closure = metadata.get("link_closure") or {}
    risky = closure.get("risky_search_paths") or []
    if not risky:
        return True
    return ", ".join(f"{entry['kind']} {entry['path']} ({entry['issue']})" for entry in risky[:5])


def check_unused_dependencies(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    # Only meaningful once symbols can be attributed to libraries; without that
    # every dependency looks unused.
    hygiene = metadata.get("link_hygiene") or {}
    unused = [entry["name"] for entry in hygiene.get("unused_dependencies") or []]
    if not unused:
        return True
    return ", ".join(unused[:10])


def check_undeclared_dependencies(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    # A library supplying symbols without being declared is reached through
    # someone else's dependency list, which is not a contract.
    hygiene = metadata.get("link_hygiene") or {}
    undeclared = [entry["name"] for entry in hygiene.get("undeclared_dependencies") or []]
    if not undeclared:
        return True
    return ", ".join(undeclared[:10])


def check_security_property(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    """Fire only on a property that was computed and found False.

    The tristate discipline at the rule layer: a property key absent from
    ``security_properties`` means the source it is computed from was absent
    (P2.4), so there is nothing to claim and the rule stays silent. Reading
    an omitted key as a failure is what made CHECK_ENCLAVE/CHECK_XFG/
    CHECK_CET fire on every file blint could not even parse as a PE (V4).
    """
    properties = metadata.get("security_properties") or {}
    key = rule_obj.get("property_key")
    if not key:
        return True
    value = properties.get(key)
    if value is None:
        return True
    return value is True


def _pe_property_check(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    """The security-properties verdict for PEs only.

    The PE rules share the tristate verdict with the generic check but not
    the scope: `cet_shadow_stack` exists for ELF too, where it comes from
    the .note.gnu.property CET bits that CHECK_X86_CET owns, and an ELF
    that reaches a PE-scoped rule through a genericbinary exe_type would
    otherwise be judged by a fact it never wrote. Files blint parsed as PE
    are the rule's whole world. An ARM64EC image names AMD64 in its file
    header although most of its code is ARM64EC, so neither x64 rule
    assesses it.
    """
    if str(metadata.get("binary_type") or "").upper() != "PE":
        return True
    if (metadata.get("security_properties") or {}).get("arm64ec") is True:
        return True
    return check_security_property(f, metadata, rule_obj)


def check_pe_cet_compat(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    """x64 PE whose debug directory makes no CET shadow stack claim.

    Fires when the EX_DLLCHARACTERISTICS debug entry was read and carries
    no CET_COMPAT bit; the machine_types gate on the rule keeps x86 (Windows
    enforces shadow stacks only for 64-bit code), ARM64 (whose linker
    refuses /CETCOMPAT) and every other family out.
    """
    return _pe_property_check(f, metadata, rule_obj)


def check_pe_eh_cont(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool:
    """x64 PE whose readable load configuration carries no EH continuation
    table flag."""
    return _pe_property_check(f, metadata, rule_obj)


def check_packed(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """Flag binaries whose entropy analysis found packing evidence.

    Follows the checks convention: True means clean, a string carries the
    finding detail, and False would mean the rule fired without evidence.
    """
    packing = (metadata.get("entropy") or {}).get("packing") or {}
    likelihood = packing.get("packed_likelihood")
    if likelihood not in ("high", "medium"):
        return True
    packers = packing.get("packers") or []
    findings = packing.get("findings") or []
    detail = ", ".join(packers) if packers else ", ".join(findings[:5])
    return f"packing evidence ({likelihood}): {detail}" if detail else True


# --- A3 (02/B): the bionic loader's own rules (ground rule 37) ---------------
#
# Every rule in this family is bionic's behaviour, quoted at a named tag of
# android-changes-for-ndk-developers.md, and each states the API level the
# loader enforces it from. A rule fires only when the app's targetSdk means
# the loader enforces it; a standalone .so has no app context, so its
# finding states the enforcement level without assuming one.

def _android_facts(metadata: dict[str, Any]) -> dict[str, Any] | None:
    """The bionic facts block, or None for a file that is not Android's."""
    if str(metadata.get("binary_type") or "").upper() != "ELF":
        return None
    if not metadata.get("is_targeting_android"):
        return None
    facts = metadata.get("android")
    return facts if isinstance(facts, dict) else None


def _app_context(metadata: dict[str, Any]) -> dict[str, Any]:
    """The app manifest facts, or an empty dict when there is no app.

    An app that declares no targetSdkVersion targets its minSdkVersion,
    which is the level the loader then applies its compatibility rules at.
    """
    container = metadata.get("container") or {}
    if container.get("role") != "apk-so-member":
        return {}
    target_sdk = container.get("target_sdk")
    return {
        "min_sdk": container.get("min_sdk"),
        "target_sdk": target_sdk if target_sdk is not None else container.get("min_sdk"),
        "extract_native_libs": (container.get("extract_native_libs") or {}).get("value"),
    }


def _target_sdk_at_least(context: dict[str, Any], level: int) -> bool | None:
    """Whether the loader enforces for this app, or None without a manifest."""
    target_sdk = context.get("target_sdk")
    if target_sdk is None:
        return None
    return target_sdk >= level


def check_android_textrel(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """Text relocations: bionic refuses to load for apps targeting API 23+.

    android-changes-for-ndk-developers.md, "Text Relocations (Enforced for
    API level >= 23)": "Apps with a target API level >= 23 cannot load
    shared objects that contain text relocations ... This was only a change
    for 32-bit, because 64-bit never supported text relocations." The
    linker warned from API 19 and refuses from API 23 (bionic linker reads
    DT_TEXTREL/DF_TEXTREL; the doc notes the flag alone is decisive).
    """
    facts = _android_facts(metadata)
    if not facts or not facts.get("text_relocations"):
        return True
    context = _app_context(metadata)
    enforced = _target_sdk_at_least(context, 23)
    if enforced is False:
        return True
    detail = "DT_TEXTREL or DF_TEXTREL present; code pages must be writable during relocation"
    if enforced is None:
        return f"{detail}; the loader refuses from API 23"
    return f"{detail}; the loader refuses this app (targets API {context['target_sdk']} >= 23)"


def check_android_wx_load(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """W+X LOAD segments: bionic refuses for apps targeting API 26+.

    android-changes-for-ndk-developers.md, "Writable and Executable
    Segments (Enforced for API level >= 26)": "For security, data shouldn't
    be executable and code shouldn't be writable. This means that the W ...
    and E ... flags should be mutually exclusive. This wasn't historically
    enforced, but is now." CHECK_WX_SEGMENTS skips bionic binaries so this
    rule owns the case with the enforcement context instead of
    double-reporting it.
    """
    facts = _android_facts(metadata)
    if not facts:
        return True
    wx = metadata.get("wx_segments") or []
    if not wx:
        return True
    context = _app_context(metadata)
    enforced = _target_sdk_at_least(context, 26)
    if enforced is False:
        return True
    names = ", ".join(
        entry.get("name") for entry in wx[:5] if entry.get("name")
    )
    detail = f"writable+executable LOAD segments ({names})"
    if enforced is None:
        return f"{detail}; the loader refuses from API 26"
    return f"{detail}; the loader refuses this app (targets API {context['target_sdk']} >= 26)"


def check_android_no_soname(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """Missing DT_SONAME: enforced from API level >= 23.

    android-changes-for-ndk-developers.md, "Missing SONAME (Enforced for
    API level >= 23)": "Each ELF shared object ('native library') must have
    a SONAME ... A missing SONAME may lead to runtime issues such as the
    wrong library being loaded: the filename is used instead when this
    attribute is missing."
    """
    facts = _android_facts(metadata)
    if not facts or facts.get("soname"):
        return True
    context = _app_context(metadata)
    enforced = _target_sdk_at_least(context, 23)
    if enforced is False:
        return True
    detail = "no DT_SONAME; the loader falls back to the file name"
    if enforced is None:
        return f"{detail}; required from API 23"
    return f"{detail}; required for this app (targets API {context['target_sdk']} >= 23)"


def check_android_abs_needed(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """Absolute DT_NEEDED: bionic honours the path from API 23 and fails.

    android-changes-for-ndk-developers.md, "Invalid DT_NEEDED Entries
    (Enforced for API level >= 23)": "Before API level 23, Android's
    dynamic linker ignored the full path ... Since API level 23 the runtime
    linker will honor the DT_NEEDED exactly and so it won't be able to load
    the library if it is not present in that exact location on the device."
    Some build systems insert a build-host path, which can never exist on
    the device.
    """
    facts = _android_facts(metadata)
    if not facts or not facts.get("needed_absolute"):
        return True
    context = _app_context(metadata)
    enforced = _target_sdk_at_least(context, 23)
    if enforced is False:
        return True
    needed = [
        entry.get("name") for entry in metadata.get("dynamic_entries") or []
        if entry.get("tag") == "NEEDED" and "/" in (entry.get("name") or "")
    ]
    detail = f"DT_NEEDED carries a path ({needed[:2]}); it can never resolve on the device"
    if enforced is None:
        return f"{detail}; honoured literally from API 23"
    return f"{detail}; the loader honours it literally for this app (targets API {context['target_sdk']} >= 23)"


def check_android_page_16k(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """64-bit library not 16 KB compatible: the Google Play requirement.

    Policy page as fetched 2026-09-25
    (developer.android.com/guide/practices/page-sizes): "all apps targeting
    Android 15 (API level 35) and higher must support 16 KB memory page
    sizes on 64-bit devices on Google Play. Starting February 1, 2027, if
    your app updates don't support 16 KB memory page sizes, you won't be
    able to release these updates." 32-bit ABIs are exempt (rule 35).
    """
    facts = _android_facts(metadata)
    page = (facts or {}).get("page_alignment")
    if page is None:
        return True
    machine = str(metadata.get("machine_type") or "").upper()
    # LIEF renders the riscv64 machine as RISCV; the ELF class decides
    # 64-bit-ness (LIEF 1.0 exposes no is_64 header attribute). The 32-bit
    # ABIs (armeabi-v7a, x86) are exempt and never flagged (rule 35).
    if machine not in ("AARCH64", "X86_64", "RISCV") or metadata.get("class") != "ELF64":
        return True
    incompatible = page["min_load_align"] < 16384 or page["mod_16384_incongruent"]
    if not incompatible:
        return True
    context = _app_context(metadata)
    enforced = _target_sdk_at_least(context, 35)
    if enforced is False:
        return True
    reasons = [f"min PT_LOAD p_align {page['min_load_align']}"]
    if page["mod_16384_incongruent"]:
        reasons.append(
            f"{len(page['mod_16384_incongruent'])} LOAD segment(s) with "
            "p_offset != p_vaddr mod 16384"
        )
    detail = "not 16 KB-page compatible: " + "; ".join(reasons)
    if enforced is None:
        # No app targetSdk (a standalone .so, such as a system image's
        # library): the Play requirement applies to no known app, so the
        # layout fact is reported below the policy's severity.
        return {
            "severity": "medium",
            "evidence": f"{detail}; Play requires 16 KB support from targetSdk 35",
        }
    return f"{detail}; Play requires it for this app (targets API {context['target_sdk']} >= 35)"


def check_android_relro_16k(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """RELRO end not 16 KB aligned while writable data follows it.

    Android's page-sizes guidance (developer.android.com/guide/practices/
    page-sizes, "Check the RELRO security flag"): when GNU_RELRO shares a
    writable LOAD segment with subsequent writable data, the end address of
    the GNU_RELRO segment (VirtAddr + MemSiz) must be 16 KB aligned.
    Otherwise the linker marks the 16 KB page containing the RELRO end
    read-only, the adjacent writable data in the rest of that page becomes
    read-only with it, and the app crashes with SIGSEGV when that data is
    written. The same page lists the compliant alternatives this rule
    honours: an end that is 16 KB aligned, and a RELRO segment that fills
    the rest of its LOAD segment (no writable data shares the trailing
    page). A library without a RELRO segment is not assessed at all, nor
    is one whose RELRO segment lies in no LOAD segment (a malformed file).
    The 32-bit ABIs are exempt, as for the page-size rule: the 16 KB page
    requirement applies to 64-bit devices only.
    """
    facts = _android_facts(metadata)
    relro = (facts or {}).get("relro_end_alignment")
    if not isinstance(relro, dict):
        return True
    machine = str(metadata.get("machine_type") or "").upper()
    if machine not in ("AARCH64", "X86_64", "RISCV") or metadata.get("class") != "ELF64":
        return True
    if relro.get("end_mod_16384") == 0:
        return True
    if relro.get("fills_load") is not False:
        return True
    return (
        f"RELRO segment ends at 0x{relro.get('end_vaddr', 0):x} "
        f"({relro.get('end_mod_16384', 0)} bytes past a 16 KB boundary) with writable "
        "data following it in the same LOAD segment; on a 16 KB device the loader "
        "read-only-protects that data too and the app crashes when it is written. "
        "Rebuild with -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384"
    )


def check_stubbed_tls_verify(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """BoringSSL's certificate check returns a constant instead of running.

    Reads ``tls_certificate_check``. Only the ``stubbed`` state fires: a check
    that was not found or not assessed is no evidence in either direction, and
    the metadata keeps those states apart.
    """
    block = metadata.get("tls_certificate_check")
    if not isinstance(block, dict) or block.get("state") != "stubbed":
        return True
    stubbed = next(
        (item for item in block.get("functions") or [] if item.get("state") == "stubbed"), {}
    )
    return (
        f"the function at {stubbed.get('address')} (method table slot "
        f"{stubbed.get('table_slot')}) {_returned_text(stubbed)} at its entry; the code that "
        "verified the server or client certificate chain is still in the file but never runs"
    )


def check_stubbed_functions(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Functions that return at once although their unwind record says otherwise.

    Reads ``stubbed_functions``. A file that was not assessed never fires, and
    its block carries the reason.
    """
    block = metadata.get("stubbed_functions")
    if not isinstance(block, dict) or not block.get("count"):
        return True
    shown = [
        f"{item.get('name')} at {item.get('address')} {_returned_text(item)}, "
        f"unwind extent {item.get('extent_size')} bytes"
        for item in (block.get("functions") or [])[:3]
    ]
    count = block["count"]
    more = f"; {count - len(shown)} more" if count > len(shown) else ""
    return f"{count} function{'s' if count != 1 else ''}: {'; '.join(shown)}{more}"


def _returned_text(record: dict[str, Any]) -> str:
    value = record.get("returned_constant")
    return "returns immediately" if value is None else f"returns the constant {value}"


def check_android_extract_native_libs(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Compressed or unaligned .so while extractNativeLibs=false.

    android-changes-for-ndk-developers.md, "Opening shared libraries
    directly from an APK": with ``android:extractNativeLibs="false"``, "Any
    .so file that you want to load directly from your APK must be page
    aligned (on a 4096-byte boundary) in the zip file and stored
    uncompressed" — the loader enforces this from API level 23. Needs the
    app context: a standalone .so run has no manifest to read.
    """
    facts = _android_facts(metadata)
    if not facts:
        return True
    context = _app_context(metadata)
    if not context:
        return True  # no manifest fact, nothing to enforce against
    if context["extract_native_libs"] is not False:
        return True
    container = metadata.get("container") or {}
    # The compression and alignment facts come from the zip scan of this
    # unit's primary member.
    if container.get("compression") != "stored":
        what = f"{container.get('compression') or 'compressed'} (not stored)"
    elif container.get("offset_mod_4096"):
        what = f"stored {container['offset_mod_4096']} bytes past a 4096 boundary"
    else:
        return True
    return (
        f"extractNativeLibs=false but the .so is {what}; the loader loads it "
        "straight from the APK only when stored and page-aligned"
    )


def check_android_bti_pac(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """arm64 library built without BTI/PAC (hardening gap, rule 35).

    Branch protection is an AArch64-only property (LLVM
    GNU_PROPERTY_AARCH64_FEATURE_1_AND); on arm32/x86 this rule never
    runs. NDK builds opt in with ``-mbranch-protection=standard``; the
    Android platform builds its own arm64 libraries with BTI/PAC.
    """
    facts = _android_facts(metadata)
    if not facts or str(metadata.get("machine_type") or "").upper() != "AARCH64":
        return True
    if facts.get("aarch64_features"):
        return True
    return "no .note.gnu.property BTI/PAC; arm64 code is not branch-protected (rebuild with -mbranch-protection=standard)"


def check_android_memtag(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """MTE posture of an arm64 library, informational (rule 35).

    The .note.android.memtag note says the loader must prepare heap and/or
    stack tagging and in which mode (bionic reads it at load; LLVM's
    --android-memtag-mode writes it). A positive posture fact like
    FORTIFIED_LIBC_IN_USE: its presence is the finding, its absence is the
    Android norm today and fires nowhere.
    """
    facts = _android_facts(metadata)
    memtag = (facts or {}).get("memtag")
    if not memtag or str(metadata.get("machine_type") or "").upper() != "AARCH64":
        return True
    targets = []
    if memtag.get("heap"):
        targets.append("heap")
    if memtag.get("stack"):
        targets.append("stack")
    detail = " + ".join(targets) if targets else "no memory selected"
    return (
        f"MTE note: {memtag['level']} tag checking on {detail}; the loader "
        "prepares tagged memory at load time"
    )


def _third_party_inf(metadata: dict[str, Any]) -> dict[str, Any] | None:
    """The INF block of a non-Microsoft driver package, or None.

    Windows' own inbox packages are left to Microsoft's servicing; these
    rules are about vendor code that Plug and Play installs on its own.
    """
    block = metadata.get("inf")
    if not isinstance(block, dict) or block.get("refused"):
        return None
    provider = str((block.get("version") or {}).get("provider") or "").strip().lower()
    if provider.startswith("microsoft"):
        return None
    return block


def _device_ids_note(block: dict[str, Any]) -> str:
    ids = block.get("external_ids") or []
    shown = ", ".join(str(device_id) for device_id in ids[:3])
    more = f" and {len(ids) - 3} more" if len(ids) > 3 else ""
    return f"matched by {shown}{more}"


def check_pnp_vendor_coinstaller(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """A vendor co-installer in a package a pluggable device can pull in."""
    block = _third_party_inf(metadata)
    if not block or not block.get("external_bus"):
        return True
    vendor = [co for co in block.get("co_installers") or [] if not co.get("framework")]
    if not vendor:
        return True
    names = ", ".join(sorted({f"{co.get('dll')} ({co.get('scope')})" for co in vendor}))
    return f"co-installer {names}; {_device_ids_note(block)}"


def check_pnp_system_service(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """A SYSTEM user-mode service in a package a pluggable device can pull in."""
    from blint.lib.inf import privileged_roles

    block = _third_party_inf(metadata)
    if not block or not block.get("external_bus"):
        return True
    services = [role for role in privileged_roles(block) if role["role"] == "system_service"]
    if not services:
        return True
    names = ", ".join(
        sorted(
            {
                f"{role.get('name')} ({role.get('binary_name')}, {role.get('start')} start)"
                for role in services
            }
        )
    )
    return f"service {names}; {_device_ids_note(block)}"


def check_pnp_installer_software(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """AddSoftware that runs an installer as SYSTEM after a pluggable device installs."""
    block = _third_party_inf(metadata)
    if not block or not block.get("external_bus"):
        return True
    software = [item for item in block.get("software") or [] if item.get("software_type") == 1]
    if not software:
        return True
    names = ", ".join(
        sorted(
            {f"{item.get('name')} ({item.get('binary_name') or 'no binary'})" for item in software}
        )
    )
    return f"runs {names}; {_device_ids_note(block)}"


def check_pnp_autoload_registration(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """A vendor package that registers something Windows loads or runs automatically."""
    block = _third_party_inf(metadata)
    if not block or not block.get("pnp_matchable"):
        return True
    registrations = block.get("registrations") or []
    if not registrations:
        return True
    described = sorted(
        {
            f"{entry.get('surface')} ({entry.get('subkey') or 'HKR'}\\{entry.get('value_name')})"
            for entry in registrations
        }
    )
    return "registers " + "; ".join(described[:4])


def check_pnp_writable_code_destination(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """Executable code copied into a directory standard users can write to."""
    block = metadata.get("inf")
    if not isinstance(block, dict) or block.get("refused"):
        return True
    planted = [
        copy
        for copy in block.get("copies") or []
        if copy.get("writable") and copy.get("executable")
    ]
    if not planted:
        return True
    described = sorted(
        {
            f"{copy.get('file')} -> {copy.get('writable')}"
            + (f"\\{copy.get('subdir')}" if copy.get("subdir") else "")
            for copy in planted
        }
    )
    return "copies " + ", ".join(described[:4])


def check_pnp_privileged_component(
    f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]
) -> bool | str:
    """This binary is what a vendor driver package runs as SYSTEM for a pluggable device."""
    context = metadata.get("driver_package")
    if not isinstance(context, dict):
        return True
    described = []
    for package in context.get("packages") or []:
        provider = str(package.get("provider") or "").strip().lower()
        if provider.startswith("microsoft") or not package.get("external_bus"):
            continue
        roles = sorted({str(role.get("role")) for role in package.get("roles") or []})
        if not roles:
            continue
        ids = ", ".join(str(device_id) for device_id in (package.get("external_ids") or [])[:2])
        described.append(f"{'/'.join(roles)} of {package.get('inf')} (matched by {ids})")
    if not described:
        return True
    return "; ".join(described[:2])


def check_x86_cet(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """x86 ELF without CET marking.

    The bits of GNU_PROPERTY_X86_FEATURE_1_AND in .note.gnu.property say
    that every object in the binary is compatible with a feature. The two
    features have a different standing on Linux. Shadow stacks (SHSTK) work
    for 64-bit programs since Linux 6.6, and glibc turns them on for a marked
    program when its glibc.cpu.hwcaps=SHSTK tunable asks for it. IBT is
    enabled for user-space code by neither the mainline kernel nor glibc,
    and 32-bit x86 code gets neither feature.

    The linker keeps a bit only when every input object carries it. When the
    disassembly shows landing pads in a binary without the IBT bit, the
    compiler flag is already in use and one object lost the marking, so the
    advice is to find that object rather than to add the flag.

    Relocatable objects are not loaded as they are, and Android's bionic has
    no CET support, so neither is in scope. Severity is low because a missing
    bit is a compatibility statement the binary does not make, not a defect.
    """
    memory_safety = metadata.get("memory_safety")
    if not isinstance(memory_safety, dict) or not isinstance(memory_safety.get("cet"), dict):
        return True
    if str(metadata.get("elf_type") or "").upper() == "REL":
        return True
    if metadata.get("is_targeting_android") or isinstance(metadata.get("android"), dict):
        return True
    cet = memory_safety["cet"]
    missing = [
        name
        for name, present in (("IBT", cet.get("ibt")), ("SHSTK", cet.get("shstk")))
        if not present
    ]
    if not missing:
        return True
    result = f"{', '.join(missing)} not marked in .note.gnu.property"
    code = cet.get("instructions") or {}
    counts = (
        f"{code.get('landing_pad_function_count')} of {code.get('function_count')} "
        "functions start with a landing pad"
    )
    if "IBT" in missing and code.get("code_has_landing_pads"):
        result += (
            f", although {counts}; the linker drops the marking when one input object "
            "lacks it, and -Wl,-z,cet-report=error names each such object"
        )
    elif "IBT" in missing and code.get("status") == "measured":
        result += (
            f", and {counts}, too few for code built with them; rebuild with -fcf-protection=full"
        )
    else:
        result += "; rebuild with -fcf-protection=full"
    if str(metadata.get("machine_type") or "").upper() == "I386":
        result += "; Linux and glibc enable neither feature for 32-bit x86 code"
    return result


def check_stack_clash(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """Functions with page-crossing frames and no stack probes.

    The verdict exists only under --disassemble and only when some function
    grows the stack by at least a page, because -fstack-clash-protection
    places its probes exactly there. A verdict that was not measured is
    "not determined" in memory_safety and this check stays silent.
    """
    memory_safety = metadata.get("memory_safety")
    clash = memory_safety.get("stack_clash_protection") if isinstance(memory_safety, dict) else None
    if not isinstance(clash, dict) or clash.get("status") not in ("unprotected", "partial"):
        return True
    names = ", ".join(clash.get("unprobed_functions") or [])
    count = clash.get("unprobed_function_count", 0)
    return (
        f"{count} function(s) grow the stack by a page or more without probing it"
        + (f" ({names})" if names and count <= 3 else "")
        + "; rebuild with -fstack-clash-protection"
    )


def check_fortify(f: str, metadata: dict[str, Any], rule_obj: dict[str, Any]) -> bool | str:
    """String and stdio calls in a build without _FORTIFY_SOURCE.

    Fires only on the "unfortified" state: a glibc binary imports a stdio
    call that every fortified build routes through its __*_chk wrapper and
    carries no wrapper it imports or calls. Static builds and binaries
    with no such import are "not determined", and so are musl and Android
    builds (both may check inline without any wrapper), so none of them
    reach this check.
    """
    memory_safety = metadata.get("memory_safety")
    fortify = memory_safety.get("fortify") if isinstance(memory_safety, dict) else None
    if not isinstance(fortify, dict) or fortify.get("status") != "unfortified":
        return True
    return "imports printf-family calls with no __*_chk wrappers anywhere; rebuild with -O2 -D_FORTIFY_SOURCE=3"

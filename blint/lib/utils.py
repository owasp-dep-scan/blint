import atexit
import base64
import binascii
import functools
import hashlib
import math
import os
import re
import shutil
import string
import tempfile
import threading
from collections.abc import Iterable
from enum import Enum
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from typing import Any

import lief
import multi_demangle
from ar import Archive, ArchiveError
from custom_json_diff.lib.utils import file_write
from defusedxml.ElementTree import ParseError, fromstring
from orjson import orjson
from rich import box
from rich.markup import escape as rich_escape
from rich.table import Table

from blint.config import (
    BLINT_MAX_HEX_BYTES,
    BLINTDB_HOME,
    BLINTDB_IMAGE_URL,
    BLINTDB_LOC,
    BLINTDB_REFRESH,
    BlintOptions,
    fuzzable_names,
    ignore_directories,
    ignore_files,
    secrets_regex,
    strings_allowlist,
)
from blint.cyclonedx.spec import (
    ComponentEvidence,
    ComponentIdentityEvidence,
    FieldModel,
    Method,
    Technique,
)
from blint.db import sqlite_truncation
from blint.lib import oci_pull
from blint.lib.exclude import (
    ExcludeMatcher,
    compile_excludes,
    is_excluded_file,
    prune_excluded_dirs,
)
from blint.logger import LOG, console

CHARSET: str = string.digits + string.ascii_letters + r"""!&@"""

# Known files compressed with ar
KNOWN_AR_EXTNS: tuple[str, ...] = (".a", ".rlib", ".lib")

demangle_options_complete = multi_demangle.DemangleOptions.complete()
demangle_options_name_only = multi_demangle.DemangleOptions.name_only()

_HEX_TRUNCATION_TOTAL: int = 0


def reset_hex_truncation_count() -> None:
    """Resets the process-level counter for truncated undecodable byte fields."""
    global _HEX_TRUNCATION_TOTAL
    _HEX_TRUNCATION_TOTAL = 0


def get_hex_truncation_count() -> int:
    """Returns the process-level count of truncated undecodable byte fields."""
    return _HEX_TRUNCATION_TOTAL


def decode_lief_name(name: Any) -> Any:
    """Return a LIEF name as text.

    LIEF hands back ``bytes`` instead of ``str`` for a name that is not valid
    UTF-8. The undecodable bytes become U+FFFD so the rest of the name stays
    readable. Any other value is returned unchanged.
    """
    if isinstance(name, bytes):
        return name.decode("utf-8", errors="replace")
    return name


def demangle_symbolic_name(symbol: str, name_only: bool = False) -> str:
    """Demangle a symbol, falling back to the library's symbol-hygiene passes.

    Symbols classified as mangled (C++, Rust legacy and v0, Swift, and the
    other supported languages) are demangled. Everything else skips straight
    to ``normalize_symbol``, which maps the pseudo-symbol shapes (anonymous
    locals, ``GCC_except_table*``, ``@feat.00``), rewrites import pointer
    decorations to ``__declspec(dllimport)``, and decodes legacy Rust
    ``$``-escapes and trailing hash suffixes.
    """
    symbol = decode_lief_name(symbol)
    try:
        options = demangle_options_name_only if name_only else demangle_options_complete
        if symbol and multi_demangle.classify_symbol(symbol).get("status") == "mangled":
            demangled_symbol = multi_demangle.demangle_symbol(symbol, options=options)
            if demangled_symbol and demangled_symbol != symbol:
                return demangled_symbol
        # Not mangled, or demangling didn't work
        demangled_symbol = multi_demangle.normalize_symbol(symbol)
        # COFF decoration prefixes can stack (".rdata$.refptr.X"); each
        # hygiene pass peels one, so repeat until fully unwrapped.
        while demangled_symbol.startswith(
            (
                "__declspec(dllimport) __imp_",
                "__declspec(dllimport) _imp_",
                "__declspec(dllimport) .rdata$",
                "__declspec(dllimport) .refptr.",
            )
        ):
            demangled_symbol = multi_demangle.normalize_symbol(
                demangled_symbol.removeprefix("__declspec(dllimport) ")
            )
        return demangled_symbol
    except AttributeError:
        return symbol


def demangle_symbolic_names(symbols: Iterable[str]) -> dict[str, str]:
    """Batch form of :func:`demangle_symbolic_name`, returning a lookup map.

    A symbol table repeats the same name across dynsym, symtab, version
    tables, and GOT/PLT maps, so each distinct name is resolved exactly once
    and the result is looked up per table entry. Names the demangler leaves
    unchanged (unmangled, decorated, or failed) fall back to the per-symbol
    hygiene path, still once per distinct name.

    Args:
        symbols: Raw symbol names; duplicates and ordering are irrelevant.

    Returns:
        A mapping of each distinct input name to its demangled form.
    """
    distinct = list(dict.fromkeys(symbols))
    try:
        demangled = multi_demangle.demangle_symbols(
            distinct, options=demangle_options_complete, unique=False
        )
    except (AttributeError, TypeError):
        demangled = distinct
    return {
        symbol: result if result != symbol else demangle_symbolic_name(symbol)
        for symbol, result in zip(distinct, demangled)
    }


def is_base64(s: str) -> bool:
    """
    Checks if the given string is a valid Base64 encoded string.

    Args:
        s (str or bytes): The string to be checked.

    Returns:
        bool: True if the string is a valid Base64 encoded string.
    """
    try:
        decoded = base64.b64decode(s)
        return s.endswith("==") or base64.b64encode(decoded) == s.encode()
    except (binascii.Error, TypeError, UnicodeError) as e:
        LOG.debug(f"Caught {type(e)}: {e} while checking if {s} is base64")
        return False


def coerce_to_text(value) -> str:
    """Decode a string extracted from a binary into text.

    LIEF returns ``bytes`` rather than ``str`` for extracted strings that are not
    valid UTF-8, which is the majority of them in practice. Callers that assumed
    ``str`` silently discarded those entries, so decoding happens here instead.
    latin-1 is the fallback because it maps every byte to a codepoint without
    loss, keeping entropy calculations and secret regexes meaningful.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")
    return ""


def decode_base64(s: str) -> str:
    """
    This function decodes a Base64 encoded string. It first removes any newline
    characters from the input string. Then, it checks if the string is a valid
    Base64 encoded string using the `is_base64` function. If it is valid, the
    string is decoded using the Base64 decoding algorithm. If the decoded string
    can be successfully decoded as UTF-8, the decoded string is returned.
    Otherwise, the decoded string is returned as a byte string. If the input
    string is not a valid Base64 encoded string, it is returned as is.

    Args:
        s (str or bytes): The Base64 encoded string to be decoded.

    Returns:
      - str or bytes: Decoded string, either a UTF-8 string or a byte string.
    """
    s = s.replace("\n", "")
    if is_base64(s):
        decoded = base64.b64decode(s)
        try:
            return decoded.decode()
        except (binascii.Error, UnicodeError):
            return str(decoded)
    return s


def is_camel_case(s: str) -> bool:
    """
    Checks if the given string follows the camel case naming convention.

    Args:
        s (str): The string to be checked.

    Returns:
        bool: True if the string follows the camel case naming convention.
    """
    s = re.sub(r"[*._#%&!\"]", "", s)
    for x in string.digits:
        if x in s:
            return False
    for x in string.punctuation:
        if x in s:
            return False
    return s != s.lower() and s != s.upper() and "_" not in s


def calculate_entropy(data: str | bytes | bytearray | memoryview) -> float:
    """
    This function calculates the entropy of the given data to measure its
    randomness or predictability. It first performs checks to handle special
    cases, such as empty data or data with a length less than 8. Then, it
    removes certain protocol prefixes from the data to reduce false positives.
    Next, it calculates the entropy based on the character frequencies in the
    data using the Shannon entropy formula. The entropy value represents the
    amount of uncertainty or randomness in the data. Finally, it applies
    additional conditions to adjust the entropy value based on the data's
    characteristics.

    Args:
        data: The data for which entropy needs to be calculated.

    Returns:
        float: The calculated entropy value.
    """
    if isinstance(data, (bytes, bytearray, memoryview)):
        # Overlay and section payloads can be raw bytes.
        data = bytes(data).decode("latin-1", "ignore")

    if not isinstance(data, str):
        return 0

    if not data or len(data) < 8:
        return 0

    if any(text in data for text in strings_allowlist):
        return 0

    entropy = 0.0

    # Remove protocol prefixes which tend to increase false positives
    data = re.sub(r"(file|s3|http(s)?|email|ftp)://", "", data)

    if not data:
        return entropy

    char_count: dict[str, int] = {}
    for char in data:
        char_count[char] = char_count.get(char, 0) + 1

    total_chars = len(data)
    ascii_found = any(char in string.ascii_letters for char in char_count)
    digit_found = any(char in string.digits for char in char_count)
    punctuation_found = any(char in string.punctuation for char in char_count)

    for count in char_count.values():
        p_x = count / total_chars
        entropy += -p_x * math.log(p_x, 256)

    if is_camel_case(data) or data.lower() == data or data.upper() == data:
        return min(0.2, round(entropy, 2))

    if not ascii_found or (not digit_found and not punctuation_found):
        return min(0.4, round(entropy, 2))

    return round(entropy, 2) if punctuation_found else min(0.38, round(entropy, 2))


def check_secret(data: str) -> str:
    """
    This function checks if the given data contains any secrets. It first checks
    if any strings from the allowlist are present in the data. If so, it returns
    an empty string to indicate no secrets found. Then, it iterates over a set
    of regular expressions categorized by secrets and checks if any of the
    regular expressions match the data. If a match is found, it returns the
    corresponding category. If no secrets are found, it returns an empty string.

    Args:
      - data: The data to be checked for secrets.

    Returns:
        str: The category of the secret if found, otherwise an empty string.
    """
    if any(text in data for text in strings_allowlist):
        return ""

    for category, rlist in secrets_regex.items():
        for regex in rlist:
            # Linear prefilter for the hostname-style detectors: the pattern
            # only runs when its anchor literal is present, so a crafted run
            # of hostname characters cannot reach the backtracker at all.
            required = getattr(regex, "required_substring", None)
            if required is not None and required not in data:
                continue
            if regex.search(data):
                return category

    return ""


def is_binary_string(content: bytes) -> bool:
    """
    Method to check if the given content is a binary string
    """
    textchars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x100)) - {0x7F})
    return bool(content.translate(None, textchars))


def is_ignored_file(file_name: str) -> bool:
    """
    Method to find if the given file can be ignored
    :param file_name: File to compare
    :return: Boolean True if file can be ignored. False otherwise
    """
    if not file_name:
        return False
    file_name = file_name.lower()
    extn = "".join(Path(file_name).suffixes)
    if extn in ignore_files or file_name in ignore_files:
        return True
    return any(file_name.endswith(ie) for ie in ignore_files)


# Registries blintdb is published to and trusted from. A reference outside
# this set is honoured (operators run private mirrors) but called out loudly,
# because the reference can come from the ``BLINTDB_IMAGE_URL`` environment
# variable and a poisoned-but-schema-valid DB fully controls SBOM attribution
# (CWE-494). Pin a digest (``...@sha256:<hex>``) to make the pulled bytes
# verifiable rather than trusting a mutable tag.
BLINTDB_TRUSTED_REGISTRIES = ("ghcr.io",)


def _validate_blintdb_ref(ref: str) -> str | None:
    """Return the registry host of a well-formed OCI image reference, else None.

    Rejects references that carry a URL scheme, whitespace, control characters
    or ``..`` traversal — an ``oras`` target is ``registry/repo[:tag|@digest]``,
    never a URL or a path — so a malformed or injected value is refused before
    any network pull instead of being handed to the client verbatim.
    """
    if not ref or not isinstance(ref, str):
        return None
    if "://" in ref or ".." in ref or any(c.isspace() for c in ref):
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in ref):
        return None
    host = ref.split("/", 1)[0]
    # A registry host carries a dot or a port, or is localhost; a bare first
    # segment with neither is a Docker-Hub short name, which blintdb never uses.
    if host != "localhost" and "." not in host and ":" not in host:
        return None
    return host


def blintdb_setup(args: BlintOptions) -> bool:
    """
    This function downloads blint-db package from 'ghcr.io/appthreat/blintdb-vcpkg'
    and puts it into $BLINTDB_LOC path.
    If there is not path in $BLINTDB_LOC, it will add it to $HOME/blindb.
    $USE_BLINTDB is required to be set "true" or "1", in order to use blintdb

    Returns False when a download was needed and did not produce a verified
    blint.db, so ``blint db --download`` can exit non-zero; True otherwise.
    """
    if not os.getenv("USE_BLINTDB") and not args.use_blintdb and not args.db_mode:
        LOG.debug(f"Skipping blintdb setup, USE_BLINTDB={os.getenv('USE_BLINTDB')}")
        return True
    if not os.path.exists(BLINTDB_HOME):
        os.makedirs(BLINTDB_HOME)
    truncated = os.path.exists(BLINTDB_LOC) and sqlite_truncation(BLINTDB_LOC)
    if truncated:
        LOG.error(
            "blintdb at %s is truncated (%d of %d bytes), most likely an interrupted "
            "download; downloading it again.",
            BLINTDB_LOC,
            *truncated,
        )
    # A refresh interrupted after blint.db was first downloaded leaves its
    # .part beside the old database; `blint db --download` resumes it.
    interrupted = args.db_mode and any(
        Path(BLINTDB_HOME).glob(f".{os.path.basename(BLINTDB_LOC)}.*.part")
    )
    # Should we refresh the database
    if (
        os.path.exists(BLINTDB_LOC)
        and not truncated
        and not interrupted
        and not BLINTDB_REFRESH
        and (not args.image_url or args.image_url == BLINTDB_IMAGE_URL)
    ):
        LOG.debug(f"blintdb is present at {BLINTDB_LOC}. Skipping refresh.")
        return True
    try:
        target_url = args.image_url if args.db_mode and args.image_url else BLINTDB_IMAGE_URL
        host = _validate_blintdb_ref(target_url)
        if host is None:
            LOG.error(
                "Refusing to pull blintdb from a malformed image reference: %r. "
                "Expected registry/repo[:tag|@sha256:<digest>].",
                target_url,
            )
            return False
        if host not in BLINTDB_TRUSTED_REGISTRIES:
            LOG.warning(
                "blintdb image %s is not on a trusted registry (%s); a poisoned "
                "database controls SBOM attribution. Pin a digest to verify it.",
                target_url,
                ", ".join(BLINTDB_TRUSTED_REGISTRIES),
            )
        elif "@sha256:" not in target_url:
            LOG.debug(
                "blintdb image %s is pinned by tag, not digest; the pulled bytes are not verified",
                target_url,
            )
        LOG.info(f"About to download the blintdb from {target_url} to {BLINTDB_HOME}")
        pulled = oci_pull.stream_pull(target_url, BLINTDB_HOME)
        # The pull names what it wrote by resolved path; BLINTDB_HOME may be
        # relative or reached through a symlink (/tmp on macOS).
        expected = os.path.realpath(BLINTDB_LOC)
        if expected not in [os.path.realpath(path) for path in pulled]:
            LOG.error(
                "Pulled artifact did not contain a blint.db layer: %s",
                [path.name for path in pulled],
            )
            return False
        os.environ["USE_BLINTDB"] = "true"
        LOG.debug(f"Blintdb stored at {BLINTDB_HOME}")
    except Exception as e:
        LOG.error(f"Blintdb Download failed: {e}")
        return False
    return True


def is_exe(src: str) -> bool:
    """
    Detect if the source is a binary file

    Args:
        src: Source path

    Returns:
         bool: True if binary file. False otherwise.
    """
    if os.path.isfile(src):
        try:
            with open(src, "rb") as f:
                data = f.read(1024)
            return is_binary_string(data)
        except (TypeError, OverflowError, ValueError, OSError) as e:
            LOG.debug(f"Caught {type(e)} while reading file: {src}")
            return False
    return False


def filter_ignored_dirs(dirs: list[str]) -> None:
    """
    Method to filter directory list to remove ignored directories

    Args:
        dirs: Directories
    """
    for d in list(dirs):
        if d.lower() in ignore_directories:
            dirs.remove(d)


def find_exe_files(src: str, exclude: Iterable[str] | ExcludeMatcher | None = None) -> list[str]:
    """
    Method to find files with given extension

    Args:
        src (str): Source path
        exclude: Globs anchored at ``src`` for entries to skip (see
            ``blint.lib.exclude``).

    Returns:
        list: List of filtered files
    """
    result = []
    matcher = compile_excludes(exclude)
    for root, dirs, files in os.walk(src):
        filter_ignored_dirs(dirs)
        prune_excluded_dirs(src, root, dirs, matcher)
        for file in files:
            if is_ignored_file(file) or is_excluded_file(src, root, file, matcher):
                continue
            full_path = os.path.join(root, file)
            # An archive contributes its members; the archive file itself is
            # no unit (lief parses no ar file, so it would only add an empty
            # one).
            if full_path.endswith(KNOWN_AR_EXTNS):
                result += _gather_archive(full_path)
                continue
            if is_exe(full_path):
                result.append(full_path)
    return result


ANDROID_APP_EXTNS: tuple[str, ...] = (".apk", ".aab", ".apkm", ".apks", ".xapk")


def find_android_files(
    path: str, exclude: Iterable[str] | ExcludeMatcher | None = None
) -> list[str]:
    """
    Method to find android app files

    :param path: Project directory
    :return: List of android files
    """
    return find_files(path, list(ANDROID_APP_EXTNS), exclude)


def is_android_app(path: str) -> bool:
    """
    Return True if the given path is an android app file (apk/aab/bundle).

    :param path: File path
    :return: bool
    """
    return isinstance(path, str) and path.lower().endswith(ANDROID_APP_EXTNS)


IOS_APP_EXTNS: tuple[str, ...] = (".ipa",)

# ClickOnce deployment manifests are XML text, so the binary sniff misses
# them; they are discovered by extension and content-checked at routing.
CLICKONCE_EXTS: tuple[str, ...] = (".application",)


def find_clickonce_files(
    path: str, exclude: Iterable[str] | ExcludeMatcher | None = None
) -> list[str]:
    """
    Discover ClickOnce deployment manifests (``.application``) under a path.

    :param path: Project directory
    :return: List of ClickOnce deployment manifests
    """
    return find_files(path, list(CLICKONCE_EXTS), exclude)


def find_ios_files(path: str, exclude: Iterable[str] | ExcludeMatcher | None = None) -> list[str]:
    """
    Method to find iOS/macOS app archive files (``.ipa``).

    :param path: Project directory
    :return: List of iOS app files
    """
    return find_files(path, list(IOS_APP_EXTNS), exclude)


def find_bom_files(path: str) -> list[str]:
    """
    Method to find BOM files

    :param path: Project directory
    :return: List of bom files
    """
    app_extns = ["bom.json", ".cdx.json"]
    return find_files(path, app_extns)


def find_files(
    path: str, extns: list[str], exclude: Iterable[str] | ExcludeMatcher | None = None
) -> list[str]:
    """
    Method to find files matching an extension, skipping the entries the
    ``exclude`` globs (anchored at ``path``) name.
    """
    result = []
    matcher = compile_excludes(exclude)
    if os.path.isfile(path):
        result += [path for ext in extns if path.endswith(ext)]
    else:
        for root, dirs, files in os.walk(path):
            filter_ignored_dirs(dirs)
            prune_excluded_dirs(path, root, dirs, matcher)
            for file in files:
                if is_excluded_file(path, root, file, matcher):
                    continue
                result += [os.path.join(root, file) for ext in extns if file.endswith(ext)]
    return result


def bom_strip(manifest: bytes) -> bytes:
    """
    Function to delete UTF-8 BOM character in "string"

    Args:
        manifest (str): Executable manifest

    Returns:
        str: Manifest without BOM character
    """
    utf8_bom = b"\xef\xbb\xbf"
    return manifest[3:] if manifest[:3] == utf8_bom else manifest


def parse_pe_manifest(manifest: bytes) -> dict[str, Any]:
    """
    Method to parse xml pe manifest

    Args:
        manifest (str): Executable manifest

    Returns:
        dict: Parsed manifest with flattened keys and values
    """
    try:
        attribs_dict = {}
        root = fromstring(bom_strip(manifest))
        for child in root:
            for ele in child.iter():
                attribs_dict[ele.tag.rpartition("}")[-1]] = ele.attrib
        return attribs_dict
    except (TypeError, AttributeError, IndexError, ParseError) as e:
        LOG.debug(f"Caught {type(e)}: {e} while parsing PE manifest.")
        return {}


def is_fuzzable_name(name_str: str | None) -> bool:
    """
    This function checks if a given name string is fuzzable.
    """
    return any(n.lower() in name_str for n in fuzzable_names) if name_str else False


def severity_rank(severity: str | None) -> int:
    """Ranks a blint severity for sorting, most severe first.

    Unknown or missing severities sort last.
    """
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
        (severity or "").lower(), 5
    )


def print_findings_table(findings: list[dict[str, Any]], files: list[str]) -> None:
    """
    Prints the findings in a formatted table.

    This function takes a list of findings and a list of files, and prints the
    findings in a table format. The table includes columns for ID, Binary (if
    multiple files), Title, and Severity.

    Args:
        findings (list[dict]): A list of dictionaries representing the findings
        files (list[str]): A list of files.
    """
    table = create_findings_table(files, "BLint Findings")
    table.add_column("Title")
    table.add_column("Severity")
    for f in findings:
        severity = (f.get("severity") or "").upper()
        # severity_fmt is blint's own intentional markup and must not be
        # escaped. Every other cell can carry attacker-controlled content
        # (exe_name is an archive member name; a finding title or id can echo
        # a binary string), and rich renders cells as markup, so an unescaped
        # "[/bold]" aborts the whole report with a MarkupError (CWE-74). Escape
        # them at this boundary.
        severity_fmt = f"{'[bright_red]' if severity in ('CRITICAL', 'HIGH') else ''}{severity}"
        if len(files) > 1:
            table.add_row(
                rich_escape(str(f.get("id") or "")),
                rich_escape(str(f.get("exe_name") or "")),
                rich_escape(str(f.get("title") or "")),
                severity_fmt,
            )
        else:
            table.add_row(
                rich_escape(str(f.get("id") or "")),
                rich_escape(str(f.get("title") or "")),
                severity_fmt,
            )
    console.print(table)


def create_findings_table(files: list[str], title: str) -> Table:
    """
    Creates a table for displaying findings.

    Args:
        files: The list of files.
        title: The title of the table.

    Returns:
        Table: The created table.
    """
    table = Table(
        title=title,
        box=box.DOUBLE_EDGE,
        header_style="bold magenta",
        show_lines=True,
    )
    table.add_column("ID")
    if len(files) > 1:
        table.add_column("Binary")
    return table


def gen_file_list(
    src: list[str], exclude: Iterable[str] | ExcludeMatcher | None = None
) -> list[str]:
    """Generates a list of files from the given source.

    This function generates a list of executable files from a source directory
    or identifies a file.

    Args:
        src (list[str]): A source file/directory
        exclude: Globs anchored at each source directory for entries to skip.
            A file named directly in ``src`` is never excluded.

    Returns:
        list[str]: A list of files.
    """
    files = []
    for s in src:
        if os.path.isdir(s):
            files += find_exe_files(s, exclude)
        else:
            if is_ignored_file(s):
                continue
            full_path = os.path.abspath(s)
            if full_path.endswith(KNOWN_AR_EXTNS):
                files += _gather_archive(full_path)
                continue
            if is_exe(full_path):
                files.append(full_path)
    return files


def check_command(cmd: str) -> bool:
    """
    Method to check if command is available
    :return True if command is available in PATH. False otherwise
    """
    cpath = shutil.which(cmd, mode=os.F_OK | os.X_OK)
    return cpath is not None


def get_version() -> str:
    """
    Returns the version of blint.

    Falls back to "dev" when the package metadata is not available, such as
    running tests directly from a source checkout without an installed
    distribution.
    """
    try:
        return distribution("blint").version
    except PackageNotFoundError:
        return "dev"


def cleanup_dict_lief_errors(old_dict: dict[Any, Any]) -> dict[Any, Any]:
    """
    Removes lief_errors from a dictionary recursively.

    A container without a lief error in it is returned as it is, not as a
    copy: the listing of a large function has a million small ones.

    Args:
        old_dict (dict): The dictionary to remove lief_errors from.

    Returns:
        dict: A dictionary with lief_errors removed. ``old_dict`` is unchanged.

    """
    new_dict: dict | None = None
    for key, value in old_dict.items():
        if isinstance(value, dict):
            entry: Any = cleanup_dict_lief_errors(value)
        elif isinstance(value, list):
            entry = cleanup_list_lief_errors(value)
        elif isinstance(value, lief.lief_errors):
            entry = None
        else:
            continue
        if entry is value:
            continue
        if new_dict is None:
            new_dict = dict(old_dict)
        if isinstance(value, lief.lief_errors):
            del new_dict[key]
        else:
            new_dict[key] = entry
    return old_dict if new_dict is None else new_dict


def cleanup_list_lief_errors(d: list[Any]) -> list[Any]:
    """
    Cleans up a list by removing lief errors recursively.

    :param d: The list to be cleaned up.

    :return: A list without lief errors, which is ``d`` itself if it has none
    """
    new_lst: list | None = None
    for position, dl in enumerate(d):
        if isinstance(dl, dict):
            entry: Any = cleanup_dict_lief_errors(dl)
        elif isinstance(dl, list):
            entry = cleanup_list_lief_errors(dl)
        else:
            entry = dl
        is_error = isinstance(dl, lief.lief_errors)
        if new_lst is None:
            if entry is dl and not is_error:
                continue
            new_lst = d[:position]
        if not is_error:
            new_lst.append(entry)
    return d if new_lst is None else new_lst


def create_component_evidence(
    method_value: str, confidence: float, evidence_metadata: dict[str, Any] | None = None
) -> ComponentEvidence:
    """
    Creates component evidence based on the provided method value.

    Args:
        method_value: The value of the method used for analysis.
        confidence: The confidence interval.
        evidence_metadata: Extra metadata for evidence purposes.

    Returns:
        ComponentEvidence: The created component evidence.
    """
    return ComponentEvidence(
        identity=ComponentIdentityEvidence(
            field=FieldModel.purl,
            confidence=confidence,
            methods=[
                Method(
                    technique=Technique.binary_analysis,
                    value=method_value,
                    confidence=confidence,
                )
            ],
        )
    )


def camel_to_snake(name: str) -> str:
    """Convert camelCase to snake_case"""
    name = re.sub("(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub("([a-z0-9])([A-Z])", r"\1_\2", name).lower()


# The members a run extracted from static archives. Each extraction root
# holds one subdirectory per member, named by the member's position in the
# archive, and a sidecar that names the archive and the member, so any
# process of the run (the SBOM workers included) can say which archive
# member a path is. The roots extract_ar created itself are removed by
# cleanup_extracted_archives, which the CLI and API runs call when they end.
AR_ORIGIN_FILE = ".blint-archive-members.json"
_EXTRACTED_AR_DIRS: list[tuple[str, int, int]] = []
_AR_ORIGINS: dict[str, dict[str, Any]] = {}
_AR_LOCK = threading.Lock()


def extract_ar(ar_file: str, to_dir: str | None = None) -> list[str]:
    """Extract the members of an ``ar`` archive and return their paths.

    :func:`extract_ar_members` also says why an archive gave fewer members
    than it should.
    """
    return extract_ar_members(ar_file, to_dir)[0]


def extract_ar_members(ar_file: str, to_dir: str | None = None) -> tuple[list[str], str | None]:
    """The extracted member paths of an ``ar`` archive and any problem.

    The problem is None when every member was extracted, and otherwise
    names it: the file is not an ``ar`` archive, the archive is corrupt
    (after however many members were extracted), or it holds no member.

    Each member lands in its own subdirectory, ``<to_dir>/<index>/<name>``,
    so two members with the same name (liboqs.a holds hundreds) both
    survive. A member name is reduced to its last path component, and a
    name that would leave ``to_dir`` is skipped. ``archive_member_origin``
    reads back which archive and member a returned path is. A directory
    created here (``to_dir`` not given) belongs to the run and is removed
    by :func:`cleanup_extracted_archives`.
    """
    if not to_dir:
        to_dir = tempfile.mkdtemp(prefix="ar-temp-", dir=os.getenv("BLINT_TEMP_DIR"))
        with _AR_LOCK:
            _EXTRACTED_AR_DIRS.append((to_dir, os.getpid(), threading.get_ident()))
    root = os.path.abspath(to_dir)
    files_list = []
    origins: dict[str, dict[str, Any]] = {}
    seen: dict[str, int] = {}
    problem = None
    with open(ar_file, "rb") as fp:
        try:
            with Archive(fp) as archive:
                for index, entry in enumerate(archive):
                    # This workarounds a bug in ar that returns multiple names
                    file_name = entry.name.split("\n")[0].removesuffix("/")
                    # ar members use "/" natively; normalize Windows separators
                    # so a crafted "..\" or drive-prefixed member name cannot
                    # escape to_dir regardless of the host platform.
                    file_name = file_name.replace("\\", "/")
                    if "/" in file_name:
                        file_name = file_name.rsplit("/", 1)[-1]
                    if file_name in ("", ".", ".."):
                        continue
                    member_dir = os.path.join(root, str(index))
                    afile = os.path.join(member_dir, file_name)
                    # Defense in depth: never let a crafted member name write
                    # outside the extraction directory.
                    if not os.path.abspath(afile).startswith(os.path.abspath(member_dir) + os.sep):
                        continue
                    data = archive.open(entry, "rb").read()
                    if len(data) != entry.size:
                        # The reader returns a short read for a member the
                        # file cuts off; that member and the rest are lost.
                        raise ArchiveError(
                            f"member {file_name} is truncated ({len(data)} of {entry.size} bytes)"
                        )
                    os.makedirs(member_dir, exist_ok=True)
                    with open(afile, "wb") as output:
                        output.write(data)
                    files_list.append(afile)
                    seen[file_name] = seen.get(file_name, 0) + 1
                    origins[f"{index}/{file_name}"] = {
                        "archive": os.path.abspath(ar_file),
                        "member": file_name,
                        # ar -N <count> names the count-th member of a name.
                        "count": seen[file_name],
                    }
        except (ArchiveError, ValueError) as e:
            message = str(e.args[0]) if e.args else type(e).__name__
            if "Unexpected magic" in message:
                problem = "not an ar archive (no !<arch> signature)"
            else:
                problem = f"corrupt ar archive after {len(files_list)} member(s): {message}"
                LOG.warning(f"Failed to extract {ar_file}: {e}")
    if problem is None and not files_list:
        problem = "ar archive holds no member files"
    if origins:
        sidecar = os.path.join(root, AR_ORIGIN_FILE)
        existing: dict[str, Any] = {}
        if os.path.exists(sidecar):
            with open(sidecar, "rb") as handle:
                existing = orjson.loads(handle.read())
        existing.update(origins)
        with open(sidecar, "wb") as handle:
            handle.write(orjson.dumps(existing))
        _AR_ORIGINS.pop(root, None)
    return files_list, problem


# The archives the file walk could not fully extract, with the reason,
# for the run to report once (AnalysisRunner turns them into skip records,
# the SBOM runs log them).
_AR_PROBLEMS: list[tuple[str, str, int]] = []


def _gather_archive(path: str) -> list[str]:
    """The member paths an archive contributes to a run, never the archive.

    An archive that is not an ``ar`` file, is corrupt or holds nothing is
    kept with its reason for :func:`take_archive_problems`, so it is
    reported rather than dropped without a word.
    """
    members, problem = extract_ar_members(path)
    if problem:
        LOG.warning(f"Static archive {path}: {problem}")
        with _AR_LOCK:
            _AR_PROBLEMS.append((path, problem, threading.get_ident()))
    return members


def take_archive_problems() -> list[tuple[str, str]]:
    """The (archive, reason) pairs the calling thread's file walk recorded."""
    thread = threading.get_ident()
    with _AR_LOCK:
        taken = [(path, reason) for path, reason, creator in _AR_PROBLEMS if creator == thread]
        _AR_PROBLEMS[:] = [entry for entry in _AR_PROBLEMS if entry[2] != thread]
    return taken


def archive_member_origin(path: str) -> dict[str, Any] | None:
    """The archive and member an extracted path came from, or None.

    Returns ``{"archive": ..., "member": ..., "count": ...}`` for a path
    :func:`extract_ar` returned while its directory exists.
    """
    if not path:
        return None
    member_dir = os.path.dirname(os.path.abspath(path))
    root = os.path.dirname(member_dir)
    if root not in _AR_ORIGINS:
        sidecar = os.path.join(root, AR_ORIGIN_FILE)
        try:
            with open(sidecar, "rb") as handle:
                _AR_ORIGINS[root] = orjson.loads(handle.read())
        except (OSError, ValueError):
            return None
    key = f"{os.path.basename(member_dir)}/{os.path.basename(path)}"
    return _AR_ORIGINS[root].get(key)


def display_path(path: str) -> str:
    """The path to show for a unit: ``archive.a(member.o)`` for a member.

    An archive member is written the way ``ld`` and ``nm`` write it, the
    archive path with the member name in parentheses; the second and later
    members of one name add ``#<count>`` (``ar -N <count>`` extracts that
    one). Any other path is returned unchanged, so no output names the
    temporary directory a member was extracted to.
    """
    origin = archive_member_origin(path)
    if not origin:
        return path
    shown = f"{origin['archive']}({origin['member']})"
    if origin.get("count", 1) > 1:
        shown += f"#{origin['count']}"
    return shown


def cleanup_extracted_archives(this_thread_only: bool = False) -> None:
    """Remove the archive extraction directories this process created.

    With ``this_thread_only`` only the directories the calling thread
    created go, so one ``blint.api.sbom()`` call ending does not remove the
    members a concurrent call in another thread is still reading.
    """
    pid = os.getpid()
    thread = threading.get_ident()
    with _AR_LOCK:
        remaining = []
        doomed = []
        for entry in _EXTRACTED_AR_DIRS:
            directory, owner, creator = entry
            if owner != pid or (this_thread_only and creator != thread):
                remaining.append(entry)
            else:
                doomed.append(directory)
        _EXTRACTED_AR_DIRS[:] = remaining
        _AR_PROBLEMS[:] = [
            entry for entry in _AR_PROBLEMS if this_thread_only and entry[2] != thread
        ]
    for directory in doomed:
        _AR_ORIGINS.pop(os.path.abspath(directory), None)
        shutil.rmtree(directory, ignore_errors=True)


def cleans_extracted_archives(function):
    """Run ``function`` and remove the archive members it extracted.

    The members must outlive discovery (the analysis and the SBOM read
    them), so a run removes them when it returns or raises, not earlier.
    """

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        finally:
            cleanup_extracted_archives(this_thread_only=True)

    return wrapper


# A process that ends without reaching a run's end (an exception outside
# the wrapped entry points) still removes its own extraction directories.
atexit.register(cleanup_extracted_archives)


def export_metadata(directory: str, metadata: dict[str, Any], mtype: str) -> None:
    """
    Exports metadata to file.
    """
    # exist_ok matters under --jobs N: several workers export into the same
    # reports directory concurrently and the exists-check alone races the
    # create between the two.
    os.makedirs(directory, exist_ok=True)
    outfile = str(Path(directory) / f"{mtype.lower()}.json")
    count_before = get_hex_truncation_count()
    output = orjson.dumps(metadata, default=json_serializer).decode("utf-8", "ignore")
    file_write(outfile, output, success_msg="", log=LOG)
    truncated_fields = get_hex_truncation_count() - count_before
    if truncated_fields:
        LOG.debug(
            f"Hex-truncated {truncated_fields} undecodable byte field(s) while exporting {outfile}"
        )


def json_serializer(obj: Any) -> Any:
    """JSON serializer to help serialize problematic types such as bytes"""
    if isinstance(obj, bytes):
        try:
            return obj.decode("utf-8")
        except UnicodeDecodeError:
            if BLINT_MAX_HEX_BYTES and len(obj) > BLINT_MAX_HEX_BYTES:
                global _HEX_TRUNCATION_TOTAL
                _HEX_TRUNCATION_TOTAL += 1
                hex_data = obj[:BLINT_MAX_HEX_BYTES].hex()
                return f"{hex_data}...<truncated:{len(obj)}_bytes>"
            return obj.hex()
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, Enum):
        return obj.name
    if isinstance(obj, set):
        # Keep output deterministic without calling str() on native objects.
        normalized = [
            item
            if isinstance(item, (str, int, float, bool, type(None)))
            else json_serializer(item)
            for item in obj
        ]
        return sorted(
            normalized,
            key=lambda item: orjson.dumps(item, default=json_serializer),
        )
    obj_class = getattr(obj, "__class__", None)
    if obj_class is not None:
        class_name = getattr(obj_class, "__name__", "unknown")
        module_name = getattr(obj_class, "__module__", "unknown")
        return f"<unsupported:{module_name}.{class_name}>"
    return "<unsupported:unknown>"


def enum_to_str(enum_obj) -> str:
    """Converts a lief enum object to its string name.

    When a binary carries a value that is absent from LIEF's enum, LIEF returns
    the raw integer instead of an enum member. Such values are rendered as
    ``UNKNOWN(<value>)`` so a consumer can tell them apart from a real symbolic
    name; a bare number is indistinguishable from one that merely looks numeric.
    """
    # The member's own ``name``, never its rendering. ``str()`` on a LIEF
    # enum is a property of the interpreter, not of LIEF: measured with one
    # and the same wheel (lief 1.0.0-d05b3499b), Python 3.10.17 renders
    # ``DLL_CHARACTERISTICS.DYNAMIC_BASE`` and 3.11.14 renders ``64``, which
    # is the enum ``__str__`` change that landed in 3.11. Taking the last
    # dotted component therefore used to yield a symbolic name on 3.10 and
    # the number string ``"64"`` on 3.11+, so every rendered enum in blint's
    # metadata differed in kind between two supported interpreters
    # (``>=3.10,<3.15``) — and on the newer half it was the numeric
    # rendering that silently broke the PE hardening checks in the first
    # place (verification-log finding V1).
    #
    # ``name`` is also consulted *before* the raw-integer branch, because
    # some LIEF enums are arithmetic (int subclasses) and some are not:
    # ``DLL_CHARACTERISTICS.DYNAMIC_BASE`` passes ``isinstance(x, int)`` and
    # ``MACHINE_TYPES.AMD64`` does not. Testing for int first therefore
    # reported perfectly known members of every flag enum as
    # ``UNKNOWN(64)``. A value with no ``name`` is the one LIEF really could
    # not place, and only that still renders as ``UNKNOWN(<value>)``.
    name = getattr(enum_obj, "name", None)
    if isinstance(name, str) and name:
        return name
    if isinstance(enum_obj, int) and not isinstance(enum_obj, bool):
        return f"UNKNOWN({enum_obj})"
    return str(enum_obj).rsplit(".", maxsplit=1)[-1]


def calculate_hashes(file_path: str) -> dict[str, str]:
    """Calculates MD5, SHA1, and SHA256 hashes for a file."""
    hashes = {}
    try:
        with open(file_path, "rb") as f:
            file_bytes = f.read()
            hashes["md5"] = hashlib.md5(file_bytes).hexdigest()
            hashes["sha1"] = hashlib.sha1(file_bytes).hexdigest()
            hashes["sha256"] = hashlib.sha256(file_bytes).hexdigest()
    except OSError as e:
        LOG.error(f"Could not read file {file_path} to calculate hashes: {e}")
    return hashes

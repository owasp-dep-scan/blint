# SPDX-FileCopyrightText: AppThreat <cloud@appthreat.com>
#
# SPDX-License-Identifier: MIT
"""Content-addressed cache for parse metadata.

Caches the output of ``blint.lib.binary.parse`` keyed on
``(sha256(file bytes), blint version, options digest)`` in a SQLite database
maintained with the apsw machinery from ``blint.db``. The cache database lives
under the user cache directory (``appdirs.user_cache_dir("blint")``), never
inside blintdb: blintdb is a shipped read-only artifact and must not be
written to.

The options digest is *derived*, not hand-listed: ``compute_options_digest``
walks ``parse()``'s own signature and resolves every parameter except the
input path against the ``BlintOptions`` attribute of the same name. A new
``parse()`` parameter therefore enters the key automatically; one without a
``BlintOptions`` counterpart raises ``CacheKeyError`` at startup rather than
silently serving stale results, because a missed option serving wrong results
is worse than any slowdown. Two environment constants that reach ``parse()``
differently — ``BLINT_MAX_WASM_INSTRUCTIONS`` (read at import time) and
``BLINT_RESOLVE_LINK_CLOSURE`` (an environment toggle, not a parse parameter)
— are folded into the digest explicitly; ``BLINT_MAX_HEX_BYTES`` is
export-time only and deliberately excluded.

Replay path rewriting: ``parse()`` embeds the input path in its output in a
handful of places — the top-level ``file_path`` and ``name`` fields, and
inside ``import_dependencies`` where the binary's own path is the
``libraries`` key and the ``from`` of its dependency edges. Entries are
content-addressed, so a hit is rewritten by replacing every *exact*
occurrence of the stored path (string values and dict keys, at any depth)
with the current path, preserving key order. Exact match matters: a binary
can embed its own build-time path inside strings extracted from the bytes,
and those are binary content that must not be touched. The cold-versus-warm
byte-identity tests include a cross-path case that fails loudly if a future
change leaks the path anywhere else (the one known exception is the error
message recorded when a wasm file fails to parse, which embeds the path as a
substring inside a longer sentence and therefore stays as first parsed).

Failure policy: parse results are cached only when ``parse()`` returns
normally *and* produced a recognized binary (a ``binary_type``). Exceptions
escaping ``parse()`` are never cached — they can have transient causes (fd or
memory exhaustion), and replaying one would turn a temporary outage into a
permanent failure for that file. Deterministically malformed input that
``parse()`` survives is cached like any other result, because replaying it is
byte-identical to reparse. Run-level coverage therefore never carries a
replayed failure.

Entries are zlib-compressed and the store is bounded: when the compressed
total exceeds ``BLINT_CACHE_MAX_BYTES`` (default 1 GiB, 0 disables the bound),
least-recently-used entries are evicted until it fits. The store lives at
``BLINT_CACHE_DIR`` (default: the per-user cache directory) in a file named
``parse-cache.db``; ``blint cache stats`` reports its actual size on disk and
``blint cache clear`` deletes it.
"""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import os
import time
import zlib
from typing import Any

import apsw
import orjson

from blint.config import get_int_from_env
from blint.db import _apply_runtime_pragmas, _execute
from blint.lib.binary import parse as binary_parse
from blint.logger import LOG

# The stored-metadata shape, part of the cache key beside the file digest,
# the installed blint version and the options digest. Bump it with every
# change to what parse() stores: the installed version is frozen at
# `pip install -e` time in a development checkout, so without a bump a warm
# cache serves the old shape (a cache once served a pre-W3.2 shape and left
# every new managed rule matching nothing). v4.0.0 and v4.0.1 shipped 10.
#
# 11: embedded_libraries, identity_strings, and the load command of each
#     Mach-O library entry.
#
# 12: dotnet_dependencies can now come from the sibling <stem>.deps.json a
#     framework-dependent build keeps beside the binary, and the sibling's
#     digest joined the per-file key (see _sibling_deps_digest).
#
# 13: chpe_code_ranges on ARM64EC/ARM64X images, and with --disassemble the
#     slice_disassembly block of a universal Mach-O and the per-range
#     split of a hybrid image (code_range and arch_target on each function
#     record).
#
# 14: pe_unreadable_tables on PE images with a table that could not be read,
#     and entropy.packing.high_entropy_code_ranges.
#
# 15: with --disassemble, control_flow_evidence and decoded_strings on the
#     image and its function records, cfg.unresolved_indirect_jumps, the
#     non_code_names of a Mach-O image, the
#     overlapping_branch_count, opposing_branch_pair_count,
#     memory_transform_loop and hash_like_loop function fields, has_loop from
#     the block graph, and Mach-O function extents cut at the next start.
#     On 32-bit PE, call_site_arguments follows the Windows API stack table.
#
# 16: the version, the labelled revisions and the nested skia record of a
#     flutter-engine framework, crypto libraries named by source paths,
#     stubbed_functions on every ELF file, and tls_certificate_check on those
#     that contain BoringSSL's verification purposes.
#
# 17: node_addon on Node.js addons, the ROCm version read from .data, and
#     wasm_bytecode_vm with the wasm-tools 2.3 findings.
#
# 18: the replace entry of a Go module and go_formulation.module_replacement,
#     dotnet_dependencies of an ELF or Mach-O single-file program with
#     dotnet_dependencies_source on every single-file program, and the
#     deps.json location of a version 1 bundle.
#
# 19: COFF objects: identity, sections, symbols, functions, imports, bof and
#     coff_table_status. They were stored with a digest and little else.
#
# 20: with --disassemble, the code of COFF objects: coff_layout, the function
#     records with section and section_offset, and what follows from them.
#
# 21: COFF objects: section_location and synthetic_addresses beside or in
#     place of the layout's addresses, relocated_operands, import_slots, and
#     jump tables that are relative to __ImageBase. On linked i386 ELF and PE
#     files, call_site_arguments with the operand of an absolute lea. On x86-64,
#     call_site_arguments with the operand of a movabs. On every format,
#     decode_limit_reached for functions that are too long.
#
# 22: with --disassemble, cfg.jump_tables and the edges, blocks and counts
#     that follow from them: bounds proven on 8- and 16-bit registers carry
#     through zero extensions, and jumps with a notrack prefix are read. On
#     x86 ELF files, memory_safety.cet.instructions. On x86-64, i386 and
#     AArch64 ELF files, exception_tables, the landing-pad fields of each
#     function's cfg, and the stack_strings and call_site_arguments of code
#     only an exception reaches.
#
# 23: rust_dependencies with evidence, source_path and standard_library, and
#     the crates that more forms of source paths name.
# 24: rust_package, rust_crate_list and transitive crates, the crates of every
#     slice of a universal binary, and the crates of WebAssembly files.
CACHE_SCHEMA_VERSION = 24
DEFAULT_MAX_CACHE_BYTES = 1024 * 1024 * 1024
# Parse results without a recognized binary_type are not stored: an
# unrecognized file parses to near-nothing in microseconds, and caching that
# near-nothing pollutes the store without saving anything.
_STORE_MIN_KEYS = ("binary_type",)
_ZLIB_LEVEL = 6


class CacheKeyError(RuntimeError):
    """Raised when a parse() input that affects output cannot be keyed."""


def _reject_unserializable(obj: Any) -> Any:
    """orjson ``default`` that refuses rather than guesses.

    The export path serializes metadata with ``json_serializer``, which turns
    ``bytes`` into utf-8 or hex and applies the export-time
    ``BLINT_MAX_HEX_BYTES`` truncation. The cache must not use it: truncation
    is export-time and deliberately outside the cache key, so a cached
    truncated value would replay under a different budget. It must not use
    ``str`` either — that would silently store ``"b'\\x00...'"`` where a cold
    parse exports hex, making a replay differ from a reparse in a way no test
    catches until some future field holds a non-JSON type.

    So: anything orjson cannot serialize natively makes the entry
    unstoreable. Nothing in ``parse()`` output reaches this today (the
    corpus byte-identity gate proves it); if something ever does, the result
    is not cached instead of being cached wrong.
    """
    raise TypeError(f"parse metadata holds an uncacheable {type(obj).__name__}")


def serialize_metadata(metadata: dict) -> bytes:
    """Serialize parse metadata for the cache; raises on anything unsupported.

    Exposed so the byte-identity tests normalize the cold side through the
    exact function the store uses, rather than a second copy of it.
    """
    return orjson.dumps(metadata, default=_reject_unserializable)


def _blint_version() -> str:
    """The running blint version; part of the cache key.

    This is the *installed distribution's* version, which is what invalidates
    the cache across releases. In an editable/development checkout it is
    whatever was recorded at ``pip install -e`` time, so it does not move when
    the working tree changes: a developer editing ``binary.py`` gets stale
    replays until they reinstall or run ``blint cache clear``. That is
    survivable because the cache is opt-in (``--cache``) — an accidental
    development run does not touch it at all.
    """
    from importlib.metadata import version

    try:
        return version("blint")
    except Exception:
        return "unknown"


def sha256_file(file_path: str) -> str | None:
    """sha256 hex digest of the file's bytes, or None when unreadable."""
    digest = hashlib.sha256()
    try:
        with open(file_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def compute_options_digest(
    blint_options: Any,
    parse_fn=None,
    wasm_instruction_budget: int | None = None,
) -> str:
    """Derive a digest of every option that can affect ``parse()`` output.

    The parameter list comes from ``parse()``'s signature itself, so adding a
    parameter to ``parse()`` changes the digest without touching this module.
    Each parameter (except the input path) must resolve to a ``BlintOptions``
    attribute of the same name; anything else raises ``CacheKeyError`` so the
    gap is loud instead of a silently wrong cache. The wasm instruction
    budget constant that ``binary.py`` consumes is folded in explicitly.

    The ``sdk_path`` option names an environment directory whose *contents*
    (not its path string) decide part of the output, so when it is set the
    .tbd tree's fingerprint is folded in as well: two different SDKs at the
    same path must not share cache entries.
    """
    parse_fn = parse_fn or binary_parse
    if wasm_instruction_budget is None:
        wasm_instruction_budget = binary_parse.__globals__.get("BLINT_MAX_WASM_INSTRUCTIONS", 0)
    payload: dict[str, Any] = {
        "cache_schema": CACHE_SCHEMA_VERSION,
        "BLINT_MAX_WASM_INSTRUCTIONS": wasm_instruction_budget,
    }
    # The link-closure toggle is an environment variable, not a parse()
    # parameter, yet it decides whether ELF metadata carries a resolved
    # closure. Folding it in keeps two runs that differ only in that
    # environment from sharing a cache entry (the parse cache is content-
    # addressed in output, not in inputs).
    payload["BLINT_RESOLVE_LINK_CLOSURE"] = bool(
        binary_parse.__globals__.get("RESOLVE_LINK_CLOSURE")
    )
    for name, param in inspect.signature(parse_fn).parameters.items():
        # debug_info and debug_dirs never reach cached metadata: the runner
        # reads the compile units after the cache, because a .dSYM bundle
        # or separate debug file can appear without the binary changing.
        if name in ("exe_file", "debug_info", "debug_dirs"):
            continue
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            raise CacheKeyError(
                f"parse() parameter {name!r} is variadic; the cache cannot key it. "
                "Refactor parse() to take explicit options before caching it."
            )
        if hasattr(blint_options, name):
            payload[name] = getattr(blint_options, name)
        else:
            raise CacheKeyError(
                f"parse() parameter {name!r} has no BlintOptions counterpart, so "
                "the parse cache cannot key it. Add the attribute to BlintOptions "
                "(or exclude it here with a comment proving it cannot affect "
                "parse output); serving cached results for an unkeyed option "
                "would silently be wrong."
            )
    if payload.get("sdk_path"):
        # Imported lazily: tbd_index pulls in yaml, which the digest must not
        # require for runs that never touch an SDK.
        from blint.lib.tbd_index import TbdSdkError, index_fingerprint

        try:
            payload["sdk_index_fingerprint"] = index_fingerprint(str(payload["sdk_path"]))
        except (OSError, TbdSdkError) as exc:
            raise CacheKeyError(
                f"sdk_path {payload['sdk_path']!r} cannot be fingerprinted for "
                f"the cache key: {exc}"
            ) from exc
    canonical = orjson.dumps(payload, option=orjson.OPT_SORT_KEYS)
    return hashlib.sha256(canonical).hexdigest()


def _sibling_deps_digest(exe_file: str | None) -> str:
    """sha256 of the sibling deps.json bytes, or "" when there is none.

    parse() folds the sibling manifest into ``dotnet_dependencies`` when one
    sits beside a dotnet binary, so two inputs whose binaries are
    byte-identical but whose siblings differ must not share a cache entry: a
    rebuild that only bumps a package version leaves the application dll
    unchanged while rewriting ``app.deps.json``, exactly the case a
    content-addressed key would otherwise serve stale. The candidate path is
    derived without reading it first (see ``sibling_deps_json_path``) so the
    key and the parse agree on which file was folded in.
    """
    if not exe_file:
        return ""
    from blint.lib.binary_common import sibling_deps_json_path

    candidate = sibling_deps_json_path(exe_file)
    if not candidate:
        return ""
    from blint.lib.pe_dotnet_shape import MAX_DEPS_JSON_BYTES

    try:
        if os.path.getsize(candidate) > MAX_DEPS_JSON_BYTES:
            # Mirrors the reader's cap: an oversized file is not a manifest
            # blint will fold in, so it must not change the key either.
            return ""
        with open(candidate, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return ""


class ParseCache:
    """SQLite-backed content-addressed store of parse metadata.

    One connection, opened lazily and reused for the whole run; ``close`` is
    idempotent and must be called by the owner when the run ends (the
    AnalysisRunner closes it in a ``finally``). Every SQLite failure is
    swallowed into a cache miss or a skipped store with a debug log: the cache
    is best-effort and must never fail a scan.
    """

    def __init__(
        self,
        *,
        enabled: bool = True,
        cache_dir: str | None = None,
        max_bytes: int | None = None,
    ) -> None:
        self.enabled = enabled
        # user_cache_dir("blint") already ends in the app name on every
        # platform (~/Library/Caches/blint, ~/.cache/blint); do not append
        # another one.
        self.cache_dir = cache_dir or os.environ.get("BLINT_CACHE_DIR") or _user_cache_dir()
        self.db_path = os.path.join(self.cache_dir, "parse-cache.db")
        if max_bytes is None:
            max_bytes = get_int_from_env("BLINT_CACHE_MAX_BYTES", DEFAULT_MAX_CACHE_BYTES)
        self.max_bytes = max(0, int(max_bytes))
        self._conn: apsw.Connection | None = None
        self._schema_ready = False

    # -- connection handling -------------------------------------------------

    def _connection(self, create: bool = False) -> apsw.Connection | None:
        if self._conn is not None:
            # A connection opened for a read carries no schema: ``get`` opens
            # with create=False, and under --jobs N it can open the store in
            # the instant another worker has created the file but not yet the
            # table. Reusing it for a store would lose the row, so ensure the
            # schema on the first write through any connection.
            if create and not self._schema_ready and not self._ensure_schema(self._conn):
                return None
            return self._conn
        if not create and not os.path.exists(self.db_path):
            return None
        try:
            # Refuse a symlinked cache file explicitly. blintdb opens its own
            # database with SQLITE_OPEN_NOFOLLOW; that flag cannot be used
            # here because SQLite rejects paths with a symlinked parent
            # directory outright (CantOpenError), which on macOS means every
            # location under /var/folders — i.e. all temp dirs.
            if os.path.islink(self.db_path):
                LOG.warning("Parse cache at %s is a symlink; refusing to use it", self.db_path)
                return None
            if create:
                os.makedirs(self.cache_dir, exist_ok=True)
            flags = apsw.SQLITE_OPEN_READWRITE
            if create:
                flags |= apsw.SQLITE_OPEN_CREATE
            self._conn = apsw.Connection(os.path.abspath(self.db_path), flags=flags)
            _apply_runtime_pragmas(self._conn, read_only=False)
            # Several blint processes can hold connections to the same store
            # at once (--jobs N gives every worker its own connection).
            # Write-ahead logging keeps a worker's reads from blocking on
            # another worker's writes; combined with the busy_timeout pragma
            # above it is what makes concurrent stores safe. The mode is a
            # persistent property of the database file and content-neutral.
            with contextlib.suppress(apsw.Error):
                self._conn.execute("PRAGMA journal_mode = WAL")
            if create and not self._ensure_schema(self._conn):
                return None
        except (apsw.Error, OSError) as exc:
            LOG.debug("Parse cache unavailable at %s: %s", self.db_path, exc)
            self.close()
            return None
        return self._conn

    def _ensure_schema(self, connection: apsw.Connection) -> bool:
        """Create the schema if this connection has not yet done so.

        ``CREATE TABLE IF NOT EXISTS`` is idempotent and cheap, so this runs
        once per connection rather than once per store: another worker may
        own the file, and only SQLite knows whether the table is really
        there. A locked store leaves the flag unset, so the next write tries
        again instead of storing into a table that may not exist.
        """
        try:
            self._create_schema(connection)
        except apsw.Error as exc:
            LOG.debug("Parse cache schema unavailable at %s: %s", self.db_path, exc)
            return False
        self._schema_ready = True
        return True

    @staticmethod
    def _create_schema(connection: apsw.Connection) -> None:
        # incremental auto_vacuum must be set before the first table exists to
        # take effect, so pages freed by eviction are returned to the OS on
        # incremental_vacuum instead of lingering in the file
        with contextlib.suppress(apsw.Error):
            connection.execute("PRAGMA auto_vacuum = INCREMENTAL")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS ParseCache (
                cache_key TEXT PRIMARY KEY,
                file_sha256 TEXT NOT NULL,
                blint_version TEXT NOT NULL,
                options_digest TEXT NOT NULL,
                byte_size INTEGER NOT NULL,
                stored_size INTEGER NOT NULL,
                created_at REAL NOT NULL,
                last_used REAL NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0,
                data BLOB NOT NULL
            )
            """
        )
        connection.execute("CREATE INDEX IF NOT EXISTS ParseCacheLru ON ParseCache (last_used)")

    def close(self) -> None:
        """Close the SQLite connection; idempotent."""
        if self._conn is not None:
            with contextlib.suppress(Exception):
                self._conn.close()
            self._conn = None
        self._schema_ready = False

    # -- core operations -----------------------------------------------------

    def cache_key(
        self, file_sha256: str, options_digest: str, sibling_deps_digest: str = ""
    ) -> str:
        material = orjson.dumps(
            [
                CACHE_SCHEMA_VERSION,
                file_sha256,
                _blint_version(),
                options_digest,
                sibling_deps_digest,
            ],
            option=orjson.OPT_SORT_KEYS,
        )
        return hashlib.sha256(material).hexdigest()

    def get(self, file_sha256: str, current_path: str, options_digest: str) -> dict | None:
        """Return cached metadata for the file content, rewritten for
        ``current_path``. Returns None on any miss or error."""
        if not self.enabled or not file_sha256:
            return None
        connection = self._connection(create=False)
        if connection is None:
            return None
        cache_key = self.cache_key(
            file_sha256, options_digest, _sibling_deps_digest(current_path)
        )
        try:
            rows = _execute(
                connection,
                "SELECT data FROM ParseCache WHERE cache_key = ?",
                [cache_key],
            )
            if not rows:
                return None
            metadata = orjson.loads(zlib.decompress(rows[0]["data"]))
            connection.execute(
                "UPDATE ParseCache SET last_used = ?, "
                "hits = COALESCE(hits, 0) + 1 WHERE cache_key = ?",
                [time.time(), cache_key],
            )
        except (apsw.Error, zlib.error, ValueError) as exc:
            LOG.debug("Parse cache read failed for %s: %s", current_path, exc)
            return None
        if not isinstance(metadata, dict):
            return None
        # parse() embeds the input path in its output (file_path, name, and
        # the binary's own entry in import_dependencies); rewrite every exact
        # occurrence of the stored path so the replay mirrors a fresh parse
        # at the current location.
        stored_path = metadata.get("file_path")
        metadata = self._rewrite_stored_path(metadata, stored_path, current_path)
        metadata["file_path"] = current_path
        if "name" in metadata:
            metadata["name"] = current_path
        return metadata

    @staticmethod
    def _rewrite_stored_path(value: Any, stored_path: str | None, current_path: str) -> Any:
        """Replace exact occurrences of the stored path with the current one.

        Only whole-string equality is rewritten, in both dict keys and string
        values, at any depth; dict insertion order is preserved (a plain
        ``d[new] = d.pop(old)`` would move the key and break byte identity).
        Strings that merely *contain* the path as a substring — binary-embedded
        build paths, wasm parse-error sentences — are content and stay as
        stored.
        """
        if not stored_path or stored_path == current_path:
            return value
        if isinstance(value, str):
            return current_path if value == stored_path else value
        if isinstance(value, dict):
            return {
                (current_path if key == stored_path else key): (
                    ParseCache._rewrite_stored_path(item, stored_path, current_path)
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                ParseCache._rewrite_stored_path(item, stored_path, current_path) for item in value
            ]
        return value

    def put(self, file_sha256: str, options_digest: str, metadata: dict) -> bool:
        """Store parse metadata. Only results with a recognized ``binary_type``
        are stored; exceptions never reach here because the caller only calls
        ``put`` after ``parse()`` returned normally."""
        if not self.enabled or not file_sha256 or not isinstance(metadata, dict):
            return False
        if not all(key in metadata for key in _STORE_MIN_KEYS):
            LOG.debug(
                "Not caching parse result without %s for %s",
                _STORE_MIN_KEYS,
                metadata.get("file_path"),
            )
            return False
        try:
            raw = serialize_metadata(metadata)
            data = zlib.compress(raw, _ZLIB_LEVEL)
        except (TypeError, ValueError) as exc:
            LOG.debug("Not caching parse result: %s", exc)
            return False
        connection = self._connection(create=True)
        if connection is None:
            return False
        cache_key = self.cache_key(
            file_sha256,
            options_digest,
            _sibling_deps_digest(str(metadata.get("file_path") or "")),
        )
        now = time.time()
        try:
            connection.execute(
                "INSERT OR REPLACE INTO ParseCache "
                "(cache_key, file_sha256, blint_version, options_digest, "
                " byte_size, stored_size, created_at, last_used, data) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    cache_key,
                    file_sha256,
                    _blint_version(),
                    options_digest,
                    len(raw),
                    len(data),
                    now,
                    now,
                    data,
                ],
            )
            self._evict(connection)
        except (apsw.Error, MemoryError) as exc:
            LOG.debug("Parse cache write failed: %s", exc)
            return False
        return True

    def _evict(self, connection: apsw.Connection) -> None:
        """Evict least-recently-used entries until the store fits the bound."""
        if not self.max_bytes:
            return
        rows = _execute(
            connection,
            "SELECT cache_key, stored_size FROM ParseCache ORDER BY last_used ASC, created_at ASC",
            [],
        )
        total = sum(int(row["stored_size"]) for row in rows)
        evicted = 0
        for row in rows:
            if total <= self.max_bytes:
                break
            connection.execute("DELETE FROM ParseCache WHERE cache_key = ?", [row["cache_key"]])
            total -= int(row["stored_size"])
            evicted += 1
        if evicted:
            LOG.debug("Parse cache evicted %d entry(s) to honor the size bound", evicted)
            with contextlib.suppress(apsw.Error):
                connection.execute("PRAGMA incremental_vacuum")

    # -- management surface (blint cache stats/clear) --------------------------

    def stats(self) -> dict:
        """On-disk facts about the cache, actual sizes included."""
        result: dict[str, Any] = {
            "db_path": self.db_path,
            "exists": os.path.exists(self.db_path),
            "enabled": self.enabled,
            "max_bytes": self.max_bytes,
            "entries": 0,
            "logical_bytes": 0,
            "compressed_bytes": 0,
            "total_hits": 0,
            "db_file_bytes": 0,
            "by_blint_version": {},
        }
        if not result["exists"]:
            return result
        result["db_file_bytes"] = os.path.getsize(self.db_path)
        connection = self._connection(create=False)
        if connection is None:
            return result
        try:
            rows = _execute(
                connection,
                "SELECT COUNT(*) AS entries, "
                "COALESCE(SUM(byte_size), 0) AS logical_bytes, "
                "COALESCE(SUM(stored_size), 0) AS compressed_bytes, "
                "COALESCE(SUM(hits), 0) AS total_hits "
                "FROM ParseCache",
                [],
            )
            if rows:
                result.update(rows[0])
            for row in _execute(
                connection,
                "SELECT blint_version, COUNT(*) AS entries, "
                "COALESCE(SUM(stored_size), 0) AS compressed_bytes "
                "FROM ParseCache GROUP BY blint_version",
                [],
            ):
                result["by_blint_version"][row["blint_version"]] = {
                    "entries": row["entries"],
                    "compressed_bytes": row["compressed_bytes"],
                }
        except apsw.Error as exc:
            LOG.debug("Parse cache stats failed: %s", exc)
        return result

    def clear(self) -> int:
        """Delete the cache database; returns bytes freed (0 when absent)."""
        self.close()
        if not os.path.exists(self.db_path):
            return 0
        freed = os.path.getsize(self.db_path)
        os.remove(self.db_path)
        # WAL mode keeps -wal/-shm sidecars next to the database; leftover
        # sidecars without their database would confuse a later open.
        for suffix in ("-wal", "-shm"):
            sidecar = self.db_path + suffix
            if os.path.exists(sidecar):
                with contextlib.suppress(OSError):
                    os.remove(sidecar)
        return freed


def _user_cache_dir() -> str:
    from appdirs import user_cache_dir

    return user_cache_dir("blint")

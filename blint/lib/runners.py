import contextlib
import hashlib
import logging
import os
import re
import shutil
import sys
import tarfile
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from rich.markup import escape as _rich_escape
from rich.progress import Progress, TaskID

from blint.config import BlintOptions
from blint.cyclonedx.spec import CycloneDX
from blint.lib.analysis import (
    initialize_rules,
    report,
    run_checks,
    run_prefuzz,
    run_wasm_findings,
)
from blint.lib.android import (
    BUNDLE_EXTENSIONS,
    analyze_android_app,
    read_app_security,
    read_manifest_attributes,
)
from blint.lib.android_appsec import library_tls_stacks, summarize_tls_stacks
from blint.lib.android_native import LibraryReader, scan_android_native
from blint.lib.binary import (
    add_debug_info_metadata,
    attach_sibling_deps_json,
    build_wasm_callgraph,
    is_wasm_file,
    parse,
)
from blint.lib.cab import extract_cab_members, is_cab_file, parse_cab
from blint.lib.cache import CacheKeyError, ParseCache, compute_options_digest, sha256_file
from blint.lib.clickonce import clickonce_metadata, is_clickonce_file, parse_clickonce
from blint.lib.container import bounded_temp_dir
from blint.lib.finding_ids import attach_finding_ids, attach_review_ids
from blint.lib.inf import (
    driver_package_context,
    find_inf_files,
    inf_metadata,
    is_inf_file,
    parse_inf,
)
from blint.lib.ios import (
    collect_ios_app_detailed,
    enrich_with_bundle_context,
    is_ios_app,
)
from blint.lib.jni import build_jni_join_summary, cap_jni_join, extend_app_callgraph_with_jni
from blint.lib.macos_bundle import (
    collect_macos_bundle_detailed,
    find_macos_bundles,
    is_macos_bundle,
    path_inside_any_bundle,
)
from blint.lib.memsafe.model import MemorySafetyReport
from blint.lib.memsafe.output import write_memory_safety_report
from blint.lib.memsafe.runner import analysis_error_report
from blint.lib.memsafe.runner import analyze_binary as analyze_memory_safety
from blint.lib.memsafe.source import attach_source_positions
from blint.lib.msi import parse_msi
from blint.lib.msix import (
    collect_msix_detailed,
    container_metadata,
    enrich_member_metadata,
    is_msix_file,
)
from blint.lib.office import (
    analyze_office_file,
    extract_msg_attachments,
    is_msg_file,
    office_exe_type,
    office_metadata,
)
from blint.lib.parallel import (
    PoolStartupError,
    WorkerSpec,
    run_pool,
    take_worker_logs,
)
from blint.lib.pe_catalog import apply_catalog_signature, build_catalog_index
from blint.lib.review_runner import ReviewRunner
from blint.lib.sarif import sarif_artifact, write_sarif
from blint.lib.sbom import generate
from blint.lib.sevenz import extract_sevenz_members
from blint.lib.tbd_index import TbdSdkError, load_or_build_index
from blint.lib.utils import (
    cleans_extracted_archives,
    display_path,
    export_metadata,
    find_android_files,
    find_clickonce_files,
    find_ios_files,
    gen_file_list,
    get_hex_truncation_count,
    is_android_app,
    reset_hex_truncation_count,
    take_archive_problems,
)
from blint.logger import LOG

# Copy granularity for the parse spool (see _parse_with_cache): 1 MiB keeps
# the extra sequential read+write of a cache-enabled miss in the same league
# as the sha256 pass the cache already pays on every unit.
_PARSE_SPOOL_CHUNK = 1 << 20


def _validate_sdk_path(blint_options: BlintOptions) -> None:
    """Load the .tbd index once per run when --sdk-path was given.

    The failure is deliberately loud and run-level: a path with no .tbd
    files is a configuration error the analyst must see exactly once,
    before any analysis, not a per-binary degradation repeated for every
    Mach-O input. It also warms the on-disk index artifact so parallel
    workers each pay one load instead of one build.
    """
    sdk_path = getattr(blint_options, "sdk_path", None)
    if not sdk_path:
        return
    try:
        index = load_or_build_index(sdk_path)
    except TbdSdkError as exc:
        LOG.error(str(exc))
        raise SystemExit(2) from exc
    LOG.info(
        "SDK .tbd index ready: %d libraries from %d files",
        len(index.libraries),
        index.file_count,
    )


def _attach_driver_package(
    metadata: dict[str, Any], path: str, display_root: str | None = None
) -> None:
    """Record the driver packages beside a Windows binary that name it.

    Added after parse so the parse cache keeps holding facts about the bytes
    alone; the package context depends on what sits next to the file.
    """
    if not isinstance(metadata, dict) or metadata.get("binary_type") != "PE":
        return
    if context := driver_package_context(path, display_root=display_root):
        metadata["driver_package"] = context


def _load_catalog_index(blint_options: BlintOptions) -> dict | None:
    """Build the hash → catalog index once per run when --catalog-dir was
    given.

    Same discipline as ``_validate_sdk_path``: a path that is not a
    readable directory is a configuration error seen exactly once, before
    any analysis. The built index is cached in the runner (workers build
    their own in their setup hook) and its shape is logged at run level —
    the counts and the completeness flag are what a consumer needs to
    judge every ``catalog_lookup`` value this run reports.
    """
    catalog_dir = getattr(blint_options, "catalog_dir", None)
    if not catalog_dir:
        return None
    if not os.path.isdir(catalog_dir):
        LOG.error(f"Catalog directory does not exist or is not a directory: {catalog_dir}")
        raise SystemExit(2)
    index = build_catalog_index(catalog_dir)
    LOG.info(
        "Catalog index ready: %d catalogs, %d member hashes (%d distinct), complete=%s from %s",
        index["catalog_count"],
        index["entry_count"],
        index["indexed_entry_count"],
        index["complete"],
        catalog_dir,
    )
    if not index["complete"]:
        LOG.warning(
            "Catalog index is incomplete (%d degradation(s), first: %s); "
            "negative lookups will report catalog_lookup 'index_incomplete' "
            "instead of 'negative'",
            index["degradation_count"],
            (index["degradations"] or [{"reason": "n/a"}])[0]["reason"],
        )
    return index


# A container image reference: a name with a tag or digest and no path
# punctuation of its own (node:24.22.0-bookworm-slim, ghcr.io/org/app@sha256:..).
_IMAGE_REFERENCE_RE = re.compile(
    r"^(?:[a-z0-9.-]+(?::\d+)?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[\w][\w.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$"
)


def _looks_like_image_reference(src: str) -> bool:
    return (":" in src or "@" in src) and bool(_IMAGE_REFERENCE_RE.match(src))


def check_inputs(blint_options: BlintOptions) -> list[str]:
    """Report the inputs blint cannot read, and go on with the others.

    A path that does not exist (a mistyped path, or a container image
    reference such as ``node:24-slim``, which blint does not pull) is an
    error for that input only: it is dropped, the run goes on with the rest,
    and the caller exits 1 once the output is written unless ``--no-error``
    is set. When nothing is left to read the run exits 1 at once (again
    unless ``--no-error``). A symlink whose target is missing is an entry
    blint cannot read rather than a mistyped input, so it is skipped with a
    warning. A tar archive is a warning only, since it may sit next to real
    inputs: blint does not unpack image archives such as ``docker save``
    output. Returns the inputs that do not exist.
    """
    sources = list(blint_options.src_dir_image or [])
    missing = [src for src in sources if not os.path.lexists(src)]
    dangling = [src for src in sources if os.path.lexists(src) and not os.path.exists(src)]
    for src in missing:
        if _looks_like_image_reference(src):
            LOG.error(
                "Input %s does not exist. blint reads files and directories; it does not "
                "pull container images. Export the image filesystem first, for example "
                "`docker export $(docker create <image>) | tar -x -C rootfs`, and pass the "
                "directory.",
                src,
            )
        else:
            LOG.error("Input %s does not exist; skipping it.", src)
    for src in dangling:
        LOG.warning("Input %s is a symbolic link to a missing target; skipping it.", src)
    for src in sources:
        if os.path.isfile(src) and _is_tar_archive(src):
            LOG.warning(
                "Input %s is a tar archive, which blint does not unpack (a `docker save` "
                "image?). Extract the image filesystem and pass the directory instead.",
                src,
            )
    if missing or dangling:
        blint_options.src_dir_image = [
            src for src in sources if src not in missing and src not in dangling
        ]
    if missing and not blint_options.src_dir_image and not blint_options.no_error:
        sys.exit(1)
    return missing


def _is_tar_archive(path: str) -> bool:
    try:
        return tarfile.is_tarfile(path)
    except OSError:
        return False


@dataclass
class SbomInputs:
    """The units ``blint sbom`` discovers under its inputs, by kind."""

    exe_files: list[str]
    android_files: list[str]
    ios_files: list[str]
    macos_bundles: list[str]


def discover_default_mode_inputs(
    src_dirs: list[str], exclude: Iterable[str] | None = None
) -> list[str]:
    """Every unit the default (analysis) mode visits under ``src_dirs``.

    Binaries the file walk finds, plus the text-format containers its binary
    sniff cannot see (ClickOnce manifests, INF files) and macOS bundle
    directories. A bundle covers everything inside it (the walker descends
    into embedded bundles itself), so loose executables found within one
    are not also returned as units of their own.
    """
    exe_files = gen_file_list(src_dirs, exclude)
    macos_bundles: list[str] = []
    for src in src_dirs:
        if files := find_macos_bundles(src, exclude):
            macos_bundles += files
        for finder in (find_clickonce_files, find_inf_files):
            if files := finder(src, exclude):
                exe_files += [f for f in files if f not in exe_files]
    exe_files = [f for f in exe_files if not path_inside_any_bundle(f, macos_bundles)]
    return exe_files + macos_bundles


def discover_sbom_inputs(src_dirs: list[str], exclude: Iterable[str] | None = None) -> SbomInputs:
    """Every unit ``blint sbom`` visits under ``src_dirs``, by kind.

    Executables exclude anything inside a discovered macOS bundle, for the
    same reason as in ``discover_default_mode_inputs``.
    """
    exe_files = gen_file_list(src_dirs, exclude)
    android_files: list[str] = []
    ios_files: list[str] = []
    macos_bundles: list[str] = []
    for src in src_dirs:
        if files := find_clickonce_files(src, exclude):
            exe_files += [f for f in files if f not in exe_files]
        if files := find_android_files(src, exclude):
            android_files += files
        if files := find_ios_files(src, exclude):
            ios_files += files
        if files := find_macos_bundles(src, exclude):
            macos_bundles += files
    exe_files = [f for f in exe_files if not path_inside_any_bundle(f, macos_bundles)]
    return SbomInputs(exe_files, android_files, ios_files, macos_bundles)


@cleans_extracted_archives
def run_sbom_mode(blint_options: BlintOptions) -> CycloneDX | Literal[False]:
    """
    Generates an SBOM for the given source directories. Binary files including android apk files are collected
    automatically.

    Args:
        blint_options (BlintOptions): A BlintOptions object containing the SBOM generation options.
    Returns:
        CycloneDX: Generated CycloneDX SBOM
    """
    _validate_sdk_path(blint_options)
    missing = check_inputs(blint_options)
    if blint_options.stdout_mode:
        LOG.setLevel(logging.ERROR)
    else:
        if blint_options.sbom_output_dir and not os.path.exists(blint_options.sbom_output_dir):
            os.makedirs(blint_options.sbom_output_dir)
    inputs = discover_sbom_inputs(blint_options.src_dir_image, blint_options.exclude)
    wasm_files = [f for f in inputs.exe_files if is_wasm_file(f)]
    if wasm_files:
        LOG.info(f"Found {len(wasm_files)} wasm file(s); these will be skipped in SBOM processing")
    sbom = generate(
        blint_options,
        inputs.exe_files,
        inputs.android_files,
        inputs.ios_files,
        inputs.macos_bundles,
    )
    if missing and not blint_options.no_error:
        # The inputs that exist are in the SBOM; the ones that do not still
        # fail the run.
        sys.exit(1)
    return sbom


@cleans_extracted_archives
def run_default_mode(blint_options: BlintOptions) -> None:
    missing = check_inputs(blint_options)
    reset_hex_truncation_count()
    wants_callgraph_outputs = (
        blint_options.render_mermaid_callgraph
        or blint_options.export_callgraph_graphml
        or blint_options.export_callgraph_gexf
    )
    if wants_callgraph_outputs and not blint_options.disassemble:
        LOG.info(
            "Callgraph export was requested without --disassemble; no callgraph artifacts will be generated."
        )
    exe_files = discover_default_mode_inputs(blint_options.src_dir_image, blint_options.exclude)
    analyzer = AnalysisRunner()
    findings, reviews, fuzzables, callgraphs = analyzer.start(blint_options, exe_files)
    report(
        blint_options,
        exe_files,
        findings,
        reviews,
        fuzzables,
        callgraphs,
        analysis_coverage=analyzer.analysis_coverage(),
    )
    if blint_options.sarif:
        sarif_path = write_sarif(
            blint_options.reports_dir,
            analyzer.artifacts,
            findings,
            reviews,
            analyzer.memory_safety_reports,
            analyzer.analysis_coverage(),
        )
        LOG.info(f"SARIF report written to {sarif_path}")
    truncation_count = get_hex_truncation_count()
    if truncation_count:
        LOG.info(
            f"Metadata export hex-truncated {truncation_count} undecodable byte field(s). "
            "Tune BLINT_MAX_HEX_BYTES (or set to 0 to disable truncation)."
        )

    if missing and not blint_options.no_error:
        sys.exit(1)
    if os.getenv("CI") and not blint_options.no_error:
        for f in findings:
            if f["severity"] == "critical":
                sys.exit(1)


class AnalysisRunner:
    """Class to analyze binaries."""

    def __init__(
        self,
        *,
        export_artifacts: bool = True,
        progress_disabled: bool = False,
        retain_metadata: bool = False,
    ) -> None:
        """Configure the runner for its caller.

        ``export_artifacts`` (CLI default) writes the per-binary
        ``*-metadata.json`` / wasm report files to ``reports_dir``; the
        Python API turns it off so ``blint.analyze()`` returns results
        without writing files. ``retain_metadata`` keeps each unit's
        exported metadata shape in ``metadata_records`` — used by the API
        for a single input; never enabled for multi-binary CLI runs, where
        retaining every parse would be an unbounded memory cost.
        ``progress_disabled`` mutes the transient progress bar for callers
        that must not touch the terminal.
        """
        self.findings: list[dict[str, Any]] = []
        self.reviews: list[dict[str, Any]] = []
        self.fuzzables: list[dict[str, Any]] = []
        self.callgraphs: list[dict[str, Any]] = []
        # One memory-safety report per analysed unit (--memory-safety) and
        # one artifact record per unit (--sarif or --memory-safety), kept in
        # the order the units finished.
        self.memory_safety_reports: list[MemorySafetyReport] = []
        self.artifacts: list[dict[str, Any]] = []
        self.export_artifacts = export_artifacts
        self.retain_metadata = retain_metadata
        self.metadata_records: list[dict[str, Any]] = []
        self.progress: Progress = Progress(
            transient=True,
            redirect_stderr=True,
            redirect_stdout=True,
            refresh_per_second=1,
            disable=progress_disabled,
        )
        self.task: TaskID | None = None
        self.reviewer: ReviewRunner | None = None
        # Catalog index (--catalog-dir), built once per run/worker before
        # any unit; None means no directory was supplied and lookups stay
        # catalog_lookup "not_performed".
        self._catalog_index: dict[str, Any] | None = None
        # Per-unit isolation bookkeeping. A "unit" is one analyzable input:
        # a top-level file, or one binary contained in an archive (.ipa).
        # Failures and skips are recorded structurally so callers can tell a
        # clean scan from a blind one (issues #122, #188).
        self.units_attempted = 0
        self.units_succeeded = 0
        self.unit_failures: list[dict[str, Any]] = []
        self.unit_skips: list[dict[str, Any]] = []
        # Attempted/succeeded are also kept per unit_role: the totals mix
        # granularities (an .ipa archive counts beside the members it
        # contains), and the breakdown is what lets a consumer compute a
        # rate over just the binaries.
        self.units_attempted_by_role: dict[str, int] = {}
        self.units_succeeded_by_role: dict[str, int] = {}
        # Parse cache. The cache instance exists for the run only; a
        # disabled cache is None so the miss path costs nothing. Hit/miss
        # counters are kept per role for the same reason as units_by_role:
        # a consumer must be able to decompose the totals.
        # In parallel mode (--jobs N) the parent owns no connection at all:
        # every worker opens its own (SQLite connections cannot be shared
        # across processes), and cache_enabled below is what the coverage
        # block reports.
        self.parse_cache: ParseCache | None = None
        self.cache_enabled = False
        self._parse_options_digest: str | None = None
        self.cache_hits = 0
        self.cache_misses = 0
        self.cache_stored = 0
        self.cache_by_role: dict[str, dict[str, int]] = {}
        # Ordered unit events, one tuple per attempted/succeeded/failed/
        # skipped/cache outcome in the order it happened. Sequential
        # processing accumulates state directly; parallel processing ships
        # this list back from each worker and replays it here in submission
        # order, which is what makes the merged run byte-identical to the
        # sequential one.
        self.events: list[tuple[str, ...]] = []

    def _mark_attempted(self, unit_role: str) -> None:
        self.units_attempted += 1
        self.units_attempted_by_role[unit_role] = (
            self.units_attempted_by_role.get(unit_role, 0) + 1
        )
        self.events.append(("attempted", unit_role))

    def _mark_success(self, unit_role: str) -> None:
        self.units_succeeded += 1
        self.units_succeeded_by_role[unit_role] = (
            self.units_succeeded_by_role.get(unit_role, 0) + 1
        )
        self.events.append(("succeeded", unit_role))

    def _record_failure(
        self, file_path: str, unit_role: str, stage: str, error: BaseException
    ) -> dict[str, Any]:
        """Record one isolated unit failure and keep the scan going.

        The caller owns the ``units_attempted`` accounting; this only files
        the structured failure record.
        """
        file_path = display_path(file_path)
        record = {
            "file_path": file_path,
            "unit_role": unit_role,
            "stage": stage,
            "exception_type": type(error).__name__,
            "message": str(error),
        }
        self.unit_failures.append(record)
        self.events.append(("failure", record))
        LOG.error(
            f"Analysis of {unit_role} unit {file_path} failed at stage {stage}: "
            f"{type(error).__name__}: {error}"
        )
        return record

    def _record_skip(self, file_path: str, unit_role: str, reason: str) -> dict[str, Any]:
        """Record one unit that was recognized but not analyzed, and why.

        As with ``_record_failure`` the caller owns the ``units_attempted``
        accounting; this only files the structured skip record.
        """
        file_path = display_path(file_path)
        record = {
            "file_path": file_path,
            "unit_role": unit_role,
            "reason": reason,
        }
        self.unit_skips.append(record)
        self.events.append(("skip", record))
        LOG.warning(f"Skipped {unit_role} unit {file_path}: {reason}")
        return record

    def analysis_coverage(self) -> dict[str, Any]:
        """Run-level counterpart of the per-binary ``analysis_coverage`` block.

        The per-binary block in ``blint/lib/binary.py`` counts what was
        analyzed inside one binary; this counts the units of the run itself.
        The two cannot live in the same place: each binary's metadata is
        exported before the later units run, so a run-level view can only be
        assembled by the runner once every unit has been attempted. Without
        it, a run that failed on half its inputs is indistinguishable from a
        run that never saw them.

        ``units`` totals mix granularities (an .ipa archive counts as a unit
        beside the member units it contains); ``units_by_role`` carries the
        same four counters per role so a consumer can compute a success rate
        over just the member binaries, or just the top-level inputs.
        """
        failed_by_role: dict[str, int] = {}
        for record in self.unit_failures:
            role = record["unit_role"]
            failed_by_role[role] = failed_by_role.get(role, 0) + 1
        skipped_by_role: dict[str, int] = {}
        for record in self.unit_skips:
            role = record["unit_role"]
            skipped_by_role[role] = skipped_by_role.get(role, 0) + 1
        units_by_role: dict[str, dict[str, int]] = {}
        for role in sorted(
            set(self.units_attempted_by_role) | set(failed_by_role) | set(skipped_by_role)
        ):
            units_by_role[role] = {
                "attempted": self.units_attempted_by_role.get(role, 0),
                "succeeded": self.units_succeeded_by_role.get(role, 0),
                "failed": failed_by_role.get(role, 0),
                "skipped": skipped_by_role.get(role, 0),
            }
        # Parse cache accounting. ``enabled`` is what lets a consumer
        # tell a fast run from a cached one. Failures are never cached, so
        # every record in ``failures`` above is a fresh failure by
        # construction; ``caches_failures`` states that invariant in the
        # output itself. The totals are broken down by role,
        # since only some roles (native/wasm parses) can hit the cache at
        # all — android app units never go through parse().
        by_role = {
            role: counts
            for role, counts in sorted(self.cache_by_role.items())
            if counts.get("hits") or counts.get("misses") or counts.get("stored")
        }
        return {
            "scope": "run",
            "units": {
                "attempted": self.units_attempted,
                "succeeded": self.units_succeeded,
                "failed": len(self.unit_failures),
                "skipped": len(self.unit_skips),
            },
            "units_by_role": units_by_role,
            "cache": {
                "enabled": self.cache_enabled,
                "hits": self.cache_hits,
                "misses": self.cache_misses,
                "stored": self.cache_stored,
                "caches_failures": False,
                "by_role": by_role,
            },
            "failures": list(self.unit_failures),
            "skipped": list(self.unit_skips),
        }

    def start(
        self, blint_options: BlintOptions, exe_files: list[str]
    ) -> tuple[
        list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]
    ]:
        """Starts the analysis process for the given source files.

        This function takes the command-line arguments and the reports
        directory as input, and starts the analysis process. It iterates over
        the source files, parses the metadata, checks the security properties,
        performs symbol reviews, and suggests fuzzable targets if specified.

        With ``--jobs N`` (N > 1 and more than one file) the same per-file
        work runs in a process pool and results are merged strictly in
        submission order, so the exported output is byte-identical to this
        sequential loop. ``--jobs 1`` is this loop, unchanged.

        Returns:
            tuple: A tuple of the findings, reviews, files, and fuzzables.
        """
        _validate_sdk_path(blint_options)
        self._catalog_index = _load_catalog_index(blint_options)
        initialize_rules(blint_options)
        # A static archive the file walk could not extract is no unit of
        # its own, but it was an input: it is reported once, with the reason.
        for archive, reason in take_archive_problems():
            self._mark_attempted("top-level")
            self._record_skip(archive, "top-level", reason)
        jobs = max(1, int(getattr(blint_options, "jobs", 1) or 1))
        if jobs > 1 and len(exe_files) > 1:
            try:
                return self._start_parallel(blint_options, exe_files, jobs)
            except PoolStartupError as exc:
                # Parallelism is a performance feature and must never be the
                # reason a scan fails; the sequential path below records real
                # per-file failures through the normal isolation machinery.
                LOG.error(f"Parallel analysis unavailable ({exc}); falling back to sequential")
        self._setup_parse_cache(blint_options)
        try:
            with self.progress:
                self.task = self.progress.add_task(
                    f"[green] BLinting {len(exe_files)} binaries",
                    total=len(exe_files),
                    start=True,
                )
                for f in exe_files:
                    # One unparseable file must not abort a scan that is now much
                    # more expensive per binary (issues #122, #188): each unit is
                    # isolated and every failure is recorded in the run-level
                    # analysis coverage. Success is counted by _process_files,
                    # which knows whether the unit actually completed analysis.
                    self._mark_attempted("top-level")
                    try:
                        self._process_files(f, blint_options)
                    except Exception as e:
                        self._record_failure(f, "top-level", "process", e)
        finally:
            # Rule 18: the cache adds a SQLite connection to the run; it is
            # released structurally, on every path, successful or not.
            if self.parse_cache is not None:
                self.parse_cache.close()
        return self.findings, self.reviews, self.fuzzables, self.callgraphs

    def _setup_parse_cache(self, blint_options: BlintOptions, for_workers: bool = False) -> bool:
        """Prepare the run's parse cache when --cache was given.

        A cache key that cannot be derived (a new parse() option with no
        BlintOptions counterpart) disables caching for the run with a loud
        error instead of failing the scan: wrong-or-missing caching must
        never make blint unusable.

        With ``for_workers`` the parent only validates the key: SQLite
        connections cannot be shared across processes, so every pool worker
        opens its own connection in its setup hook and the parent never
        touches the cache. Returns whether caching is enabled for the run.
        """
        self.cache_enabled = False
        if not blint_options.use_cache:
            return False
        try:
            self._parse_options_digest = compute_options_digest(blint_options)
        except CacheKeyError as exc:
            LOG.error(f"Parse cache disabled for this run: {exc}")
            return False
        self.cache_enabled = True
        if for_workers:
            return True
        self.parse_cache = ParseCache()
        LOG.debug("Parse cache enabled at %s", self.parse_cache.db_path)
        return True

    def _worker_spec(self, blint_options: BlintOptions, cache_enabled: bool) -> WorkerSpec:
        """The per-worker configuration for default-mode pool workers.

        The payload is ``BlintOptions`` plus the cache settings; it holds
        only primitives and lists, which is what makes it picklable to
        spawn-started workers.
        """
        return WorkerSpec(
            analyze=analyze_unit_default,
            setup=_worker_setup_default,
            teardown=_worker_teardown_default,
            payload={
                "blint_options": blint_options,
                "cache_enabled": cache_enabled,
                "options_digest": self._parse_options_digest,
            },
            unit_role="top-level",
            record_errors=True,
        )

    def _start_parallel(
        self, blint_options: BlintOptions, exe_files: list[str], jobs: int
    ) -> tuple[
        list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]
    ]:
        """Run one pool task per binary; merge results by submission index.

        The unit of work is the binary (no parallelism within a binary).
        Workers complete out of order; every envelope carries its submission
        index and the merge below iterates ``range(len(exe_files))``, which
        is what keeps findings/reviews/fuzzables/callgraphs and the
        run-level coverage block byte-identical to the sequential run for
        any N. A worker that dies hard (SIGKILL, segfault in LIEF, OOM) has
        its in-flight unit recorded here as a ``WorkerDied`` failure and
        every other file still gets analyzed.
        """
        cache_enabled = self._setup_parse_cache(blint_options, for_workers=True)
        spec = self._worker_spec(blint_options, cache_enabled)
        units = [(idx, f) for idx, f in enumerate(exe_files)]
        envelopes: dict[int, dict[str, Any]] = {}
        hard_failures: dict[int, str] = {}
        try:
            with self.progress:
                self.task = self.progress.add_task(
                    f"[green] BLinting {len(exe_files)} binaries ({jobs} workers)",
                    total=len(exe_files),
                    start=True,
                )
                envelopes, hard_failures = run_pool(
                    units,
                    min(jobs, len(units)),
                    spec,
                    on_done=self._advance_progress,
                )
                # Merge in submission order, never completion order.
                for idx in range(len(exe_files)):
                    if idx in envelopes:
                        self._merge_unit_envelope(envelopes[idx])
                    else:
                        self._merge_hard_failure(exe_files[idx], hard_failures[idx])
        finally:
            self.task = None
        return self.findings, self.reviews, self.fuzzables, self.callgraphs

    def _advance_progress(self, _idx: int) -> None:
        """Advance the run progress bar as worker results arrive."""
        if self.task is not None:
            self.progress.advance(self.task)

    def _merge_unit_envelope(self, envelope: dict[str, Any]) -> None:
        """Apply one worker's result to the run accumulators.

        Buffered worker log records are replayed first, then the envelope's
        ordered events, so the merged run's logs and coverage records appear
        in the same order the sequential run produced them.
        """
        for level, message in envelope.get("logs") or []:
            LOG.log(level, message)
        self.findings += envelope.get("findings") or []
        self.reviews += envelope.get("reviews") or []
        self.fuzzables += envelope.get("fuzzables") or []
        self.callgraphs += envelope.get("callgraphs") or []
        self.memory_safety_reports += envelope.get("memory_safety") or []
        self.artifacts += envelope.get("artifacts") or []
        for event in envelope.get("events") or []:
            kind = event[0]
            if kind == "attempted":
                self._mark_attempted(event[1])
            elif kind == "succeeded":
                self._mark_success(event[1])
            elif kind == "failure":
                self.unit_failures.append(event[1])
                self.events.append(event)
            elif kind == "skip":
                self.unit_skips.append(event[1])
                self.events.append(event)
            elif kind == "cache":
                self._mark_cache(event[1], event[2])
            else:
                raise ValueError(f"unknown unit event kind {kind!r}")

    def _merge_hard_failure(self, file_path: str, reason: str) -> None:
        """Record a unit whose worker died hard (SIGKILL, segfault, OOM).

        Mirrors ``_record_failure`` but with a stage that names what actually
        happened: there is no exception to wrap, only an exit code.
        """
        record = {
            "file_path": file_path,
            "unit_role": "top-level",
            "stage": "worker",
            "exception_type": "WorkerDied",
            "message": reason,
        }
        self._mark_attempted("top-level")
        self.unit_failures.append(record)
        self.events.append(("failure", record))
        LOG.error(
            f"Analysis of top-level unit {file_path} failed at stage worker: WorkerDied: {reason}"
        )
        self._advance_progress(0)

    def _mark_cache(self, outcome: str, unit_role: str) -> None:
        """Record one cache hit/miss/stored event, total and per role."""
        key = {"hit": "hits", "miss": "misses", "stored": "stored"}[outcome]
        if outcome == "hit":
            self.cache_hits += 1
        elif outcome == "miss":
            self.cache_misses += 1
        elif outcome == "stored":
            self.cache_stored += 1
        role_counts = self.cache_by_role.setdefault(
            unit_role, {"hits": 0, "misses": 0, "stored": 0}
        )
        role_counts[key] += 1
        self.events.append(("cache", outcome, unit_role))

    def _parse_with_cache(
        self, file_path: str, blint_options: BlintOptions, unit_role: str
    ) -> dict[str, Any]:
        """Parse a binary, serving the metadata from the content-addressed
        cache when the same bytes, blint version and options were parsed
        before. Only the parse is cached: checks, reviews and (for .ipa
        members) bundle enrichment always run on the returned metadata.
        Parse failures are never cached; see blint.lib.cache.

        The compile units (--debug-info, or --disassemble) are read after
        the cache, never stored in it: they can come from a .dSYM bundle or
        a separate debug file whose appearance does not change the binary's
        bytes, so a cached copy would go stale."""
        metadata = self._parse_metadata(file_path, blint_options, unit_role)
        if (blint_options.debug_info or blint_options.disassemble) and isinstance(metadata, dict):
            add_debug_info_metadata(metadata, file_path, None, blint_options.debug_dirs)
        return metadata

    def _parse_metadata(
        self, file_path: str, blint_options: BlintOptions, unit_role: str
    ) -> dict[str, Any]:
        """The cached part of _parse_with_cache."""
        cache = self.parse_cache
        should_disassemble = blint_options.disassemble and not is_wasm_file(file_path)
        if cache is None:
            return parse(
                file_path,
                should_disassemble,
                wasm_strings=blint_options.wasm_strings,
                wasm_call_graph=blint_options.wasm_call_graph,
                sdk_path=blint_options.sdk_path,
            )
        file_sha = sha256_file(file_path)
        cached = cache.get(file_sha, file_path, self._parse_options_digest) if file_sha else None
        if cached is not None:
            self._mark_cache("hit", unit_role)
            return cached
        self._mark_cache("miss", unit_role)
        # Hash-and-parse must consume the same bytes, or the cache can be
        # poisoned: a writer that swaps the file's content for the parse and
        # restores it afterwards (CWE-367 — a scanner racing a build that
        # rewrites the artifact, a FUSE filesystem, any writer to a shared
        # input) used to be able to store one content's metadata under
        # another content's hash, and the wrong entry then replayed forever.
        # Re-hashing around the parse cannot catch a swap-and-restore, so on
        # a miss the file is copied once to a spool and the *spool* is both
        # hashed and parsed: the key then describes exactly the bytes the
        # payload was parsed from, whatever the live file did meanwhile. A
        # rename-swap during the copy leaves the source fd on the original
        # inode; an in-place rewrite tears, but the torn snapshot is hashed
        # and parsed as one, so key and payload still agree.
        spool_fd, spool_path = tempfile.mkstemp(prefix="blint_parse_spool_")
        spooled = False
        hasher = hashlib.sha256()
        try:
            try:
                with os.fdopen(spool_fd, "wb") as dst, open(file_path, "rb") as src:
                    while True:
                        chunk = src.read(_PARSE_SPOOL_CHUNK)
                        if not chunk:
                            break
                        hasher.update(chunk)
                        dst.write(chunk)
                spooled = True
            except OSError as exc:
                # The file cannot be copied (permissions, special file): parse
                # the original directly and skip the store rather than fail —
                # the cache is best-effort.
                LOG.debug("Not caching %s: could not spool bytes for parse (%s)", file_path, exc)
            if not spooled:
                return parse(
                    file_path,
                    should_disassemble,
                    wasm_strings=blint_options.wasm_strings,
                    wasm_call_graph=blint_options.wasm_call_graph,
                    sdk_path=blint_options.sdk_path,
                )
            spool_sha = hasher.hexdigest()
            if spool_sha != file_sha:
                LOG.debug(
                    "%s changed between the cache lookup and the spool copy "
                    "(sha %s -> %s); caching the spooled snapshot",
                    file_path,
                    (file_sha or "unreadable")[:12],
                    spool_sha[:12],
                )
            metadata = parse(
                spool_path,
                should_disassemble,
                wasm_strings=blint_options.wasm_strings,
                wasm_call_graph=blint_options.wasm_call_graph,
                sdk_path=blint_options.sdk_path,
            )
        finally:
            with contextlib.suppress(OSError):
                os.unlink(spool_path)
        # parse() embedded the spool's path in its output; rewrite it to the
        # real path with the same exact-match walk a cache replay performs,
        # so a miss and a hit return identical metadata for identical bytes.
        metadata = ParseCache._rewrite_stored_path(metadata, spool_path, file_path)
        metadata["file_path"] = file_path
        if "name" in metadata:
            metadata["name"] = file_path
        # The spool lives in a temp directory, so parse() could not see the
        # <stem>.deps.json a framework-dependent build keeps beside the real
        # file. Attach it here, from the real path, or the entry would be
        # stored under a key that includes the sibling's digest while its
        # payload lacks the sibling's data, and every later hit would replay
        # that half.
        attach_sibling_deps_json(metadata, file_path)
        if cache.put(spool_sha, self._parse_options_digest, metadata):
            self._mark_cache("stored", unit_role)
        return metadata

    def _process_files(self, f: str, blint_options: BlintOptions) -> None:
        """
        Processes the given file and generates findings.
        """
        assert self.task is not None
        self.progress.update(
            self.task, description=f"Processing [bold]{_rich_escape(os.path.basename(f))}[/bold]"
        )
        wants_callgraph_outputs = (
            blint_options.render_mermaid_callgraph
            or blint_options.export_callgraph_graphml
            or blint_options.export_callgraph_gexf
        )
        if is_android_app(f):
            self._process_android_app(f, blint_options, wants_callgraph_outputs)
            self.progress.advance(self.task)
            return
        elif is_ios_app(f):
            archive_processed = self._process_ios_file(f, blint_options, wants_callgraph_outputs)
            self.progress.advance(self.task)
            # The archive unit itself succeeded when collection and member
            # iteration completed; member outcomes are accounted separately.
            if archive_processed:
                self._mark_success("top-level")
            return
        elif is_macos_bundle(f):
            bundle_processed = self._process_macos_bundle(
                f, blint_options, wants_callgraph_outputs
            )
            self.progress.advance(self.task)
            if bundle_processed:
                self._mark_success("top-level")
            return
        elif is_msix_file(f):
            container_processed = self._process_msix_container(
                f, blint_options, wants_callgraph_outputs
            )
            self.progress.advance(self.task)
            if container_processed:
                self._mark_success("top-level")
            return
        elif office_exe_type(f):
            office_processed = self._process_office_file(f, blint_options, wants_callgraph_outputs)
            self.progress.advance(self.task)
            if office_processed:
                self._mark_success("top-level")
            return
        elif f.lower().endswith((".msi", ".msp")):
            self._process_msi_file(f, blint_options, wants_callgraph_outputs)
            self.progress.advance(self.task)
            self._mark_success("top-level")
            return
        elif is_cab_file(f):
            cab_processed = self._process_cab_file(f, blint_options, wants_callgraph_outputs)
            self.progress.advance(self.task)
            if cab_processed:
                self._mark_success("top-level")
            return
        elif is_inf_file(f):
            self._finalize_metadata(
                f, inf_metadata(parse_inf(f), f), blint_options, wants_callgraph_outputs
            )
            self._mark_success("top-level")
            self.progress.advance(self.task)
            return
        else:
            should_disassemble = blint_options.disassemble and not is_wasm_file(f)
            if blint_options.disassemble and not should_disassemble:
                LOG.debug(f"Skipping disassembly for wasm file {f}")
            metadata = self._parse_with_cache(f, blint_options, "top-level")
            _attach_driver_package(metadata, f)
        if is_clickonce_file(f):
            # ClickOnce manifests are XML: parse, report declared facts,
            # done — no member extraction (the referenced assemblies live
            # on the deployment share, not in the file).
            clickonce_block = parse_clickonce(f)
            if clickonce_block is not None:
                metadata = clickonce_metadata(clickonce_block, f)
                self._finalize_metadata(f, metadata, blint_options, wants_callgraph_outputs)
                self._mark_success("top-level")
                self.progress.advance(self.task)
                return
        self._finalize_metadata(f, metadata, blint_options, wants_callgraph_outputs)
        self._mark_success("top-level")
        self.progress.advance(self.task)
        # W4.3: a 7z-SFX carries its payload as an appended 7z archive; the
        # decodable members analyze as sfx-member units attributed to their
        # member path, beside the stub executable's own top-level unit.
        installer_block = metadata.get("installer") if isinstance(metadata, dict) else None
        if isinstance(installer_block, dict) and installer_block.get("family") == "sfx_7z":
            self._process_sfx_members(f, blint_options, wants_callgraph_outputs)

    def _process_ios_file(
        self, f: str, blint_options: BlintOptions, wants_callgraph_outputs: bool
    ) -> bool:
        """Unpack an iOS/macOS app (.ipa) and analyse each contained Mach-O.

        One archive yields several binaries (the main executable plus embedded
        frameworks, dylibs and app extensions); each is parsed through the normal
        native path and enriched with the app-bundle context. Every member is
        isolated: one bad framework records a failure and the remaining members
        still get analysed.

        Returns ``True`` when the archive was collected and all members were
        attempted, ``False`` when the archive itself was skipped.
        """
        assert self.task is not None
        app, collect_reason = collect_ios_app_detailed(f)
        if app is None:
            self._record_skip(f, "top-level", collect_reason or "collect_failed")
            return False
        try:
            for entry in app["binaries"]:
                bin_path = entry["path"]
                role = entry["role"]
                self.progress.update(
                    self.task,
                    description=f"Processing [bold]{_rich_escape(os.path.basename(bin_path))}[/bold] ({role})",
                )
                # Each contained binary is its own unit: a member that fails to
                # parse must not take the whole archive down with it.
                self._mark_attempted("ipa-member")
                try:
                    metadata = self._parse_with_cache(bin_path, blint_options, "ipa-member")
                    enrich_with_bundle_context(
                        metadata, app["bundle_info"], role, entry.get("bundle_path")
                    )
                    self._finalize_metadata(
                        bin_path, metadata, blint_options, wants_callgraph_outputs
                    )
                    self._mark_success("ipa-member")
                except Exception as e:
                    self._record_failure(bin_path, "ipa-member", "process", e)
            return True
        finally:
            shutil.rmtree(app["temp_dir"], ignore_errors=True)

    def _process_macos_bundle(
        self, f: str, blint_options: BlintOptions, wants_callgraph_outputs: bool
    ) -> bool:
        """Walk a macOS bundle (.app/.framework/.dSYM/.appex/.xpc) and analyse
        each contained Mach-O.

        The shape mirrors ``_process_ios_file`` minus the extraction: a bundle
        is a directory, so there is nothing to unpack and nothing to clean up.
        Every member is isolated — one bad framework records a failure and the
        remaining members still get analysed.

        Returns ``True`` when the bundle was collected and all members were
        attempted, ``False`` when the bundle itself was skipped.
        """
        assert self.task is not None
        bundle, collect_reason = collect_macos_bundle_detailed(f)
        if bundle is None:
            self._record_skip(f, "top-level", collect_reason or "collect_failed")
            return False
        bundle_info = bundle["bundle_info"]
        for entry in bundle["binaries"]:
            bin_path = entry["path"]
            role = entry["role"]
            self.progress.update(
                self.task,
                description=f"Processing [bold]{_rich_escape(os.path.basename(bin_path))}[/bold] ({role})",
            )
            # Each member is its own unit: a member that fails to parse must
            # not take the whole bundle down with it.
            self._mark_attempted("bundle-member")
            try:
                metadata = self._parse_with_cache(bin_path, blint_options, "bundle-member")
                enrich_with_bundle_context(
                    metadata,
                    bundle_info,
                    role,
                    entry.get("bundle_path"),
                    context_key="macos_bundle",
                )
                # A plugin-kind bundle member (M1.1) carries the bundle's
                # host_plugin block on its entry; the metadata top level is
                # where the checks read it, matching the PE shape.
                if host_plugin := entry.get("host_plugin"):
                    metadata["host_plugin"] = host_plugin
                self._finalize_metadata(bin_path, metadata, blint_options, wants_callgraph_outputs)
                self._mark_success("bundle-member")
            except Exception as e:
                self._record_failure(bin_path, "bundle-member", "process", e)
        return True

    def _process_sfx_members(
        self, f: str, blint_options: BlintOptions, wants_callgraph_outputs: bool
    ) -> None:
        """Extract an SFX's appended 7z payload and analyze its PE members.

        The stub executable has already been analyzed as its own unit; each
        decodable member is an ``sfx-member`` unit. Members in BCJ2/PPMd/
        encrypted folders refuse by name (the installer block records the
        refusal), and the temp directory is removed on every exit path.
        """
        assert self.task is not None
        try:
            with open(f, "rb") as handle:
                data = handle.read(8 * 1024 * 1024)
        except OSError:
            return
        with bounded_temp_dir(prefix="blint_sfx_") as temp_dir:
            refusals: list[str] = []
            extracted = extract_sevenz_members(data, temp_dir, refusals)
            for member_name, member_path in sorted(extracted.items()):
                if os.path.splitext(member_path)[1].lower() not in (".exe", ".dll", ".sys"):
                    continue
                self.progress.update(
                    self.task,
                    description=f"Processing [bold]{_rich_escape(member_name)}[/bold] (sfx-member)",
                )
                self._mark_attempted("sfx-member")
                try:
                    member_metadata = self._parse_with_cache(
                        member_path, blint_options, "sfx-member"
                    )
                    member_metadata["container"] = {
                        "kind": "sfx_7z",
                        "member_path": member_name,
                        "role": "sfx-member",
                    }
                    member_metadata["name"] = member_name
                    member_metadata["file_path"] = member_name
                    _attach_driver_package(member_metadata, member_path, display_root=temp_dir)
                    self._finalize_metadata(
                        member_path, member_metadata, blint_options, wants_callgraph_outputs
                    )
                    self._mark_success("sfx-member")
                except Exception as e:
                    self._record_failure(member_name, "sfx-member", "process", e)

    def _process_office_file(
        self, f: str, blint_options: BlintOptions, wants_callgraph_outputs: bool
    ) -> bool:
        """Analyze one Office document (OOXML, legacy, .msg, RTF).

        Structure, macros and relationships feed the rule engine as the
        macro_code/relationships/ole_streams evidence families; ``.msg``
        attachments extract to a bounded temp dir and become inputs
        themselves (``msg-attachment`` units). Returns ``True`` when the
        document was analyzed.
        """
        assert self.task is not None
        exe_type = office_exe_type(f)
        refusals: list[str] = []
        degradations: list[str] = []
        block = analyze_office_file(f, refusals, degradations)
        if block is None:
            self._record_skip(f, "top-level", "office_parse_failed")
            return False
        if not is_msg_file(f):
            metadata = office_metadata(block, f, exe_type)
            self._finalize_metadata(f, metadata, blint_options, wants_callgraph_outputs)
            return True
        # .msg: analyze, then extract attachments so they become inputs.
        with bounded_temp_dir(prefix="blint_msg_") as temp_dir:
            extracted = extract_msg_attachments(f, temp_dir, refusals)
            block["extracted_attachment_count"] = len(extracted)
            block["refusals"] = sorted(set(block.get("refusals") or []) | set(refusals))
            metadata = office_metadata(block, f, exe_type)
            self._finalize_metadata(f, metadata, blint_options, wants_callgraph_outputs)
            for member_name, member_path in sorted(extracted.items()):
                self._mark_attempted("msg-attachment")
                try:
                    self.progress.update(
                        self.task,
                        description=f"Processing [bold]{_rich_escape(member_name)}[/bold] (msg-attachment)",
                    )
                    attachment_metadata = self._parse_with_cache(
                        member_path, blint_options, "msg-attachment"
                    )
                    attachment_metadata["container"] = {
                        "kind": "msg",
                        "member_path": member_name,
                        "role": "msg-attachment",
                    }
                    attachment_metadata["name"] = member_name
                    attachment_metadata["file_path"] = member_name
                    self._finalize_metadata(
                        member_path, attachment_metadata, blint_options, wants_callgraph_outputs
                    )
                    self._mark_success("msg-attachment")
                except Exception as e:
                    self._record_failure(member_name, "msg-attachment", "process", e)
        return True

    def _process_msix_container(
        self, f: str, blint_options: BlintOptions, wants_callgraph_outputs: bool
    ) -> bool:
        """Unpack an MSIX/Appx package or bundle and analyse its members.

        The container itself is one analyzed unit — its manifest identity,
        capabilities, signature and refusals are what the container rules run
        against — and every member binary is its own unit under the
        ``msix-member`` role, so a bundle holding three packages of fifteen
        PEs accounts as one ``top-level`` unit, three ``msix-package`` units
        and forty-five ``msix-member`` units, never one confused total
        (ground rule 19). Member isolation matches the ``.ipa`` path: one bad
        member records a failure and the remaining members are still
        analyzed.

        Returns ``True`` when the container was collected and analyzed,
        ``False`` when the container itself was skipped.
        """
        assert self.task is not None
        collection, collect_reason = collect_msix_detailed(f)
        if collection is None:
            self._record_skip(f, "top-level", collect_reason or "collect_failed")
            return False
        try:
            metadata = container_metadata(collection, f)
            self._finalize_metadata(f, metadata, blint_options, wants_callgraph_outputs)
            is_bundle = collection.get("kind") in ("msixbundle", "appxbundle")
            for package in collection.get("packages") or []:
                if is_bundle:
                    # A nested package is a unit in its own right: it was
                    # walked (manifest/signature/members) or it refused by
                    # name — never a silent in-between.
                    self._mark_attempted("msix-package")
                    if (
                        package.get("refusals")
                        and not package.get("binaries")
                        and not (package.get("identity") or {}).get("identity")
                    ):
                        self._record_skip(
                            f"{f}!{package.get('container_path')}",
                            "msix-package",
                            "; ".join(sorted(set(package["refusals"]))),
                        )
                    else:
                        self._mark_success("msix-package")
                for entry in package.get("binaries") or []:
                    bin_path = entry["path"]
                    self.progress.update(
                        self.task,
                        description=(
                            f"Processing [bold]{_rich_escape(os.path.basename(bin_path))}[/bold] "
                            f"({_rich_escape(str(entry.get('container_path') or ''))})"
                        ),
                    )
                    self._mark_attempted("msix-member")
                    try:
                        member_metadata = self._parse_with_cache(
                            bin_path, blint_options, "msix-member"
                        )
                        enrich_member_metadata(member_metadata, collection, entry)
                        self._finalize_metadata(
                            bin_path, member_metadata, blint_options, wants_callgraph_outputs
                        )
                        self._mark_success("msix-member")
                    except Exception as e:
                        self._record_failure(
                            entry.get("container_path") or bin_path, "msix-member", "process", e
                        )
            return True
        finally:
            shutil.rmtree(collection.get("temp_dir") or "", ignore_errors=True)

    def _process_msi_file(
        self, f: str, blint_options: BlintOptions, wants_callgraph_outputs: bool
    ) -> None:
        """Analyze one .msi database: tables, custom actions, embedded CABs.

        The database itself is the analyzed unit; its facts (identity,
        custom actions, cabinets, refusals) are what the metadata and the
        checks carry. Embedded cabinet members are listed, not extracted —
        the File table already names what the package ships.
        """
        refusals: list[str] = []
        degradations: list[str] = []
        msi_block = parse_msi(f, refusals, degradations)
        metadata: dict[str, Any] = {
            "name": os.path.basename(f),
            "file_path": f,
            "exe_type": "msi",
            "msi": msi_block,
        }
        self._finalize_metadata(f, metadata, blint_options, wants_callgraph_outputs)

    def _process_cab_file(
        self, f: str, blint_options: BlintOptions, wants_callgraph_outputs: bool
    ) -> bool:
        """Extract a standalone cabinet and analyze its PE members.

        Members in folders blint can decode (stored/MSZIP) are extracted to
        a bounded temp directory and analyzed through the normal PE path,
        attributed to their member path; LZX/Quantum folders refuse by name.
        Returns ``True`` when the cabinet was collected and analyzed.
        """
        assert self.task is not None
        with bounded_temp_dir(prefix="blint_cab_") as temp_dir:
            refusals: list[str] = []
            extracted = extract_cab_members(f, temp_dir, refusals)
            cab_block = parse_cab(f)
            metadata: dict[str, Any] = {
                "name": os.path.basename(f),
                "file_path": f,
                "exe_type": "cab",
                "cab": {
                    **{k: v for k, v in cab_block.items() if k != "members"},
                    "extracted_member_count": len(extracted),
                    # Extraction refusals ride the exported metadata, not
                    # just the log: a cabinet whose folder refused must not
                    # read as an empty archive (rule 32).
                    "extraction_refusals": sorted(set(refusals)),
                },
                "cab_members": cab_block.get("members") or [],
            }
            self._finalize_metadata(f, metadata, blint_options, wants_callgraph_outputs)
            for member_name, member_path in sorted(extracted.items()):
                if is_inf_file(member_path):
                    self._mark_attempted("cab-member")
                    inf_unit = inf_metadata(parse_inf(member_path), member_name)
                    inf_unit["container"] = {
                        "kind": "cab",
                        "member_path": member_name,
                        "role": "cab-member",
                    }
                    self._finalize_metadata(
                        member_path, inf_unit, blint_options, wants_callgraph_outputs
                    )
                    self._mark_success("cab-member")
                    continue
                if os.path.splitext(member_path)[1].lower() not in (".exe", ".dll", ".sys"):
                    continue
                self.progress.update(
                    self.task,
                    description=f"Processing [bold]{_rich_escape(member_name)}[/bold] (cab-member)",
                )
                self._mark_attempted("cab-member")
                try:
                    member_metadata = self._parse_with_cache(
                        member_path, blint_options, "cab-member"
                    )
                    member_metadata["container"] = {
                        "kind": "cab",
                        "member_path": member_name,
                        "role": "cab-member",
                    }
                    member_metadata["name"] = member_name
                    member_metadata["file_path"] = member_name
                    _attach_driver_package(member_metadata, member_path, display_root=temp_dir)
                    self._finalize_metadata(
                        member_path, member_metadata, blint_options, wants_callgraph_outputs
                    )
                    self._mark_success("cab-member")
                except Exception as e:
                    self._record_failure(member_name, "cab-member", "process", e)
        return True

    def _finalize_metadata(
        self,
        f: str,
        metadata: dict[str, Any],
        blint_options: BlintOptions,
        wants_callgraph_outputs: bool,
    ) -> None:
        """Export metadata and run checks/reviews/fuzzing for a parsed binary."""
        assert self.task is not None
        exe_name = metadata.get("name", f)
        wasm_report = metadata.get("wasm_report")
        # Catalog signing resolution (W2.3): after parse (so the parse cache
        # carries only parse facts and stays valid for any catalog dir) and
        # before export/checks (so the exported metadata and the findings
        # read one resolved scope). No index: a no-op, and the block keeps
        # catalog_lookup "not_performed".
        apply_catalog_signature(metadata, self._catalog_index)
        # wasm needs no disassembly of its own: the wasm_tools call graph
        # converts directly into blint's callgraph payload. It is still gated on
        # --disassemble so the "no artifacts without --disassemble" message
        # stays truthful for every format.
        if (
            wasm_report
            and wants_callgraph_outputs
            and blint_options.disassemble
            and not metadata.get("callgraph")
            and (wasm_callgraph := build_wasm_callgraph(wasm_report))
        ):
            metadata["callgraph"] = wasm_callgraph
        metadata_to_export = dict(metadata)
        if wasm_report:
            metadata_to_export.pop("wasm_report", None)
        # A static archive member was extracted to a temporary directory;
        # what leaves the run names it archive.a(member.o), as ld and nm do.
        shown = display_path(f)
        if shown != f:
            metadata_to_export = ParseCache._rewrite_stored_path(metadata_to_export, f, shown)
            exe_name = shown if exe_name == f else exe_name
        if self.retain_metadata:
            # The exported shape (wasm report split off), not the live parse
            # dict, so an API consumer sees exactly what the CLI exports.
            self.metadata_records.append({"file_path": shown, "metadata": metadata_to_export})
        if self.export_artifacts:
            export_metadata(
                blint_options.reports_dir,
                metadata_to_export,
                f"{os.path.basename(exe_name)}-metadata",
            )
            if wasm_report:
                export_metadata(
                    blint_options.reports_dir,
                    wasm_report,
                    f"{os.path.basename(exe_name)}-wasm-report",
                )
        if wants_callgraph_outputs and metadata.get("callgraph"):
            self.callgraphs.append(
                {
                    "exe_name": os.path.basename(exe_name),
                    "callgraph": metadata.get("callgraph"),
                }
            )
        self.progress.update(
            self.task,
            description=f"Checking [bold]{_rich_escape(os.path.basename(f))}[/bold] against rules",
        )
        unit_findings: list[dict[str, Any]] = []
        # Native security-property checks (PAC, CET, etc.) are meaningless for
        # Dalvik apps and would fire spuriously, so run_checks applies only
        # the rules that name dexbinary in exe_types to them (the app-level
        # manifest rules); the dex review supplies the behavioural findings.
        exe_type = metadata.get("exe_type")
        if finding := run_checks(f, metadata):
            unit_findings += finding
        # wasm-tools findings are checks too: pass them through regardless of
        # --no-reviews so triage output stays consistent with other formats.
        if exe_type == "wasmbinary" and (finding := run_wasm_findings(f, metadata)):
            unit_findings += finding
        # Stable finding IDs (D4) are attached per binary, after the binary's
        # findings exist but before they join the run-wide list.
        attach_finding_ids(f, metadata, unit_findings)
        if shown != f:
            unit_findings = ParseCache._rewrite_stored_path(unit_findings, f, shown)
        self.findings += unit_findings
        if blint_options.sarif:
            self.artifacts.append(ParseCache._rewrite_stored_path(sarif_artifact(f, metadata), f, shown))
        if blint_options.memory_safety:
            self._run_memory_safety(f, exe_name, metadata, blint_options)
        if not blint_options.no_reviews:
            self.do_review(exe_name, f, metadata)
        if blint_options.fuzzy and (fuzzdata := run_prefuzz(metadata)):
            self.fuzzables.append(
                {
                    "filename": shown,
                    "exe_name": exe_name,
                    "methods": fuzzdata,
                }
            )

    def _run_memory_safety(
        self, f: str, exe_name: str, metadata: dict[str, Any], blint_options: BlintOptions
    ) -> None:
        """Run the memory-safety rules over one parsed unit and write its report.

        The metadata is only read, so the metadata JSON written earlier is the
        same with or without ``--memory-safety``. An error here is recorded
        as the binary not being assessed (``analysis-error``) and never stops
        the unit's reviews or the rest of the scan.
        """
        try:
            report = analyze_memory_safety(
                f,
                metadata,
                rules=blint_options.memory_safety_rules,
                min_confidence=blint_options.min_confidence,
                max_function_instructions=blint_options.memory_safety_max_function_instructions,
                max_binary_instructions=blint_options.memory_safety_max_binary_instructions,
                debug_dirs=blint_options.debug_dirs,
            )
            if report is None:
                return
            report = attach_source_positions(report, f, debug_dirs=blint_options.debug_dirs)
        except Exception as error:  # one binary's analysis must not end the unit
            LOG.warning(
                f"Memory-safety analysis failed on {f}: {type(error).__name__}: {error}"
            )
            report = analysis_error_report(f, metadata, error, blint_options.min_confidence)
            if report is None:
                return
        self.memory_safety_reports.append(report)
        for record in report.coverage:
            if not record.complete:
                reasons = ", ".join(f"{n} {r}" for r, n in record.not_assessed_counts.items() if n)
                LOG.info(
                    f"Memory-safety coverage of {os.path.basename(f)}: "
                    f"{record.functions_analysed} of {record.functions_known} functions analysed; "
                    f"not assessed: {reasons}"
                )
        if self.export_artifacts:
            try:
                write_memory_safety_report(blint_options.reports_dir, exe_name, report)
            except OSError as error:
                LOG.warning(f"Could not write the memory-safety report for {f}: {error}")

    def _process_android_app(
        self, f: str, blint_options: BlintOptions, wants_callgraph_outputs: bool
    ) -> None:
        """Analyze an android app: the dex review metadata, then every
        native library as a first-class binary (A1.2, 01/C).

        An APK with native code but no dex is analyzed, not skipped (V7):
        the app-level unit is a container whose metadata carries the
        native summary (ABI coverage, extractNativeLibs, refusals and
        unsafe zip names - rule 32), and each ``(app, abi, library)`` is
        its own ``apk-so-member`` unit below, attributed to its member
        path beside the app.
        """
        assert self.task is not None
        metadata = self._process_android_file(f)
        # A bundle has no manifest of its own; its base apk is read below.
        is_bundle = f.lower().endswith(BUNDLE_EXTENSIONS)
        manifest_attrs = None if is_bundle else read_manifest_attributes(f)
        native = scan_android_native(f, manifest_attrs)
        if metadata is None:
            if not (native["libraries"] or native["refusals"] or native["unsafe_names"]):
                # _record_skip already logs the skip with its reason.
                self._record_skip(f, "top-level", "no_dex_bytecode")
                return
            metadata = {
                "name": os.path.basename(f),
                "file_path": f,
                # No dex to review and no binary rules apply to the zip
                # container itself; the native members carry the checks.
                "exe_type": "androidapp",
            }
        metadata["android_native"] = _android_native_summary(native)
        metadata["android_app_security"] = read_app_security(f, manifest_attrs)
        # The dex <-> native static JNI join, next to the native
        # summary; absent when the app declares no natives (nothing to join).
        # The full join feeds the callgraph's JNI edges; the metadata keeps
        # the capped listing.
        jni_join = build_jni_join_summary(
            f, native, confirm_findclass=blint_options.disassemble, capped=False
        )
        if jni_join:
            metadata["android_jni"] = cap_jni_join(jni_join)
        # Members first: the app callgraph's JNI edges point at
        # the disassembled native nodes, which exist only after the members
        # parse (--disassemble); without them the join stays a fact and no
        # edge is drawn.
        member_units = self._process_apk_so_members(
            f, native, blint_options, wants_callgraph_outputs
        )
        if native["libraries"]:
            metadata["android_tls_stacks"] = summarize_tls_stacks(
                [
                    {
                        "library": unit["library"],
                        "abi": unit["abi"],
                        "stacks": library_tls_stacks(unit["metadata"]),
                    }
                    for unit in member_units
                ]
            )
        if jni_join and metadata.get("callgraph") and member_units:
            native_units = [
                {
                    "abi": unit["abi"],
                    "library": unit["library"],
                    "callgraph": unit["metadata"].get("callgraph"),
                }
                for unit in member_units
                if unit["metadata"].get("callgraph")
            ]
            if native_units:
                metadata["callgraph"] = extend_app_callgraph_with_jni(
                    metadata["callgraph"], jni_join, native_units
                )
        self._finalize_metadata(f, metadata, blint_options, wants_callgraph_outputs)
        self._mark_success("top-level")

    def _process_apk_so_members(
        self,
        f: str,
        native: dict[str, Any],
        blint_options: BlintOptions,
        wants_callgraph_outputs: bool,
    ) -> list[dict[str, Any]]:
        """Analyze each (app, abi, library) unit of a scanned app model.

        Units group every location of one library in one ABI - one result
        per triple, with the other locations as provenance (ground rule
        36). Heavy work stays behind --disassemble (the parse call gates
        it) and the --android-abi filter drops non-matching ABIs (and
        asset payloads, which never feed ABI coverage) before any unit
        is attempted. Returns the per-unit records (abi, library,
        metadata) so the app-level callgraph can draw JNI edges to the
        disassembled native side (A5.2 F2).
        """
        assert self.task is not None
        member_units: list[dict[str, Any]] = []
        android_abis = getattr(blint_options, "android_abis", None) or []
        units: dict[tuple[str, str], dict[str, Any]] = {}
        for lib in native["libraries"]:
            for loc in lib["locations"]:
                if android_abis and loc["abi"] not in android_abis:
                    continue
                entry = units.setdefault((loc["abi"], lib["name"]), {"lib": lib, "locations": []})
                entry["locations"].append(loc)
        if not units:
            return member_units
        app_base = os.path.basename(f)
        with (
            bounded_temp_dir(prefix="blint_android_so_") as temp_dir,
            LibraryReader(f) as reader,
        ):
            for (_abi, name), entry in sorted(units.items()):
                locations = entry["locations"]
                lib = entry["lib"]
                primary = locations[0]
                display = f"{app_base}!{primary['entry_name']}"
                # Export/finding name: path separators flattened so every
                # (app, abi, library) triple gets its own metadata file.
                flat_name = display.replace(os.sep, "~").replace("/", "~")
                self.progress.update(
                    self.task,
                    description=f"Processing [bold]{_rich_escape(flat_name)}[/bold] (apk-so-member)",
                )
                self._mark_attempted("apk-so-member")
                try:
                    member_path = _materialize_apk_member(temp_dir, reader, primary)
                    if member_path is None:
                        raise RuntimeError(f"could not read {primary['entry_name']} from the app")
                    member_metadata = self._parse_with_cache(
                        member_path, blint_options, "apk-so-member"
                    )
                    member_metadata["container"] = {
                        "kind": "apk" if not primary["split"] else "split",
                        "app_file": app_base,
                        "member_path": primary["entry_name"],
                        "abi": primary["abi"] or None,
                        "location_kind": primary["location_kind"],
                        "split": primary["split"] or None,
                        "role": "apk-so-member",
                        "sha256": lib["sha256"],
                        "all_locations": [
                            {
                                "split": loc["split"] or None,
                                "entry_name": loc["entry_name"],
                            }
                            for loc in locations
                        ],
                        "abi_mismatch": lib["abi_mismatch"],
                        # Manifest facts the loader rules condition on
                        # (ground rule 37): standalone .so runs have no
                        # app context and their findings say so instead.
                        "min_sdk": (native.get("manifest") or {}).get("min_sdk"),
                        "target_sdk": (native.get("manifest") or {}).get("target_sdk"),
                        "extract_native_libs": native.get("extract_native_libs") or {},
                        "compression": primary["compression"],
                        "offset_mod_4096": primary["offset_mod_4096"],
                        "offset_mod_16384": primary["offset_mod_16384"],
                    }
                    member_metadata["name"] = flat_name
                    member_metadata["file_path"] = display
                    self._finalize_metadata(
                        display, member_metadata, blint_options, wants_callgraph_outputs
                    )
                    self._mark_success("apk-so-member")
                    member_units.append(
                        {
                            "abi": primary["abi"] or "",
                            "library": name,
                            "metadata": member_metadata,
                        }
                    )
                except Exception as e:
                    self._record_failure(display, "apk-so-member", "process", e)
        return member_units

    def _process_android_file(self, f: str) -> dict[str, Any] | None:
        """Disassemble an android app's dex bytecode into review metadata.

        The Dalvik disassembler always runs for android apps (it is the only way
        to get reviewable behaviour out of them) and the merged dex callgraph is
        always embedded in the metadata, mirroring the native disassembly path.
        Returns ``None`` when no dex could be read.
        """
        assert self.task is not None
        self.progress.update(
            self.task, description=f"Disassembling [bold]{_rich_escape(os.path.basename(f))}[/bold]"
        )
        return analyze_android_app(f, build_cg=True)

    def do_review(self, exe_name: str, f: str, metadata: dict[str, Any]) -> None:
        """Performs a review of the given file."""
        assert self.task is not None
        self.progress.update(self.task, description="Checking methods against review rules")
        self.reviewer = ReviewRunner()
        self.reviewer.run_review(metadata)
        if self.reviewer.results:
            review = self.reviewer.process_review(f, exe_name)
            # Stable review ids (the review twin of finding_id) are attached
            # per binary, before the reviews join the run-wide list.
            attach_review_ids(f, metadata, review)
            self.reviews += review


def _materialize_apk_member(
    temp_dir: str, reader: LibraryReader, location: dict[str, Any]
) -> str | None:
    """Write one library's bytes to a temp file for parsing."""
    data = reader.read(location)
    if not data:
        return None
    target = Path(temp_dir) / location["entry_name"].replace("/", "~")
    target.write_bytes(data)
    return str(target)


def _android_native_summary(native: dict[str, Any]) -> dict[str, Any]:
    """Bounded app-level summary of the native model for metadata export.

    The full model lives in the scan; the exported summary keeps the
    facts a consumer acts on (coverage, the loader-enforced layout flag,
    refusals, unsafe names) plus a capped library listing - the cap is a
    listing bound only, and no rule reads it.
    """
    cap = 256
    libraries = native.get("libraries") or []
    summary: dict[str, Any] = {
        "counts": native.get("counts") or {},
        "abi_coverage": native.get("abi_coverage") or {},
        "page_size_16k": native.get("page_size_16k") or {},
        "extract_native_libs": native.get("extract_native_libs") or {},
        "refusals": native.get("refusals") or [],
        "unsafe_names": native.get("unsafe_names") or [],
        "libraries": [
            {
                "name": lib.get("name"),
                "abis": lib.get("abis"),
                "abi_mismatch": lib.get("abi_mismatch"),
                "not_elf": lib.get("not_elf"),
                "location_kinds": sorted(
                    {loc.get("location_kind") for loc in lib.get("locations") or []}
                ),
            }
            for lib in libraries[:cap]
        ],
    }
    if len(libraries) > cap:
        summary["libraries_capped"] = True
        summary["libraries_total"] = len(libraries)
    return summary


def _worker_setup_default(payload: dict[str, Any]) -> dict[str, Any]:
    """Initialize one default-mode pool worker.

    Runs once per worker, before any unit. Under the spawn start method
    (macOS, Windows) the worker re-imported every module, so the module-
    global rule state is empty here and must be built; ``initialize_rules``
    clears and refills it, and is idempotent, so under fork (Linux), where
    the initialized globals were simply inherited, re-running it is a no-op
    in effect. The worker also opens its own parse-cache connection: SQLite
    connections cannot be shared across processes.
    """
    blint_options: BlintOptions = payload["blint_options"]
    initialize_rules(blint_options)
    cache = ParseCache() if payload["cache_enabled"] else None
    # One catalog index per worker: parsing the tree three times for three
    # workers would triple the index cost, so each worker builds exactly
    # once in its setup hook (the parent's copy is never shared; workers are
    # spawn-started on macOS and Windows).
    catalog_index = _load_catalog_index(blint_options)
    return {
        "blint_options": blint_options,
        "cache": cache,
        "options_digest": payload["options_digest"],
        "catalog_index": catalog_index,
    }


def _worker_teardown_default(state: dict[str, Any]) -> None:
    """Close the worker's parse-cache connection on every exit path."""
    cache: ParseCache | None = state.get("cache")
    if cache is not None:
        cache.close()


def analyze_unit_default(file_path: str, state: dict[str, Any]) -> dict[str, Any]:
    """Analyze one top-level file inside a pool worker.

    This is the parallel twin of the sequential ``start()`` loop body: mark
    the unit attempted, run ``_process_files``, and turn any exception into
    a recorded failure exactly as the sequential path does. Everything the
    unit produces — findings, reviews, fuzzables, callgraphs, coverage
    events, buffered log records — travels back in one picklable envelope
    that the parent merges at the unit's submission index.
    """
    runner = AnalysisRunner()
    runner.task = runner.progress.add_task("unit", total=1, start=False)
    runner.parse_cache = state.get("cache")
    runner._parse_options_digest = state.get("options_digest")
    runner._catalog_index = state.get("catalog_index")
    runner._mark_attempted("top-level")
    try:
        runner._process_files(file_path, state["blint_options"])
    except Exception as e:
        runner._record_failure(file_path, "top-level", "process", e)
    return {
        "findings": runner.findings,
        "reviews": runner.reviews,
        "fuzzables": runner.fuzzables,
        "callgraphs": runner.callgraphs,
        "memory_safety": runner.memory_safety_reports,
        "artifacts": runner.artifacts,
        "events": runner.events,
        "logs": take_worker_logs(),
    }

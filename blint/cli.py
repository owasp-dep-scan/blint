#!/usr/bin/env python3
from __future__ import annotations

import argparse
import multiprocessing
import os
import re
import sys

from blint.config import (
    BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS,
    BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS,
    BLINTDB_HOME,
    BLINTDB_IMAGE_URL,
    BLINTDB_LOC,
    BlintOptions,
)
from blint.lib.memsafe.registry import select_rules, validate_limit
from blint.lib.parallel import resolve_jobs
from blint.lib.runners import run_default_mode, run_sbom_mode
from blint.lib.utils import blintdb_setup
from blint.logger import LOG

BLINT_LOGO = """
██████╗ ██╗     ██╗███╗   ██╗████████╗
██╔══██╗██║     ██║████╗  ██║╚══██╔══╝
██████╔╝██║     ██║██╔██╗ ██║   ██║
██╔══██╗██║     ██║██║╚██╗██║   ██║
██████╔╝███████╗██║██║ ╚████║   ██║
╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝
"""


def _callgraph_algorithms() -> list[str]:
    """Return the registered callgraph match algorithm names."""
    from blint.lib.callgraph.algorithms import available_algorithms

    return available_algorithms()


def _callgraph_default_algorithm() -> str:
    """Return the default callgraph match algorithm name."""
    from blint.lib.callgraph.algorithms import DEFAULT_ALGORITHM

    return DEFAULT_ALGORITHM


def glibc_baseline_version(value: str) -> str:
    """argparse type for --glibc-baseline: a dotted numeric version."""
    if not re.fullmatch(r"\d+(\.\d+)*", (value or "").strip()):
        raise argparse.ArgumentTypeError(
            f"--glibc-baseline expects a dotted version like 2.28, not {value!r}"
        )
    return value.strip()


def _instruction_limit(value: str) -> int:
    """An argparse type for a work limit: a whole number of 0 or more."""
    try:
        return validate_limit(int(value), "the limit")
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"expected a whole number of 0 or more (0 switches the limit off), got {value!r}"
        ) from None


def build_args() -> argparse.Namespace:
    """
    Constructs command line arguments for the blint tool
    """
    parser = build_parser()
    return parser.parse_args()


def _add_subcommand_no_error(subparser: argparse.ArgumentParser) -> None:
    """Accept --no-error after the sub-command too (`blint sbom --no-error`).

    SUPPRESS keeps the sub-command from resetting a top-level --no-error:
    argparse lets a sub-parser's defaults overwrite the parent's values.
    """
    subparser.add_argument(
        "--no-error",
        action="store_true",
        default=argparse.SUPPRESS,
        dest="noerror",
        help="Continue on error to prevent build from breaking.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blint",
        description="Binary linter and SBOM generator.",
    )
    parser.set_defaults(
        deep_mode=False,
        sbom_output="",
        stdout_mode=False,
        exports_prefix=[],
        src_dir_boms=[],
        sbom_mode=False,
        db_mode=False,
        callgraph_match_mode=False,
        quiet_mode=False,
        wasm_sbom=False,
    )
    parser.add_argument(
        "-i",
        "--src",
        dest="src_dir_image",
        action="extend",
        default=[],
        nargs="+",
        help="Source directories, binary files or an exported container image "
        "filesystem (a directory). Defaults to current directory.",
    )
    parser.add_argument(
        "-o",
        "--reports",
        dest="reports_dir",
        default=os.path.join(os.getcwd(), "reports"),
        help="Reports directory. Defaults to reports.",
    )
    parser.add_argument(
        "--no-error",
        action="store_true",
        default=False,
        dest="noerror",
        help="Continue on error to prevent build from breaking.",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        default=False,
        dest="no_banner",
        help="Do not display banner.",
    )
    parser.add_argument(
        "--no-reviews",
        action="store_true",
        default=False,
        dest="no_reviews",
        help="Do not perform method reviews.",
    )
    parser.add_argument(
        "--no-wasm-strings",
        action="store_false",
        default=True,
        dest="wasm_strings",
        help="Do not extract strings from wasm files. Shrinks the wasm report "
        "and disables the string-based wasm findings (e.g. WASM-STR-007).",
    )
    parser.add_argument(
        "--no-wasm-call-graph",
        action="store_false",
        default=True,
        dest="wasm_call_graph",
        help="Do not build the wasm_tools call graph for wasm files. Shrinks "
        "the wasm report and disables wasm callgraph exports.",
    )
    parser.add_argument(
        "--suggest-fuzzable",
        action="store_true",
        default=False,
        dest="suggest_fuzzable",
        help="Suggest functions and symbols for fuzzing based on a dictionary.",
    )
    parser.add_argument(
        "--use-blintdb",
        action="store_true",
        default=os.path.exists(BLINTDB_LOC),
        dest="use_blintdb",
        help=f"Use blintdb v4 for symbol resolution where supported. Defaults to true if the file exists at {BLINTDB_LOC}. Use environment variables: BLINTDB_IMAGE_URL, BLINTDB_HOME, and BLINTDB_REFRESH for customization.",
    )
    parser.add_argument(
        "--disassemble",
        action="store_true",
        default=False,
        dest="disassemble",
        help="Disassemble functions and store the instructions in the metadata. Requires blint extended group to be installed.",
    )
    parser.add_argument(
        "--memory-safety",
        action="store_true",
        default=False,
        dest="memory_safety",
        help="Run the memory-safety rules over the disassembled functions (turns on "
        "--disassemble) and write <name>-memory-safety.json: the findings, each with a "
        "trace, and a coverage record that lists every function and binary that could "
        "not be assessed, with the reason.",
    )
    parser.add_argument(
        "--memory-safety-rules",
        dest="memory_safety_rules",
        default="default",
        metavar="RULES",
        help="Memory-safety rules to run: 'default' (the rules that are on by default), "
        "'all', or a comma-separated list of rule ids such as BLINT-MS-COPY-001. 'default' "
        "and 'all' can be combined with ids. An unknown id is an error. Effective with "
        "--memory-safety.",
    )
    parser.add_argument(
        "--min-confidence",
        choices=["high", "medium", "low"],
        default="medium",
        dest="min_confidence",
        help="Lowest confidence a memory-safety finding needs to be reported. Defaults to "
        "medium. Effective with --memory-safety.",
    )
    parser.add_argument(
        "--memory-safety-max-function-instructions",
        type=_instruction_limit,
        default=BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS,
        dest="memory_safety_max_function_instructions",
        metavar="N",
        help="Most instructions of work spent on one function; a function over it is listed "
        "as not assessed (budget-exhausted). 0 switches the limit off. Defaults to "
        f"{BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS}, or the "
        "BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS environment variable.",
    )
    parser.add_argument(
        "--memory-safety-max-binary-instructions",
        type=_instruction_limit,
        default=BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS,
        dest="memory_safety_max_binary_instructions",
        metavar="N",
        help="Most instructions of work spent on one binary; the function that would pass "
        "the limit and every function after it, in address order, are listed as not assessed "
        "(budget-exhausted). 0 switches the limit off. Defaults "
        f"to {BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS}, or the "
        "BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS environment variable.",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        default=False,
        dest="sarif",
        help="Also write blint.sarif, a SARIF 2.1.0 file with the findings and reviews of "
        "every binary and, with --memory-safety, the memory-safety findings, their traces "
        "and the coverage record.",
    )
    parser.add_argument(
        "--debug-info",
        action="store_true",
        default=False,
        dest="debug_info",
        help="Read the DWARF compile units (language and producer) into the "
        "metadata. Implied by --disassemble. Directories that hold separate "
        "debug files are given with --debug-dir or BLINT_DEBUG_DIR.",
    )
    parser.add_argument(
        "--debug-dir",
        dest="debug_dirs",
        action="append",
        metavar="DIR",
        help="Directory searched for separate debug files "
        "(.gnu_debuglink and .build-id), after the binary's own directory. "
        "Repeatable; BLINT_DEBUG_DIR contributes more entries, "
        "os.pathsep-separated.",
    )
    parser.add_argument(
        "--export-callgraph-mermaid",
        action="store_true",
        default=False,
        dest="render_mermaid_callgraph",
        help="Export callgraph as Mermaid (.mmd) files and embed diagrams into blint-output.html. Effective when --disassemble is enabled.",
    )
    parser.add_argument(
        "--export-callgraph-graphml",
        action="store_true",
        default=False,
        dest="export_callgraph_graphml",
        help="Export callgraph as GraphML for external graph analysis tools. Effective when --disassemble is enabled.",
    )
    parser.add_argument(
        "--export-callgraph-gexf",
        action="store_true",
        default=False,
        dest="export_callgraph_gexf",
        help="Export callgraph as GEXF for Gephi and other graph tooling. Effective when --disassemble is enabled.",
    )
    parser.add_argument(
        "--callgraph-min-confidence",
        choices=["low", "medium", "high"],
        default="low",
        dest="callgraph_min_confidence",
        help="Filter exported callgraph edges/external links by confidence. Defaults to low (no filtering).",
    )
    parser.add_argument(
        "--custom-rules-dir",
        dest="custom_rules_dir",
        type=str,
        help="Path to a directory containing custom YAML rule files (.yml or .yaml). These will be loaded in addition to default rules.",
    )
    parser.add_argument(
        "--catalog-dir",
        dest="catalog_dir",
        type=str,
        default=None,
        help="Path to a directory of .cat catalog files (a copied CatRoot "
        "tree) used to resolve catalog-signed PEs that carry no embedded "
        "signature. Off by default: without it code_signature.scope stays "
        "'none' with catalog_lookup 'not_performed' and no unsigned claim "
        "is made.",
    )
    parser.add_argument(
        "--exclude",
        dest="exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Skip directories and files matching this glob while looking for "
        "binaries. Anchored at each scanned directory, as in cdxgen: `test/**` "
        "skips the top-level test directory only, `**/test/**` skips test "
        "directories at any depth. Matched against forward-slash paths on "
        "every OS. Repeatable.",
    )
    parser.add_argument(
        "--sdk-path",
        dest="sdk_path",
        default=None,
        help="Path to an Apple SDK root whose .tbd stubs are used to attribute "
        "and confirm Mach-O imports (for example the path printed by "
        "`xcrun --show-sdk-path`). Off by default; the path must contain "
        ".tbd files or the run aborts.",
    )
    parser.add_argument(
        "--cache",
        action="store_true",
        default=False,
        dest="use_cache",
        help="Use the content-addressed parse metadata cache: reuse the parse "
        "result for a binary already analyzed with the same bytes, blint "
        "version and options. Off by default; see `blint cache stats`.",
    )
    parser.add_argument(
        "--jobs",
        dest="jobs",
        default="1",
        help="Analyze up to N binaries in parallel worker processes. Accepts "
        "a positive integer, 0 or 'auto' for the CPU count. Defaults to 1 "
        "(sequential, unchanged behavior).",
    )
    parser.add_argument(
        "--android-abi",
        "--android_abi",
        dest="android_abis",
        action="append",
        choices=["arm64-v8a", "armeabi-v7a", "x86_64", "x86", "riscv64"],
        metavar="ABI",
        help="Limit Android native-library analysis to the given ABI(s); "
        "default analyses every ABI the app ships. Repeatable.",
    )
    parser.add_argument(
        "--glibc-baseline",
        dest="glibc_baseline",
        type=glibc_baseline_version,
        default=None,
        metavar="VERSION",
        help="Oldest glibc your deployment target ships (for example 2.28 for "
        "RHEL 8). CHECK_ABI_FLOOR compares each binary's GLIBC symbol-version "
        "floor against it; a floor above a baseline set here is a medium "
        "finding, above the built-in default it is info. Equivalent to the "
        "BLINT_GLIBC_BASELINE environment variable; the option wins when both "
        "are given.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        dest="quiet_mode",
        help="Disable logging and progress bars.",
    )
    # sbom commmand
    subparsers = parser.add_subparsers(
        title="sub-commands",
        description="Additional sub-commands",
        dest="subcommand_name",
    )
    sbom_parser = subparsers.add_parser(
        "sbom", help="Command to generate SBOM for supported binaries."
    )
    sbom_parser.set_defaults(sbom_mode=True)
    _add_subcommand_no_error(sbom_parser)
    sbom_parser.add_argument(
        "-i",
        "--src",
        dest="src_dir_image",
        action="extend",
        default=[],
        nargs="+",
        help="Source directories, binary files or an exported container image filesystem "
        "(a directory). Defaults to current directory.",
    )
    sbom_parser.add_argument(
        "-o",
        "--output-file",
        dest="sbom_output",
        help="SBOM output file. Defaults to sbom-binary-postbuild.cdx.json in current directory.",
    )
    sbom_parser.add_argument(
        "--sbom-spec-version",
        choices=["1.6", "1.7"],
        default="1.7",
        dest="sbom_spec_version",
        help="CycloneDX specification version to declare in the SBOM "
        "(default 1.7). blint populates no 1.7-only field, so a 1.6 "
        "document is the exact 1.6 shape.",
    )
    sbom_parser.add_argument(
        "--deep",
        action="store_true",
        default=False,
        dest="deep_mode",
        help="Enable deep mode to collect more used symbols and modules "
        "aggressively. Slow operation. Enables disassembly automatically "
        "(function-hash lookup with --use-blintdb, dex callgraph export for android apps).",
    )
    sbom_parser.add_argument(
        "--stdout",
        action="store_true",
        default=False,
        dest="stdout_mode",
        help="Print the SBOM to stdout instead of a file.",
    )
    sbom_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        dest="quiet_mode",
        help="Disable logging and progress bars.",
    )
    sbom_parser.add_argument(
        "--exports-prefix",
        default=[],
        action="extend",
        nargs="+",
        dest="exports_prefix",
        help="prefixes for the exports to be included in the SBOM.",
    )
    sbom_parser.add_argument(
        "--bom-src",
        dest="src_dir_boms",
        action="extend",
        nargs="+",
        help="Directories containing pre-build and build BOMs. Use to improve the precision.",
    )
    sbom_parser.add_argument(
        "--use-blintdb",
        action="store_true",
        default=os.path.exists(BLINTDB_LOC),
        dest="use_blintdb",
        help=f"Use blintdb v4 for symbol and disassembly-hash resolution. Defaults to true if the file exists at {BLINTDB_LOC}. Use environment variables: BLINTDB_IMAGE_URL, BLINTDB_HOME, and BLINTDB_REFRESH for customization.",
    )
    sbom_parser.add_argument(
        "--wasm-sbom",
        action="store_true",
        default=False,
        dest="wasm_sbom",
        help="Emit SBOM components from WebAssembly Component Model binaries "
        "using their imported WIT interface packages (e.g. wasi:cli@0.2.0) as "
        "exact evidence. Core modules without component-model evidence are skipped.",
    )
    sbom_parser.add_argument(
        "--jobs",
        dest="jobs",
        default="1",
        help="Parse up to N binaries in parallel worker processes. Accepts a "
        "positive integer, 0 or 'auto' for the CPU count. Defaults to 1 "
        "(sequential, unchanged behavior).",
    )
    sbom_parser.add_argument(
        "--exclude",
        dest="exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Skip directories and files matching this glob while looking for "
        "binaries. Anchored at each scanned directory, as in cdxgen: `test/**` "
        "skips the top-level test directory only, `**/test/**` skips test "
        "directories at any depth. Matched against forward-slash paths on "
        "every OS. Repeatable.",
    )
    sbom_parser.add_argument(
        "--sdk-path",
        dest="sdk_path",
        default=None,
        help="Path to an Apple SDK root whose .tbd stubs are used to attribute "
        "and confirm Mach-O dependency edges. Off by default; the path must "
        "contain .tbd files or the run aborts.",
    )
    callgraph_match_parser = subparsers.add_parser(
        "callgraph-match",
        help="Match a source callgraph against a binary callgraph.",
    )
    callgraph_match_parser.set_defaults(callgraph_match_mode=True)
    callgraph_match_parser.add_argument(
        "--source",
        dest="source_callgraph",
        help="Path to a source-analysis callgraph JSON file. Alternatively use "
        "--source-dir to analyze a source tree directly.",
    )
    callgraph_match_parser.add_argument(
        "--source-dir",
        dest="source_dir",
        help="Path to a source tree to analyze (instead of --source). For Rust "
        "this runs rusi for you; set --rusi-cmd or the RUSI_CMD environment "
        "variable.",
    )
    callgraph_match_parser.add_argument(
        "-l",
        "--language",
        dest="match_language",
        default="rust",
        help="Source language for --source-dir analysis. Defaults to rust. rusi "
        "is invoked only when the language is rust.",
    )
    callgraph_match_parser.add_argument(
        "--rusi-cmd",
        dest="match_rusi_cmd",
        default=None,
        help="Base command used to invoke rusi when --source-dir is a Rust "
        "project, for example 'cargo run -p rusi-cli --' or a path to a rusi "
        "binary. Falls back to the RUSI_CMD environment variable.",
    )
    callgraph_match_parser.add_argument(
        "--profile",
        choices=["precision", "balanced", "recall"],
        default="balanced",
        dest="match_profile",
        help="Confidence preset that sets the matching knobs. precision favors "
        "high-confidence matches, recall enables structural fingerprinting, "
        "balanced is the default. Individual --min-votes/--margin/--khop/--fp-* "
        "flags override the preset.",
    )
    callgraph_match_parser.add_argument(
        "--binary",
        dest="match_binary",
        help="Path to a binary to parse with disassembly. Used when "
        "--binary-metadata is not supplied.",
    )
    callgraph_match_parser.add_argument(
        "--binary-metadata",
        dest="match_binary_metadata",
        help="Path to a pre-generated blint *-metadata.json file.",
    )
    callgraph_match_parser.add_argument(
        "-o",
        "--output",
        dest="match_output",
        help="Write the full JSON match report to this path.",
    )
    callgraph_match_parser.add_argument(
        "--min-confidence",
        choices=["low", "medium", "high"],
        default="low",
        dest="match_min_confidence",
        help="Minimum confidence for matches listed in the report. Defaults to low.",
    )
    callgraph_match_parser.add_argument(
        "--algorithm",
        choices=_callgraph_algorithms(),
        default=_callgraph_default_algorithm(),
        dest="match_algorithm",
        help=f"Matching algorithm to use. Defaults to {_callgraph_default_algorithm()}.",
    )
    callgraph_match_parser.add_argument(
        "--no-propagation",
        action="store_true",
        default=False,
        dest="match_no_propagation",
        help="Disable structural propagation and report only name-based anchors.",
    )
    callgraph_match_parser.add_argument(
        "--with-fingerprint",
        action="store_true",
        default=False,
        dest="match_with_fingerprint",
        help="Enable experimental Layer 2 structural fingerprint matching. Best "
        "suited to densely resolved callgraphs; may reduce precision on sparse ones.",
    )
    callgraph_match_parser.add_argument(
        "--min-votes",
        type=int,
        default=None,
        dest="match_min_votes",
        help="Layer 1: minimum agreeing matched neighbors to accept a propagated "
        "match. Overrides the --profile preset.",
    )
    callgraph_match_parser.add_argument(
        "--margin",
        type=int,
        default=None,
        dest="match_margin",
        help="Layer 1: minimum vote lead over the runner-up. Overrides the preset.",
    )
    callgraph_match_parser.add_argument(
        "--max-iterations",
        type=int,
        default=None,
        dest="match_max_iterations",
        help="Maximum propagation/fingerprint rounds. Overrides the preset.",
    )
    callgraph_match_parser.add_argument(
        "--khop",
        type=int,
        default=None,
        dest="match_khop",
        help="Layer 2: hop radius for fingerprint context. Overrides the preset.",
    )
    callgraph_match_parser.add_argument(
        "--fp-min-shared",
        type=int,
        default=None,
        dest="match_fp_min_shared",
        help="Layer 2: minimum shared anchored neighbor names. Overrides the preset.",
    )
    callgraph_match_parser.add_argument(
        "--fp-min-score",
        type=float,
        default=None,
        dest="match_fp_min_score",
        help="Layer 2: minimum combined Jaccard score to accept. Overrides the preset.",
    )
    callgraph_match_parser.add_argument(
        "--fp-margin",
        type=float,
        default=None,
        dest="match_fp_margin",
        help="Layer 2: minimum Jaccard lead over the runner-up. Overrides the preset.",
    )
    callgraph_match_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        dest="quiet_mode",
        help="Disable logging and progress bars.",
    )
    canonicalize_parser = subparsers.add_parser(
        "canonicalize",
        help="Show the canonical form of one or more function names.",
    )
    canonicalize_parser.set_defaults(canonicalize_mode=True)
    canonicalize_parser.add_argument(
        "names",
        nargs="+",
        help="Function names or raw mangled symbols to canonicalize.",
    )
    canonicalize_parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        dest="canonicalize_json",
        help="Emit the result as JSON instead of a table.",
    )
    capabilities_parser = subparsers.add_parser(
        "capabilities",
        help="Emit the catalog of checks and reviews blint analyzes with.",
    )
    capabilities_parser.set_defaults(capabilities_mode=True)
    capabilities_parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        dest="capabilities_json",
        help="Emit the catalog as JSON (machine readable; for agents and tooling).",
    )
    diff_parser = subparsers.add_parser(
        "diff",
        help="Compare two versions of a binary (binaries or *-metadata.json files).",
    )
    diff_parser.set_defaults(diff_mode=True)
    diff_parser.add_argument(
        "old_input",
        help="Old version: a binary or a blint *-metadata.json export.",
    )
    diff_parser.add_argument(
        "new_input",
        help="New version: a binary or a blint *-metadata.json export.",
    )
    diff_parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        dest="diff_json",
        help="Emit the diff report as JSON (machine readable; for agents and tooling).",
    )
    diff_parser.add_argument(
        "--disassemble",
        action="store_true",
        default=False,
        dest="diff_disassemble",
        help="Disassemble binary inputs so the function-level delta (added/"
        "removed/changed by content hash) can be computed. Metadata-JSON "
        "inputs carry disassembly only if they were generated with --disassemble.",
    )
    diff_parser.add_argument(
        "--no-reviews",
        action="store_true",
        default=False,
        dest="diff_no_reviews",
        help="Skip the capability-review delta.",
    )
    diff_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        dest="quiet_mode",
        help="Disable logging and progress bars.",
    )
    db_parser = subparsers.add_parser("db", help="Command to manage the pre-compiled database.")
    db_parser.set_defaults(db_mode=True)
    _add_subcommand_no_error(db_parser)
    db_parser.add_argument(
        "--download",
        action="store_true",
        default=True,
        dest="download_mode",
        help=f"Download the pre-compiled database to the {BLINTDB_HOME} directory. Use the environment variable `BLINTDB_HOME` to override.",
    )
    db_parser.add_argument(
        "--image-url",
        dest="image_url",
        choices=[
            "ghcr.io/appthreat/blintdb-vcpkg:v4",
            "ghcr.io/appthreat/blintdb-vcpkg-arm64:v4",
            "ghcr.io/appthreat/blintdb-vcpkg-darwin-arm64:v4",
            "ghcr.io/appthreat/blintdb-vcpkg-musl:v4",
            "ghcr.io/appthreat/blintdb-vcpkg-musl-arm64:v4",
            "ghcr.io/appthreat/blintdb-meson:v4",
            "ghcr.io/appthreat/blintdb-meson-arm64:v4",
            "ghcr.io/appthreat/blintdb-meson-darwin-arm64:v4",
            "ghcr.io/appthreat/blintdb-meson-musl:v4",
            "ghcr.io/appthreat/blintdb-meson-musl-arm64:v4",
            "ghcr.io/appthreat/blintdb-conan-linux-amd64:v4",
            "ghcr.io/appthreat/blintdb-conan-darwin-arm64:v4",
            "ghcr.io/appthreat/blintdb-conan-linux-arm64:v4",
            "ghcr.io/appthreat/blintdb-homebrew-darwin-arm64:v4",
        ],
        default=BLINTDB_IMAGE_URL,
        help=f"Blintdb image url. Defaults to {BLINTDB_IMAGE_URL}. The environment variable `BLINTDB_IMAGE_URL` is an alternative way to set this value.",
    )
    cache_parser = subparsers.add_parser(
        "cache",
        help="Manage the content-addressed parse metadata cache.",
    )
    cache_parser.set_defaults(cache_mode=True)
    cache_subparsers = cache_parser.add_subparsers(
        title="cache-actions",
        description="Cache management actions",
        dest="cache_action",
    )
    cache_subparsers.add_parser("clear", help="Delete all cached parse metadata.")
    cache_stats_parser = cache_subparsers.add_parser(
        "stats", help="Show cache location, entry count and actual size on disk."
    )
    cache_stats_parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        dest="cache_stats_json",
        help="Emit the stats as JSON instead of a table.",
    )
    return parser


def parse_input(src: str | list[str]) -> list[str]:
    """Parses the input source.

    This function takes the input source as a list and parses it to extract the
    path. It returns the parsed path as a list.

    Args:
        src: A list containing the input source.

    Returns:
        list: A list containing the parsed path.
    """
    if isinstance(src, list):
        path = src[0]
        result = path.split("\n")
        result = [res for res in result if os.path.exists(res)]
        return result
    return [src]


def handle_args(args: argparse.Namespace | None = None) -> BlintOptions:
    """Handles the command-line arguments.

    This function parses the command-line arguments and returns a BlintOptions object

    Args:
        args: Optional pre-parsed argument namespace. Parsed fresh when omitted.

    Returns:
        BlintOptions: A class containing the parsed command-line arguments
    """
    if args is None:
        args = build_args()
    if not args.no_banner and args.subcommand_name != "sbom":
        try:
            print(BLINT_LOGO)
        except UnicodeEncodeError:
            # A legacy Windows codepage console (cp1252, IBM437) cannot
            # encode the block-art logo, and the tool crashed here at
            # startup before scanning anything (found by the #80 stress
            # run against a real System32). The scan must always run; fall
            # back to a plain spelling of the name.
            print("OWASP blint", end="\n\n")
    if not args.src_dir_image:
        args.src_dir_image = [os.getcwd()]
    try:
        jobs = resolve_jobs(getattr(args, "jobs", 1))
    except ValueError as exc:
        LOG.error(str(exc))
        raise SystemExit(2) from exc
    # --glibc-baseline is the CLI spelling of BLINT_GLIBC_BASELINE: the check
    # resolves one variable, and the option wins when both are given. Set
    # here so worker processes (see --jobs) inherit it too.
    if getattr(args, "glibc_baseline", None):
        os.environ["BLINT_GLIBC_BASELINE"] = args.glibc_baseline
    # A rule id that is not registered is an error before any file is read.
    try:
        select_rules(getattr(args, "memory_safety_rules", "default"))
    except ValueError as exc:
        LOG.error(str(exc))
        raise SystemExit(2) from exc
    blint_options = BlintOptions(
        deep_mode=args.deep_mode,
        exports_prefix=args.exports_prefix,
        fuzzy=args.suggest_fuzzable,
        no_error=args.noerror,
        no_reviews=args.no_reviews,
        reports_dir=args.reports_dir,
        sbom_mode=args.sbom_mode,
        quiet_mode=args.quiet_mode,
        db_mode=args.db_mode,
        image_url=args.image_url if args.db_mode else None,
        sbom_output=args.sbom_output,
        sbom_spec_version=getattr(args, "sbom_spec_version", "1.7"),
        src_dir_boms=args.src_dir_boms,
        src_dir_image=args.src_dir_image,
        stdout_mode=args.stdout_mode,
        use_blintdb=args.use_blintdb,
        wasm_sbom=args.wasm_sbom,
        wasm_strings=args.wasm_strings,
        wasm_call_graph=args.wasm_call_graph,
        disassemble=args.disassemble,
        memory_safety=getattr(args, "memory_safety", False),
        memory_safety_rules=getattr(args, "memory_safety_rules", "default"),
        min_confidence=getattr(args, "min_confidence", "medium"),
        memory_safety_max_function_instructions=getattr(
            args,
            "memory_safety_max_function_instructions",
            BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS,
        ),
        memory_safety_max_binary_instructions=getattr(
            args,
            "memory_safety_max_binary_instructions",
            BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS,
        ),
        sarif=getattr(args, "sarif", False),
        debug_info=args.debug_info,
        debug_dirs=(getattr(args, "debug_dirs", None) or [])
        + [p for p in os.getenv("BLINT_DEBUG_DIR", "").split(os.pathsep) if p],
        android_abis=getattr(args, "android_abis", None) or [],
        render_mermaid_callgraph=args.render_mermaid_callgraph,
        export_callgraph_graphml=args.export_callgraph_graphml,
        export_callgraph_gexf=args.export_callgraph_gexf,
        callgraph_min_confidence=args.callgraph_min_confidence,
        custom_rules_dir=args.custom_rules_dir,
        use_cache=args.use_cache,
        jobs=jobs,
        sdk_path=getattr(args, "sdk_path", None),
        exclude=list(getattr(args, "exclude", None) or []),
        catalog_dir=getattr(args, "catalog_dir", None),
    )
    return blint_options


def run_cache_command(args: argparse.Namespace) -> None:
    """Run the `blint cache` subcommand: clear or stats."""
    import json as _json

    from blint.lib.cache import ParseCache

    cache = ParseCache()
    action = getattr(args, "cache_action", None)
    if action == "clear":
        freed = cache.clear()
        if freed:
            print(f"Deleted parse cache at {cache.db_path} ({freed / 1e6:.1f} MB freed)")
        else:
            print(f"No parse cache found at {cache.db_path}")
    elif action == "stats":
        stats = cache.stats()
        if args.cache_stats_json:
            print(_json.dumps(stats, indent=2))
        else:
            from rich.box import ROUNDED
            from rich.table import Table

            from blint.logger import console

            table = Table(box=ROUNDED, title="Parse cache", show_header=False)
            table.add_column("Property", style="cyan", no_wrap=True)
            table.add_column("Value")
            table.add_row("Location", str(stats["db_path"]))
            table.add_row("Entries", str(stats["entries"]))
            table.add_row("Original size", f"{stats['logical_bytes'] / 1e6:.1f} MB")
            table.add_row("Compressed size", f"{stats['compressed_bytes'] / 1e6:.1f} MB")
            table.add_row("Size on disk", f"{stats['db_file_bytes'] / 1e6:.1f} MB")
            table.add_row("Lifetime hits", str(stats["total_hits"]))
            table.add_row("Size bound", f"{stats['max_bytes'] / (1 << 30):.1f} GiB")
            for version, version_stats in (stats.get("by_blint_version") or {}).items():
                table.add_row(
                    f"blint {version}",
                    f"{version_stats['entries']} entries, "
                    f"{version_stats['compressed_bytes'] / 1e6:.1f} MB",
                )
            console.print(table)
    else:
        print("Usage: blint cache [clear|stats]")
    cache.close()


def run_callgraph_match_command(args: argparse.Namespace) -> None:
    """Run the callgraph-match subcommand from parsed CLI arguments."""
    from blint.lib.callgraph.command import run_callgraph_match
    from blint.lib.callgraph.match import options_for_profile

    if args.quiet_mode:
        LOG.disabled = True
    # Build options from the profile preset, letting any explicitly-set flag
    # override the preset. Unset numeric flags arrive as None and are ignored.
    options = options_for_profile(
        args.match_profile,
        enable_propagation=False if args.match_no_propagation else None,
        enable_fingerprint=True if args.match_with_fingerprint else None,
        min_votes=args.match_min_votes,
        margin=args.match_margin,
        max_iterations=args.match_max_iterations,
        khop=args.match_khop,
        fp_min_shared=args.match_fp_min_shared,
        fp_min_score=args.match_fp_min_score,
        fp_margin=args.match_fp_margin,
    )
    try:
        run_callgraph_match(
            source_callgraph=args.source_callgraph,
            binary=args.match_binary,
            binary_metadata=args.match_binary_metadata,
            output=args.match_output,
            min_confidence=args.match_min_confidence,
            options=options,
            algorithm=args.match_algorithm,
            quiet=args.quiet_mode,
            source_dir=args.source_dir,
            language=args.match_language,
            rusi_command=args.match_rusi_cmd,
        )
    except (ValueError, FileNotFoundError, RuntimeError) as exc:
        LOG.error("callgraph-match failed: %s", exc)
        raise SystemExit(2) from exc


def run_canonicalize_command(args: argparse.Namespace) -> None:
    """Run the canonicalize subcommand: show canonical forms of names."""
    import json as _json

    from blint.lib.callgraph.canon import canonicalize

    results: list[dict[str, str | bool]] = []
    for name in args.names:
        canon = canonicalize(name)
        results.append(
            {
                "input": name,
                "canonical": canon.value,
                "kind": canon.kind.value,
                "is_generic": canon.is_generic,
            }
        )
    if args.canonicalize_json:
        print(_json.dumps(results, indent=2))
        return
    from rich.box import ROUNDED
    from rich.table import Table

    from blint.logger import console

    table = Table(box=ROUNDED, title="Canonical names")
    table.add_column("Input")
    table.add_column("Canonical", style="cyan")
    table.add_column("Kind", no_wrap=True)
    table.add_column("Generic", no_wrap=True)
    for row in results:
        table.add_row(
            str(row["input"]),
            str(row["canonical"] or "(empty)"),
            str(row["kind"]),
            "yes" if row["is_generic"] else "no",
        )
    console.print(table)


def run_capabilities_command(args: argparse.Namespace) -> None:
    """Run the `blint capabilities` subcommand: print the rule catalog."""
    import json as _json

    from blint.lib.capabilities import build_capability_index, render_capabilities_table

    index = build_capability_index()
    if args.capabilities_json:
        print(_json.dumps(index, indent=2))
    else:
        render_capabilities_table(index)


def run_diff_command(args: argparse.Namespace) -> None:
    """Run the `blint diff` subcommand: compare two versions of one binary."""
    import json as _json

    from blint.lib.diff import DiffError, diff_binary_metadata, render_diff_table

    if args.quiet_mode:
        LOG.disabled = True
    try:
        report = diff_binary_metadata(
            args.old_input,
            args.new_input,
            disassemble=args.diff_disassemble,
            no_reviews=args.diff_no_reviews,
        )
    except DiffError as exc:
        # Straight to stderr, not through LOG: -q silences the logger, and a
        # non-zero exit with no reason is the least useful thing CI can get.
        print(f"blint diff failed: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if args.diff_json:
        print(_json.dumps(report, indent=2, sort_keys=True))
    else:
        render_diff_table(report)


def main() -> None:
    """Main function of the blint tool"""
    # A frozen (PyInstaller) build re-executes this entry in every spawned
    # pool worker; freeze_support reroutes those children into the worker
    # loop before argument parsing or any heavy import runs.
    multiprocessing.freeze_support()
    args = build_args()
    if args.subcommand_name == "callgraph-match":
        run_callgraph_match_command(args)
        return
    if args.subcommand_name == "canonicalize":
        run_canonicalize_command(args)
        return
    if args.subcommand_name == "capabilities":
        run_capabilities_command(args)
        return
    if args.subcommand_name == "diff":
        run_diff_command(args)
        return
    if args.subcommand_name == "cache":
        run_cache_command(args)
        return
    blint_options = handle_args(args)
    if blint_options.quiet_mode:
        LOG.disabled = True
    blintdb_ready = blintdb_setup(blint_options)

    # SBOM command
    if blint_options.sbom_mode:
        run_sbom_mode(blint_options)
    elif blint_options.db_mode:
        # `blint db --download` exists to produce a verified database; a pull
        # that did not is a failed command, not a quiet no-op.
        if not blintdb_ready and not blint_options.no_error:
            sys.exit(1)
        return
    # Default case
    else:
        run_default_mode(blint_options)


if __name__ == "__main__":
    main()

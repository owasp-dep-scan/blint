# blint Python API reference

blint ships a stable Python API in `blint.api`: the same engine the CLI
runs, returning typed results instead of writing report files. Consumers
that want SBOMs, diffs, findings or reviews programmatically should use
these functions and nothing else.

## Semantic versioning scope

Everything in `blint.api.__all__` is covered by semantic versioning:
signatures, result-type fields and exception hierarchies change only in
major releases, and then only with a deprecation period where practical.
Everything else in the package, including every module under `blint.lib`,
`blint.config` and `blint.cli`, is internal: those names move without
notice, and code that imports them carries no compatibility promise. The
one documented exception outside `blint.api` is the CLI itself, whose flags
and JSON output shapes are also treated as an interface.

## Entry points

### `analyze(path, ...) -> AnalysisResult`

Analyze one binary file: the API twin of `blint -i <file>`.

Args: `path` (one file); keyword-only `disassemble`, `no_reviews`,
`suggest_fuzzable`, `custom_rules_dir`, `use_cache`, `sdk_path`, `quiet`
(defaults `False` except `quiet=True`), and the memory-safety options
`memory_safety` (default `False`), `memory_safety_rules` (`"default"`),
`min_confidence` (`"medium"`), `memory_safety_max_function_instructions` and
`memory_safety_max_binary_instructions` (`None`, which takes the
`BLINT_MAX_MEMSAFE_*` defaults; 0 switches a limit off, and a negative limit is
a `ValueError`), and `debug_dirs` (directories searched for separate debug
files, as `--debug-dir`); see the docstring for each. An error inside the
memory-safety pass does not raise: the binary's coverage record says it was
not assessed, with the reason `analysis-error`.

Returns `AnalysisResult` with `metadata` (the exported
`*-metadata.json` content), `findings` (each with a stable `finding_id`),
`reviews` (each with a stable `review_id`), `fuzzables`, `coverage`
(the run-level `analysis_coverage` block) and `memory_safety`. All values are
plain JSON types or dataclasses of them, so `dataclasses.asdict(result)`
serialises with `json.dumps`.

`memory_safety` is `None` unless `memory_safety=True` was passed, so a result
that was not asked for cannot be mistaken for an empty one. With it, the value
is a `MemorySafetyReport`:

| Field | Type | Meaning |
| ----- | ---- | ------- |
| `findings` | tuple of `MemorySafetyFinding` | The findings, ordered by address then rule, with no cap per rule. |
| `coverage` | tuple of `CoverageRecord` | One record per binary, or per slice of a universal Mach-O. |
| `rules` | tuple of `RuleMetadata` | The rules that ran: `rule_id`, `cwe` (a tuple), `family`, `title`, `default_enabled`, `precision_note`. |
| `min_confidence` | `str` | The confidence threshold the findings passed. |
| `findings_below_min_confidence` | `int` | Findings the rules produced that the threshold dropped. |

A `MemorySafetyFinding` has `rule_id`, `cwe` (an integer), `title`, `severity`,
`confidence`, `binary` (`path`, `sha256`, `format`, `architecture`, `slice`),
`function` (`start`, `name`, `shape`, `identity`), `address` (an integer),
`source` (`file`, `line`, `column`, or `None`), `trace` (a tuple of steps with
`address`, `function_start`, `function_name`, `function_shape`, `role` and
`instruction`), `finding_id` and `fingerprint`. It is built with a non-empty
trace or not at all, and `to_dict()` gives the JSON form that
`<name>-memory-safety.json` holds, with `0x` strings for addresses.

A `CoverageRecord` has `binary`, `functions_known`, `functions_analysed`,
`not_assessed` (entries with `scope`, `reason`, `address`, `name` and
`detail`), `not_assessed_counts`, `complete`, `rules_run` and `budget`. An
empty `findings` tuple together with a complete record means the rules found
nothing; a record with `not_assessed` entries means some functions, or the
whole binary, were not looked at. A rule claims the architectures and the
platforms (`elf-linux`, `elf-android`, `pe-windows`, `macho-apple`) where its
precision was measured; on any other it is not run, and the record lists it
with the reason `platform-not-claimed` (for a platform) or `unknown-architecture`
(for an architecture) instead of reporting the binary clean. The reasons, the trace roles and the two
identities are described in [Memory-safety findings, coverage and
SARIF](./MEMORY_SAFETY.md).

Raises `FileNotFoundError` (missing path), `ValueError` (directory, a
`memory_safety_rules` id that is not a rule, a `min_confidence` that is not
`high`, `medium` or `low`, or a negative limit),
`NotABinaryError` (not a format blint understands, or a container with
nothing analyzable), `AnalysisFailedError` (the analysis itself failed;
the structured record is on `.record`), and `BlintApiError` (run-level
configuration failure such as a bad SDK path).

### `analyze_many(path, ...) -> BatchAnalysisResult`

The batch twin of `analyze()`: one engine run over a file, a directory or
a mix of both, with results split back per unit. Discovery mirrors the
CLI's default mode and shares its code (directory walk for executables,
macOS bundles, ClickOnce manifests, INF files, archive extraction). Same
keyword arguments as `analyze()`, plus `exclude`: a list of globs for
entries the directory walk skips, anchored at each scanned directory with
cdxgen's `--exclude` semantics (`test/**` skips the top-level `test`
directory, `**/test/**` every `test` directory; forward-slash matching on
every OS). A file named directly is never excluded.

Returns `BatchAnalysisResult` with `results` (one `AnalysisResult` per
unit, input order, each with its own `memory_safety` report when
`memory_safety=True`), `coverage` (the run-level block) and `unmatched`
(findings or reviews whose file matched no unit; normally empty, reported
rather than dropped). Inputs where nothing analyzable is discovered
return empty `results` with the reason in `coverage["notes"]`, a stated
outcome rather than a clean pass.

Raises `FileNotFoundError` and `ValueError` as for `analyze()`.

### `sbom(path, ...) -> SbomResult`

Generate a CycloneDX SBOM: the API twin of `blint sbom`. Accepts a file, a
directory or a mix (native binaries, Android apps, iOS apps, macOS bundle
directories, wasm modules, Office/MSI/ClickOnce containers). Nothing is
written unless `output_file` is given.

Keyword arguments: `deep` (deep analysis, `--deep`), `use_blintdb`
(`--use-blintdb`), `blintdb_image_url` (download location for the blintdb
image; blint's built-in URL by default), `src_dir_boms` (source BOMs for
purl enrichment), `wasm_sbom` (emit wasm Component Model components;
otherwise wasm files are skipped and reported,
unless they hold the crate list of cargo auditable), `exclude` (globs to skip, as for `analyze_many()`), `android_abis` (restrict
Android analysis to these ABIs), `output_file` (write the document here),
`jobs` (parallel workers), `quiet`.

Returns `SbomResult` with `bom` (the CycloneDX document as a JSON-ready
dict, exactly what the CLI writes to disk; `None` only when no analyzable
input was discovered, with the reason in `coverage`), `coverage`
(the inputs, the discovered unit counts, and the skipped wasm files with
the reason) and `output_file` (the path written, or `None`).

Raises `FileNotFoundError`, `BlintdbUnavailableError` (`use_blintdb`
was set and the database could not be downloaded or verified; no SBOM is
returned in that case, because a degraded SBOM must not read like a
complete one) and `AnalysisFailedError` (a unit could not be processed;
SBOM generation stops rather than leaving the component out, nothing is
written, and `.record` names the error).

This entry point holds no lock: component mapping reads no rule state,
so concurrent `sbom()` calls run in parallel with each other and with
`analyze()`.

### `diff(old, new, ...) -> DiffResult`

Compare two versions of one binary: the API twin of `blint diff
--diff-json`. Each side is a binary or an exported `*-metadata.json`.

Keyword arguments: `disassemble` (disassemble binary inputs, enabling the
function-level layer), `no_reviews` (skip the review layer), `quiet`.

Returns `DiffResult` with `report`, the same document the CLI prints:
metadata delta, hardening regressions, finding/review delta and (when both
sides carry disassembly) the function-level delta. Deterministic: the
same pair always produces the same report.

Raises `DiffInputError` (an input is missing or unreadable, is a
directory, or the sides are not two versions of one binary: different
`exe_type` or architecture).

## Stable ids

Findings carry `finding_id` and reviews carry `review_id`, both computed
by `blint.lib.finding_ids` and both 32 hex characters. A finding id hashes
the rule id, the sha256 of the analyzed file's bytes, and a canonical
serialization of the finding's evidence. A review id hashes only the rule
id and the file's sha256: blint reports one review per rule per binary, so
those two already name it, and its evidence (the matched symbols and
functions) is left out because it grows when a rule gains a pattern, when
`disassemble` adds function evidence, or when `EVIDENCE_LIMIT` changes.

Deliberately left out of both hashes, so none of these re-track an item:
rendered prose (titles and descriptions), the file path and `exe_name`,
`scan_id`, timestamps, the blint version and the analysis options. A rule
description typo therefore does not mint new ids, and moving a binary
keeps them; a rebuild changes the file bytes and therefore mints new ids
by design. Consumers diffing two *versions* of one binary must pair on
evidence, not on these ids; `blint diff` does that internally.

Review ids carry an extra marker in the hash input, so a rule id that
fires as both a check and a review can never make a finding id and a
review id collide.

Memory-safety findings use the same hash with a different locator: the
`finding_id` hashes the rule id, the file's sha256 (and the slice index for a
universal Mach-O) and the `(address, role)` pairs of the trace, in order. They
also carry a `fingerprint` that leaves out the sha256 and the absolute
addresses and keeps the rule, the identity of each function in the trace and
each step's offset in its function, so the same defect in a rebuilt binary has
the same fingerprint and a different `finding_id`. Pair findings across two
versions of a binary on the fingerprint.

## Exports

`blint.api.__all__` also exports the memory-safety types: `MemorySafetyReport`,
`MemorySafetyFinding`, `CoverageRecord` and `RuleMetadata`.

## Exceptions

`BlintApiError` is the base class. Subclasses: `NotABinaryError`,
`AnalysisFailedError` (carries the engine's structured failure record on
`.record`), `DiffInputError`, `BlintdbUnavailableError`.

## Locking and concurrency

`analyze()`, `analyze_many()` and `diff()` share a module-level lock
because blint's rule state lives in module globals that each run
re-initializes from the caller's options; concurrent calls serialize
rather than interleaving that state. The parse work inside a run cannot
currently be split from the checks without engine surgery, so the lock is
held for the whole engine call. `sbom()` touches no rule state and runs
lock-free. The parse cache opens one SQLite connection per run, and
nyxstone disassembler instances are created per call, so neither needs
the lock.

## What the API never does

It writes no files unless an output path is an explicit argument, it does
not read the terminal, and it does not turn a failure into a clean
result: missing inputs raise, blintdb failures raise, and empty
discoveries come back with the reason in `coverage`, never as an empty
document that reads like a successful scan.

## The contract dep-scan reads

dep-scan consumes blint through this API and through the JSON documents
blint writes. The fields below are the contract: a change to one of them
is a breaking change for dep-scan. The JSON Schema in
`blint/data/schema/memory-safety.schema.json` describes the same shapes
machine-readably, and the tests validate real output against it. The
dep-scan files named below are where each field is read on dep-scan's
`master` branch.

- `blint.api.analyze_many(...)` (`packages/xbom-lib/src/xbom_lib/blint.py`):
  the per-unit `metadata`, `findings`, `reviews`, the batch `coverage`
  and `unmatched`, and each unit's `memory_safety` report. dep-scan
  inspects the `analyze_many` signature for a `memory_safety` parameter
  and degrades when an installed blint lacks it. `blint.api.sbom(...)`
  supplies the CycloneDX document and its `coverage.notes`.
- `blint.lib.memsafe.registry.registered_rules`
  (`depscan/lib/memory_safety_review.py`): the rule ids and the
  `precision_note` of each rule, which is how dep-scan explains the rules
  a default run left out. Importing the registry alone sees an empty
  table; the rules register when the runner module is imported, which
  dep-scan's `blint.api` import does first in the same process.
- `blint.config.ignore_directories` (`depscan/lib/bom.py`) and
  `blint.config.BLINTDB_LOC` / `BLINTDB_REFRESH` (the doctor and the
  blintdb path).
- The per-binary `<name>-memory-safety.json` document
  (`packages/analysis-lib/src/analysis_lib/evidence/adapters/blint_memory_safety.py`):
  the document-level `binary.path` (which must be under the source root),
  `blint_version` and `format_version`; `rules[]` with `id`, `cwe`,
  `default_enabled`, `precision_note` and the `(review)` marker in
  `title`; `findings[]`; `findings_below_min_confidence` and
  `min_confidence`; and `coverage[]`. Each finding must carry `rule_id`,
  `severity`, `confidence`, `fingerprint`, `cwe`, `address` and a
  `function` with a non-synthetic `name` or an `identity`; dep-scan also
  reads `finding_id`, `title`, `binary` (architecture, sha256, slice),
  `source` (`file`, `line`, `column`) and `trace` (`role`, `instruction`,
  `function_name`) when present. Findings whose rule title carries
  `(review)` are counted as reviews, never defects.
- The memory-safety coverage records (same adapter):
  `binary.architecture`, `binary.sha256`, `binary.slice`,
  `functions_known`, `functions_analysed`, `complete`, `rules_run`,
  `not_assessed_counts`, `budget.binary_instructions_used` and the
  `not_assessed[]` entries (`reason`, `detail`, `name`, `scope`). A
  coverage record naming no rule that ran is treated as "not assessed",
  not as clean.
- The metadata dict of each analyzed unit, in memory
  (`packages/xbom-lib/src/xbom_lib/blint.py`): `file_path`,
  `hashes.sha256`, `exe_type`, `arch` or `machine_type`,
  `security_properties` (with `nx`, `w_xor_x`, `pie`, `relro`, `canary`,
  `stripped`, `is_signed`, `hardened_runtime`, `aslr`, `dep`, `cfg`,
  `control_flow_guard`, `cet_ibt`, `cet_shadow_stack`, `fortified`),
  `security_properties_gaps`, and the `memory_safety` facts block
  (`sanitizers`, `cfi`, `fortify` with `status`, `cet` with `ibt` and
  `shstk`, `stack_clash_protection` with `status`). It does not read
  `cet.instructions`. It also reads the names in `functions[]`,
  `symtab_symbols[]` and `dynamic_symbols[]` for the symbol digest. The digest dep-scan writes (`binary-facts.json`) is
  read again by `packages/analysis-lib/src/analysis_lib/evidence/adapters/blint.py`.
- The CycloneDX SBOM blint writes: `metadata.tools` (the blint version)
  and `metadata.component` with its nested `components`
  (`depscan/lib/pipeline.py`).

blint also writes fields dep-scan does not read today: `blint.sarif`,
the document's `suppressed[]` list, the coverage record's
`mitigation_coverage` block, and the metadata blocks `build_records` and
`sanitizer_checks` (with its `trap_checks`). The JSON Schema describes
them as part of this release's output. dep-scan also reads one key blint
never writes, `memory_safety.cet.shadow_stack`: blint's ELF writer emits
`ibt` and `shstk`, so that fallback in dep-scan always reads nothing and
its other two sources decide.

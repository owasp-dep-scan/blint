# Memory-safety findings, coverage and SARIF

`--memory-safety` runs blint's memory-safety rules over the disassembled
functions of a binary and writes what they found and what they could not look
at. This page describes the options, the output file, the coverage record, the
finding and its two identities, and the SARIF file. The rules themselves are
added one at a time: the registry is empty today, so a run produces no
findings and a coverage record. That is a complete, valid result, and the
coverage record says which functions the empty rule set was run over.

The metadata JSON does not carry any of this. `<name>-metadata.json` is the same
with and without `--memory-safety`, and the same as with `--disassemble` alone.

## Options

| Option | Meaning |
| ------ | ------- |
| `--memory-safety` | Turn on the analysis. It turns on `--disassemble`, which it needs. |
| `--memory-safety-rules default\|all\|<ids>` | The rules to run. `default` is the rules that are on by default, `all` is every registered rule, and a comma-separated list of ids such as `BLINT-MS-COPY-001,BLINT-MS-HEAP-001` runs those. `default` and `all` can be listed with ids. An id that is not registered is an error that names it, before any file is read. |
| `--min-confidence high\|medium\|low` | The lowest confidence a finding needs to be reported. The default is `medium`. Findings below it are dropped and counted in `findings_below_min_confidence`. |
| `--memory-safety-max-function-instructions N` | Work limit for one function. Default 20000. |
| `--memory-safety-max-binary-instructions N` | Work limit for one binary. Default 2000000. |
| `--sarif` | Also write `blint.sarif`. It does not need `--memory-safety`. |

The two limits are also read from the environment variables
`BLINT_MAX_MEMSAFE_FUNCTION_INSTRUCTIONS` and
`BLINT_MAX_MEMSAFE_BINARY_INSTRUCTIONS`; an option on the command line wins. A
limit of 0 switches that limit off. Both count instructions, not seconds, so the
same input is assessed in the same way on every machine and every run. A
function whose instruction count is over the first limit is recorded as not
assessed with the reason `budget-exhausted`. Functions are taken in address
order, and the first function that would take the binary past the second limit
is recorded the same way, as is every function after it. A function without a
control-flow graph is not analysed (`no-cfg`) and spends nothing. A negative or
non-numeric limit is refused: on the command line it is an error, and in the
environment it is ignored with a warning and the default is used. The run goes
on, and the metadata and the other binaries are not affected. The defaults have
not been calibrated on large real binaries yet.

`blint.analyze(path, memory_safety=True, ...)` takes the same settings; see the
[API reference](./API.md).

## The output file

`<name>-memory-safety.json` is written next to `<name>-metadata.json`, with the
same naming (lower-cased, the file's base name). Two inputs with the same base
name in one run overwrite each other's file, as they do for the metadata JSON;
run them into separate reports directories.

```json
{
  "format_version": "1",
  "blint_version": "4.1.1",
  "binary": {"path": "...", "sha256": "...", "format": "elf", "architecture": "x86_64", "slice": null},
  "min_confidence": "medium",
  "rules": [{"id": "BLINT-MS-COPY-001", "cwe": [121, 122, 787], "family": "COPY",
             "title": "...", "default_enabled": true, "precision_note": ""}],
  "findings": [],
  "findings_below_min_confidence": 0,
  "coverage": [{"binary": {"...": "..."}, "complete": true, "functions_known": 21,
                "functions_analysed": 21, "not_assessed_counts": {"...": 0},
                "not_assessed": [], "rules_run": [], "budget": {"...": 0}}]
}
```

`rules` holds the metadata of the rules that ran. `findings` holds every
finding, ordered by address and then rule, with no cap per rule. `coverage`
holds one record per binary, or per slice of a universal Mach-O.

## The finding

A finding is a defect the machine code proves. It has:

- `rule_id` (`BLINT-MS-<FAMILY>-<NNN>`), `cwe` (an integer), `title`,
  `severity` (`critical`, `high`, `medium`, `low`, `info`) and `confidence`
  (`high`, `medium`, `low`).
- `binary`: `path` as blint was given it, `sha256` of the file, `format`
  (`elf`, `pe`, `macho`, `wasm`), `architecture` (`x86_64`, `aarch64`, `i386`,
  `arm`, `wasm32`, and so on) and `slice`, which is `null` for a
  single-architecture file and `{"index", "architecture"}` for one slice of a
  universal Mach-O.
- `function`: `name` (null when the binary has none), `start` address, `shape`
  and `identity` (see below).
- `address`: the instruction the finding is about. Addresses are `0x` strings,
  and are virtual addresses for ELF, Mach-O and PE.
- `source`: `{"file", "line", "column"}` when debug information gives a
  position, otherwise null. The position is the line-table answer for the
  finding's address, read with the reader described in the
  [debug information guide](./DEBUG_INFO.md) (so `--debug-dir` applies);
  `column` is null when the line table gives none. Debug information is read
  only for a binary that has findings.
- `trace`: at least one step. A finding without a trace is rejected when it is
  built and never reaches the output. Each step has `address`,
  `function_start`, `function_name` and `function_shape` (set for a step in a
  function other than the finding's), `role` and `instruction` (the
  disassembly text).
- `finding_id` and `fingerprint`.

### Trace roles

| Role | The step is |
| ---- | ----------- |
| `buffer-origin` | where the object a pointer addresses comes from |
| `extent` | where that object's size comes from |
| `length` | where the count or size in play comes from |
| `sink` | the store, copy or call that goes wrong |
| `alloc`, `free`, `use` | the heap events |
| `check` | a branch that tests a value |
| `call`, `return` | the transitions of an interprocedural trace |
| `source` | the data a copy reads from |
| `index` | where an index value comes from |
| `format` | where a format string comes from |
| `input` | a value from a known input source, such as `read` or a parameter of an exported function |

`source`, `index`, `format` and `input` exist because the copy, index,
format-string and integer rules have steps that none of the other roles
describes.

### Identities

`finding_id` names one finding in one build. It is the existing stable-id hash
of `blint.lib.finding_ids` over the rule id, the sha256 of the file (plus the
slice index for a universal Mach-O), the CWE, the address the finding reports
and the trace's `(address, role)` pairs in order. The reported address is
always one of the trace's addresses; a finding built otherwise is rejected.
Rendered prose, the path, severity, confidence, the source position and the
instruction text are not hashed.

`fingerprint` names the defect across rebuilds. It hashes the rule id, the
identity of the function the finding is in, and for each trace step its role,
the identity of its function and its offset in bytes from that function's
start. No file digest and no absolute address is hashed, so a rebuild that
moves the function, or a link order that changes where it lands, keeps the
fingerprint as long as the function's code and the trace's offsets stay the
same. A tool that pairs findings across builds (a baseline, a code-scanning
service reading the SARIF) should pair on the fingerprint, never on the
`finding_id`. blint itself does not pair memory-safety findings yet: `blint
diff` does not read them.

A function's identity is:

1. `sym:<name>` when it has a name from the symbol table or from debug
   information. That name says which function it is; no rule reads it as
   evidence of what the function does.
2. `shape:<digest>` when it has none, or only the `sub_<address>` name blint
   gives an unnamed function. The digest is the hash of the function's mnemonic
   sequence (the `fuzzy_hash` that `--disassemble` already writes), so it does
   not change when the function moves and does change when its code changes.
   Small functions often share a shape, so when several unnamed functions of
   one binary do, each gets its position among them in address order as a
   suffix (`shape:<digest>#0`, `shape:<digest>#1`). A rebuild that keeps their
   order keeps the suffixes.
3. `addr:<start>` when neither exists. This names the function in this build
   only, and the fingerprint does not survive a rebuild.

Two consequences. The same code has different fingerprints in a build with
symbols and in its stripped twin, because the identity kind differs. And a
rebuild that reorders unnamed functions of the same shape swaps their suffixes,
so their findings can trade fingerprints.

## The coverage record

The coverage record is what makes "no findings" mean something. It says which
parts of the binary the rules were run over and which they could not be.

| Field | Meaning |
| ----- | ------- |
| `binary` | The same object as in a finding, with the slice for a universal Mach-O. |
| `functions_known` | Functions blint found: those with an address in `functions`, `discovered_functions` and the constructor, destructor, exception and unwind lists. |
| `functions_analysed` | Functions the selected rules ran over to the end. With no rule selected that is every function that was disassembled and within budget, and `rules_run` is empty; read `rules_run` before taking a high number as a clean result. |
| `not_assessed` | One entry per thing not analysed: `scope` (`function` or `binary`), `reason`, `address` and `name` for a function, and `detail`. |
| `not_assessed_counts` | Entries per reason. Every reason is present, with 0 when unused. |
| `complete` | True when `not_assessed` is empty. |
| `rules_run` | The ids of the rules run on this binary. Empty when no rule was selected or the binary was not assessed. |
| `budget` | The two limits and the instructions the binary used. |

Reasons:

| Reason | Meaning |
| ------ | ------- |
| `unknown-architecture` | The binary has no instruction model. One binary-level entry, no analysed functions. This covers every architecture outside `MODELLED_ARCHITECTURES` (x86-64 and AArch64 today), WebAssembly, ARM64EC and ARM64X images (their x64 code is not AArch64), managed .NET images and Dalvik files. No architecture borrows another's model. |
| `not-disassembled` | A function that was found but not disassembled, or, as one binary-level entry, a binary with no disassembly (nyxstone missing, a FairPlay-encrypted slice, or a slice of a universal Mach-O other than the first, which is the only one disassembled today). |
| `no-cfg` | The function has no control-flow graph. |
| `budget-exhausted` | A work limit was reached. |
| `decoder-disagreement` | Two decoders disagree on the function's instructions. Nothing produces it yet; it is for a cross-check between decoders. |
| `unsupported-instruction` | A rule or parser met an instruction it cannot model (`UNSUPPORTED_INSTRUCTION_REASON` in `blint.lib.memsafe.isa.model`). A function with a not-parsed instruction is never partially assessed. |
| `analysis-error` | A rule raised an error on the function. The error is in `detail` and in the log; the function is not counted as clean. |

When the binary as a whole is not assessed, a binary-level entry replaces the
per-function entries and `functions_analysed` is 0. Such an entry counts once
under its reason in `not_assessed_counts`. Otherwise `functions_analysed` plus
the function-level entries equals `functions_known`.

## The operand model

`blint.lib.memsafe.isa` turns nyxstone's disassembly text into typed, frozen
`Instruction` records without adding a second decoder. Each instruction set has
its own tokenizer-based parser and semantics table (`x86_64` and `i386`,
`aarch64`, `arm32` for ARM/Thumb/Thumb-2, `riscv64` with the compressed
extension, `mips32` and `mips64` little and big endian, and `ppc64le`). The
parsers take text and architecture (plus the ARM/Thumb mode blint decided for
the function) and never call nyxstone; `decode_function_bytes` and
`decode_binary_function` run blint's nyxstone path and feed the parsers.

### Instruction fields and kinds

Every parsed `Instruction` records `address`, `size`, `bytes`, `mnemonic`,
`operand_text`, `arch`, `kind`, `regs_read`, `regs_written`, `memory`,
`immediates`, `target`, `pc_relative_target`, `noreturn` (left `None` for call
resolution to fill), `address_operand` (structured `[base + index*scale + disp]`
for address calculations such as x86 `lea` that do not read or write memory),
and `extras` (MIPS `has_delay_slot`, ARM32 `condition`, `in_it_block`,
`it_mask`, `isa_mode`, and explicit shift modifiers).

| Kind | Meaning |
| ---- | ------- |
| `call` | Direct call with `target` resolved to an absolute address. |
| `indirect-call` | Call through a register or memory operand (`call rax`, `blr x8`, `jalr $25`, `bctrl`). |
| `return` | Function return (`ret`, `bx lr`, `pop {..., pc}`, `jr $ra`, `blr`). |
| `jump` | Unconditional direct branch with `target` resolved. |
| `cond-branch` | Conditional branch with `target` resolved (`je`, `b.ne`, `cbz`, `beq`, `bt`/`bf`). |
| `indirect-jump` | Unconditional branch through a register, memory slot, or table (`jmp rax`, `br x16`, `tbb`, `bctr`). |
| `trap` | Architectural trap or abort instruction (`ud2`, `int3`, `brk`, `udf`, `ebreak`, `teq`, `trap`). System call entries such as `svc` and `syscall` return to the caller and stay `other`. |
| `other` | Data movement, arithmetic, logic, comparisons, atomics, SIMD/FP, and nops. |

### Register families and semantics tables

Each entry in `regs_read` and `regs_written` is a `RegisterUse(name, family,
width, implicit, high_byte)`. Sub-registers map to their architectural parent
family: on `x86_64`, `eax`, `ax`, `al`, and `ah` map to `rax` (with
`high_byte=True` on `ah`); on `i386`, `ax`, `al`, and `ah` map to `eax`; on
`aarch64`, `w0` maps to `x0` and `s0`/`d0`/`q0` map to `v0`; on `arm32`,
`s0`..`s3` and `d0`..`d1` map to `q0`; on `riscv64`, ABI names such as `a0` and
`sp` map to `x10` and `x2`; on `mips32`/`mips64`, `$sp`/`$ra`/`$gp`/`$fp`/`$zero`
keep those names and the remaining GPRs map to `r1`..`r27` so o32 and n64 never
conflict; on `ppc64le`, `f0`..`f31` map to `vs0`..`vs31` and `v0`..`v31` map to
`vs32`..`vs63`.

Implicit register reads and writes (flags, stack pointer on `push`/`pop`/`call`/`ret`,
`rdx:rax` on `div`/`idiv`, `lr`/`x30`/`ra` on calls, `hi`/`lo` on MIPS
multiply/divide, `cr`/`ctr`/`lr` on PowerPC) come exclusively from each
architecture's semantics table, keyed by mnemonic. Memory accesses carry `base`,
`index`, `scale`, `displacement`, access `width` in bytes (derived from operand
size keywords, register width, or mnemonic suffix), `direction` (`read`,
`write`, `read-write`), `segment` (`fs`/`gs`), `writeback` (`none`, `pre`,
`post`) with `writeback_offset`, and `pc_relative_address` when addressing
through `rip` or `pc`.

### What `not parsed` means

When a mnemonic is absent from the semantics table, an operand cannot be read
by the tokenizer, or nyxstone fails to decode bytes inside a function, the
parser returns `Instruction(parsed=False, not_parsed_reason="unsupported-instruction",
not_parsed_detail=...)`. A not-parsed record carries no registers, no memory
accesses, no immediates, and no branch target (enforced when constructed). The
analysis engine treats any function containing a not-parsed instruction as not
assessed with `NotAssessedReason.UNSUPPORTED_INSTRUCTION` rather than guessing
an operand or skipping the instruction.

## SARIF

`--sarif` writes `blint.sarif`, one SARIF 2.1.0 log for the whole run. It is
validated in the tests against the official schema committed under
`tests/data/sarif/`. The option works without `--memory-safety` and then holds
only the checks and reviews.

- **Rules** (`tool.driver.rules`) are those that appear in the results. A
  memory-safety rule has `defaultConfiguration.enabled` set to its default
  enablement, `properties.precisionNote` (why a rule is off by default),
  `properties.family`, `properties.cwe`, GitHub-style `external/cwe/cwe-N` tags
  and a `relationships` entry into the `CWE` taxonomy (`run.taxonomies`) for each
  CWE.
- **Artifacts** list every analysed binary with its `sha-256`. URIs come from
  the path as given, whichever host wrote it: `C:\build\x.dll` becomes
  `file:///C:/build/x.dll`, a UNC path `file://server/share/x.dll`, a verbatim
  path such as `\\?\C:\build\x.dll` loses its `\\?\` prefix, and a relative
  path stays relative with forward slashes and the `uriBaseId` `BINROOT`, which
  `run.originalUriBaseIds` declares as the directory blint ran in. A
  drive-relative path such as `C:x.dll` is treated as relative to that
  directory too. A relative source path from debug information has the
  `uriBaseId` `%SRCROOT%`, left for the consumer to resolve, because the build
  directory is not known.
- **Checks** (`CHECK_*` and the wasm checks) are results of kind `fail` on the
  binary, with the level from the severity (`critical` and `high` are `error`,
  `medium` is `warning`, `low` and `info` are `note`). **Reviews** are results of
  kind `review` and, as SARIF requires for any kind other than `fail`, level
  `none`, with their evidence in `properties`. A check's or review's
  `partialFingerprints["blintPairingKey/v1"]` is the pairing key of
  `blint.lib.finding_ids`: the rule and, for a check, its evidence, without the
  file digest, so a rebuilt binary keeps its alerts. The finding id or review
  id, which hashes the file and changes with every rebuild, is under
  `properties.findingId` or `properties.reviewId`.
- **Memory-safety findings** are results of kind `fail`. The instruction is a
  location with the binary as `artifactLocation` and an `address` object:
  `absoluteAddress` of the instruction, `kind` `instruction`,
  `offsetFromParent`, and `parentIndex` into `run.addresses`, where the function
  is an address of kind `function`. Without a source position that location is
  `locations[0]`. With one, `locations[0]` is the source file with a `region`,
  which is what viewers show, and the instruction is `relatedLocations[0]`: a
  physical location names one artifact, so the two cannot share one.
  `properties.instructionAddress` holds the address either way. The trace is a `codeFlows` thread flow in order, each step with its
  address, instruction text, `properties.role` and, for `alloc`, `free`, `call`,
  `return` and `check`, SARIF's `kinds`. The fingerprint is under
  `partialFingerprints["blintFingerprint/v1"]` and the `finding_id` under
  `properties.findingId`.
- **Coverage.** `run.properties.memorySafetyCoverage` holds the coverage
  records. `invocations[0].toolExecutionNotifications` has one warning
  (`BLINT-NOT-ASSESSED`) for each binary or slice that was not assessed as a
  whole, and one note (`BLINT-PARTIAL-COVERAGE`) for each binary with functions
  not assessed, with the counts per reason. An input that blint failed to
  analyse is an `error` notification (`BLINT-UNIT-FAILED`) and makes
  `executionSuccessful` false; one it recognised and skipped is a `note`
  (`BLINT-UNIT-SKIPPED`).

## Scoring blint's output

`tests/scripts/memsafe_score.py` reads the `<name>-memory-safety.json` files, or
the directory that holds them, as well as its own findings format:

```bash
blint --memory-safety -i build/ -o reports/
python tests/scripts/memsafe_score.py reports/ --by target --by opt
```

`tests/scripts/memsafe_convert.py` writes the scorer's format and the list of
scanned binaries if another tool needs them. A binary with a binary-level
not-assessed entry is not counted as scanned, so its labels are not counted as
misses.

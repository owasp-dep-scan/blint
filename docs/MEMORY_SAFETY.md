# Memory-safety findings, coverage and SARIF

`--memory-safety` runs blint's memory-safety rules over the disassembled
functions of a binary and writes what they found and what they could not look
at. This page describes the options, the output file, the coverage record, the
finding and its two identities, the rules, the corpus gate, and the SARIF
file. A finding states what the machine code proves: it names the function
and instruction, the rule, the CWE, a confidence, and a trace of the
instructions that establish it. A rule is enabled by default only at measured
precision of at least 90% on every architecture and optimisation level it
claims, stripped and unstripped, on the labelled corpus tiers, with a
hand-read sample on real binaries. Anything the analysis could not do is
recorded per function with a reason: not assessed is not clean.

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
  "suppressed": [],
  "coverage": [{"binary": {"...": "..."}, "complete": true, "functions_known": 21,
                "functions_analysed": 21, "not_assessed_counts": {"...": 0},
                "not_assessed": [], "rules_run": [], "budget": {"...": 0}}]
}
```

`rules` holds the metadata of the rules that ran. `findings` holds every
finding, ordered per binary (path and slice) and within a binary by address and then rule, with no cap per rule. `coverage`
holds one record per binary, or per slice of a universal Mach-O.

## The finding

A finding is a defect the machine code proves. It has:

- `rule_id` (`BLINT-MS-<FAMILY>-<NNN>`), `cwe` (an integer), `title`,
  `severity` (`critical`, `high`, `medium`, `low`, `info`) and `confidence`
  (`high`, `medium`, `low`).
- `binary`: `path` as blint was given it, `sha256` of the file, `format`
  (`elf`, `pe`, `macho`, `coff`, `wasm`), `architecture` (`x86_64`, `aarch64`, `i386`,
  `arm32`, `wasm32`, and so on) and `slice`, which is `null` for a
  single-architecture file and `{"index", "architecture"}` for one slice of a
  universal Mach-O.
- `function`: `name` (null when the binary has none), `start` address, `shape`
  and `identity` (see below).
- `address`: the instruction the finding is about. Addresses are `0x` strings,
  and are virtual addresses for ELF, Mach-O and PE. In an unlinked COFF object
  the address is null and a `section_location` names the place (see
  [COFF objects](#coff-objects)).
- `source`: `{"file", "line", "column"}` when debug information gives a
  position, otherwise null. The position is the line-table answer for the
  finding's address, read with the reader described in the
  [debug information guide](./DEBUG_INFO.md) (so `--debug-dir` applies);
  `column` is null when the line table gives none. Debug information is read
  only for a binary that has findings.
- `trace`: at least one step. A finding without a trace is rejected when it is
  built and never reaches the output. Each step has `address`,
  `function_start`, `function_name` and `function_shape` (set for a step in a
  function other than the finding's), `role`, `instruction` (the disassembly
  text), and `caller`/`callee` on a `crossing` step naming the safe-language
  caller and the C or C++ callee.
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
| `crossing` | the call where memory-safe code crosses into C or C++ (Rust `extern "C"`, Go cgo through `crosscall2` or `runtime.cgocall`, Swift calling C) |

`source`, `index`, `format` and `input` exist because the copy, index,
format-string and integer rules have steps that none of the other roles
describes.

### Identities

`finding_id` names one finding in one build. It is the existing stable-id hash
of `blint.lib.finding_ids` over the rule id, the sha256 of the file (plus the
slice index for a universal Mach-O), the CWE, the address the finding reports
and the trace's `(address, role)` pairs in order. The reported address is
always one of the trace's addresses; a finding built otherwise is rejected.
In an unlinked object the section number and offset are hashed in place of each
address, so the id does not depend on how blint lays the object out.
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
3. `addr:<start>` when neither exists, or `section:<name>[<number>]+<offset>`
   in an unlinked object. This names the function in this build only, and the
   fingerprint does not survive a rebuild.

Two consequences. The same code has different fingerprints in a build with
symbols and in its stripped twin, because the identity kind differs. And a
rebuild that reorders unnamed functions of the same shape swaps their suffixes,
so their findings can trade fingerprints.

## The coverage record

The coverage record is what makes "no findings" mean something. It says which
parts of the binary the rules were run over and which they could not be.

| Field | Meaning |
| ----- | ------- |
| `binary` | The same object as in a finding, with the slice for a universal Mach-O. Every slice of a universal binary gets its own record: the primary is analysed from the top-level metadata, every other slice from its own `slice_disassembly` block under its own architecture, and the slices share the one per-binary budget in fat-index order (primary first), so a slice the budget did not reach has its functions recorded as `budget-exhausted` rather than dropped. A hybrid ARM64EC or ARM64X image keeps its own architecture name; its functions decode per code range as one of the modelled instruction sets. |
| `functions_known` | Functions blint found: those with an address in `functions`, `discovered_functions` and the constructor, destructor, exception and unwind lists. |
| `functions_analysed` | Functions the selected rules ran over to the end. With no rule selected that is every function that was disassembled and within budget, and `rules_run` is empty; read `rules_run` before taking a high number as a clean result. |
| `not_assessed` | One entry per thing not analysed: `scope` (`function`, `binary` or `rule`), `reason`, `address` and `name` for a function, the rule id as `name` for a rule, and `detail`. A `rule` entry says a selected rule was not run on this binary at all; it is not counted in `not_assessed_counts`. |
| `not_assessed_counts` | Entries per reason. Every reason is present, with 0 when unused. |
| `complete` | True when `not_assessed` is empty. |
| `rules_run` | The ids of the rules run on this binary. Empty when no rule was selected or the binary was not assessed. |
| `budget` | The two limits and the instructions the binary used. |
| `mitigation_coverage` | The per-binary mitigation coverage ratios the engine pass recovered. When the binary has disassembly but no engine analyses the block reads `{"ratios": null, "not_determined": "...", "functions_disassembled": N}`; when there is neither, the key is `null`. A measured block also carries `functions_covered`. Each ratio has `state` (`measured`, `no_candidates` for an empty denominator, or `not_applicable`), `protected`, `out_of`, the first 64 `unprotected` risky functions by name, `unprotected_count` and `not_recovered` (denominator functions without a name). A `not_applicable` ratio (`return_protection` outside AArch64 and PowerPC, `landing_pads` on architectures with no landing-pad instruction and in COFF objects, `cfg` outside PE) has `null` counts and a `not_determined` reason instead of `0/N`. C runtime and compiler glue (`_start`, `_init`, `_fini`, `__libc_csu_init`, `frame_dummy`, the TM-clone helpers and the like, matched by exact name, so stripped binaries keep theirs) is outside every denominator and counted in `crt_glue_excluded`. `canary` counts functions that call the stack-check failure routine (`__stack_chk_fail`, `__stack_chk_fail_local`, `__security_check_cookie`; the failure-call name pattern also matches the `__GSHandlerCheck` routines), whether or not the guard load was recognised (segment slot, GOT or binding slot named `__stack_chk_guard`, the AArch64 thread-pointer slot, or `__security_cookie`), and functions that store the guard in the prologue, compare it with a new load of the guard and end in a trap or a routine that never returns, whose name the binary may not give, or that call the routine comparing the load configuration's cookie. The compared value counts as the guard only when it is loaded from a place known to hold it (a symbol, relocation or import named `__stack_chk_guard` or `__security_cookie`, the load configuration's cookie, or the thread slot `fs:0x28`, `gs:0x14` or `tpidr_el0 + 0x28`) or was combined with the frame address before it was stored; a program that saves a global of its own and stops when it changed is not counted. The count is taken out of the functions whose frame holds an array (from the debug information) or whose frame address escapes, which is the compiler's own `-fstack-protector-strong` rule; without debug information the ratio carries `lower_bound: true` because only escaped frames could be counted. `fortify` is per function: the denominator is the functions that directly call a fortifiable libc function or its `__*_chk` form (each distinct callee once, indirect-call hints never), and a function is protected when at least one such callee is a `__*_chk` form; `landing_pads` counts functions that start with `endbr64`, `endbr32`, `bti` or `lpad` and, on AArch64, a `paciasp`/`pacibsp` first instruction or a landing-pad `hint`, out of the exported and address-taken functions (the note names what the denominator holds, and [below](#address-taken-functions) is how the second kind is found); `return_protection` counts non-leaf functions with a PAC sign and authenticate pair, an `x18` shadow-call-stack slot, or PowerPC `hashst`/`hashchk`, out of the non-leaf functions; `cfg` counts indirect calls through the guard dispatch pointer, out of all indirect calls in PE images; `stack_clash` counts large-frame functions with probes, out of the functions whose frame exceeds the probe interval. A call to a stack probe helper such as `__chkstk` is a probe; in Windows code a run-time allocation that may be a page or larger puts its function in the denominator as well. |

Reasons:

| Reason | Meaning |
| ------ | ------- |
| `unknown-architecture` | The binary has no instruction model, or no selected rule claims this architecture. One binary-level entry, no analysed functions, when the whole binary has no model; one entry per function when only the selected rules do not claim it. This covers every architecture outside `MODELLED_ARCHITECTURES` (x86-64, AArch64, i386, ARM32, RISC-V 64 and MIPS64), WebAssembly, managed .NET images and Dalvik files. ARM64EC and ARM64X images keep their own architecture name but are analysed per function: each function decodes as one of the modelled instruction sets through its code range. No architecture borrows another's model, and a rule that does not claim an architecture is recorded as not assessed for that rule, never silently clean. |
| `not-disassembled` | A function that was found but not disassembled, or, as one binary-level entry, a binary with no disassembly (nyxstone missing, or a universal Mach-O slice that was not disassembled: an unparseable slice, or a file parsed without `--disassemble`). A single encrypted Mach-O slice records every known function with `encrypted-text` instead. |
| `encrypted-text` | A Mach-O slice whose `LC_ENCRYPTION_INFO` or `LC_ENCRYPTION_INFO_64` has `cryptid` not zero (App Store FairPlay encryption). Its text is never decoded; every function the metadata knows is listed with this reason and a detail naming the `cryptid`. |
| `abi-not-modelled` | The function's language has its own calling convention and this architecture's convention is not in `blint.lib.abi`. A Go function on an architecture without a Go ABI record, or a Swift function on one without the Swift convention, is recorded here rather than read under the C convention. |
| `platform-not-claimed` | No selected rule claims the binary's format or platform. The rule registry records per-format and per-platform claims beside the per-architecture ones; a format or platform a rule does not claim is not assessed for that rule, never silently clean. An unlinked COFF object has this reason unless the rules were [selected explicitly](#coff-objects). Each selected rule that does not claim the platform also gets one `rule` entry with this reason. |
| `no-cfg` | The function has no control-flow graph. |
| `budget-exhausted` | A work limit was reached. |
| `decoder-disagreement` | The engine could not decode the function's or a cold fragment's bytes with nyxstone (its `decode failure` reason). A cross-check between two decoders would be a second producer. |
| `unsupported-instruction` | A rule or parser met an instruction it cannot model (`UNSUPPORTED_INSTRUCTION_REASON` in `blint.lib.memsafe.isa.model`). A function with a not-parsed instruction is never partially assessed. |
| `analysis-error` | A rule raised an error on the function. The error is in `detail` and in the log; the function is not counted as clean. |
| `crosses-code-range` | The function's decoded extent crosses a boundary between the code range kinds of a hybrid ARM64EC or ARM64X image, so no single architecture owns its bytes. It is named in `disassembly_skipped_functions` at parse time and never decoded with one architecture. |
| `outside-code-range` | The function of a hybrid ARM64EC or ARM64X image starts at an address no CHPE code range covers, so the image itself names no instruction set for it. It is named in `disassembly_skipped_functions` at parse time like `crosses-code-range`. |
| `device-code` | A binary-level note, not a whole-binary verdict: the binary carries GPU device code (a CUDA fatbin container, a clang offload bundle or offload image, a SPIR-V module, or an ELF object of the CUDA or AMDGPU machine type), which is identified in the metadata's `gpu_code_objects` and not analysed. The host functions beside it are assessed as usual, so this entry may sit beside per-function entries, which no other binary-level reason may do. |

When the binary as a whole is not assessed, a binary-level entry replaces the
per-function entries and `functions_analysed` is 0. Such an entry counts once
under its reason in `not_assessed_counts`. Otherwise `functions_analysed` plus
the function-level entries equals `functions_known`; the `device-code` note
never takes part in that arithmetic, because it says nothing about the host
functions.

### Address-taken functions

A function whose address is stored, passed or compared can be the target of an
indirect call, so a build with landing pads gives it one. For ELF files
`landing_pads.address_taken` says how many such functions were disassembled
(`functions`) and where their addresses were found: in a dynamic relocation
(`relocations`), in a data word of a position-fixed executable, which has no
relocations for its tables (`data`), or in an instruction (`instructions`). An
address found in two places counts in both. Of these functions, the ratio
counts those that the engine finished analysing, so `out_of` can be smaller.

An address counts only when it is exactly the start of a known function. The
target of a direct call or jump does not count. The instructions read are
`lea` with an instruction-relative or absolute operand on x86, on i386 also one
relative to the global offset table, `adrp` with `add` and `adr` on AArch64,
and `auipc` or `lui` with `addi` on RISC-V. In position-fixed x86 code the
immediates of `mov`, `push` and pointer-sized `cmp` count too. The PLT, the
functions of the C runtime start files (by place, so in stripped files as
well), `.cold` fragments and jump tables are left out.

Some cases are not covered. In a position-fixed executable a number that is
passed like a pointer and equals the start of a function counts as its address.
An AArch64 or RISC-V pair split across a branch that control does not fall
through is missed, and so is an address that is computed at run time. The
`IRELATIVE` relocations of statically linked programs are not read. Relocatable
files such as kernel modules have no addresses yet, so none of their functions
count.

## WebAssembly modules and the meaning of a defect

A WebAssembly module has none of the runtime defenses a native ELF or PE
build can lean on inside its linear memory. There is no NX: writable
data stays executable-reachable, and more importantly every byte of
linear memory the module can address, its stack, its heap and its
constant data included, sits in one flat, always-readable and
always-writable region with no guard pages between them. There is no
ASLR: addresses inside linear memory are deterministic across runs and
across engines, so a defect that corrupts memory reaches the byte it
aims for every time. A stack-buffer overflow in a module that was not
linked `--stack-first` (blint reports the placement in
`wasm_posture.stack_placement`) can run straight into the module's
own data and heap instead of trapping, and the corrupted value is as
exploitable as in native code. The engine's structured control flow and
its checked `call_indirect` bound the forward edge, but they say nothing
about memory safety: the published attacks on real wasm binaries are
ordinary C and C++ memory errors inside linear memory. See Lehmann,
Kinder and Pradel, "Everything Old is New Again: Binary Security of
WebAssembly", USENIX Security 2020, which measured the absence of these
defenses in shipped modules. A module whose posture block reports a
shipped sanitizer, `SAFE_HEAP` instrumentation or a trap-only UBSan
build carries instrumentation that belongs in a debug build; those
facts are reported, never counted as defects.

## The rules

Every detector reads the engine's settled states from the whole-binary pass
(function summaries over the API-summary table), never an analysed function's
name. Library behaviour comes from imports, symbols naming library functions,
the API table in `blint/data/memsafe/apis.yml`, and inferred function
summaries. The pass runs once per binary or slice, only when a selected rule
needs it, and its work is charged to the same budgets. A function the pass
did not converge on, or could not build a CFG for, is not assessed with its
reason and no detector runs on it.

Each rule claims specific architectures. An unclaimed architecture is
recorded as not assessed for that rule. The default-on rules claim x86-64,
AArch64 and ARM32; the rules that ship disabled keep the x86-64
and AArch64 pair their gate measured first. i386 and MIPS64 stay
unclaimed: i386 failed the gate in its measurement, and RISC-V 64 and
MIPS64 have no hand-read precision sample. The engine pass itself runs on
all six modelled architectures.

| Rule | CWE | Confidence | Default | Precision (subset gate) |
| ---- | --- | ---------- | ------- | ----------------------- |
| `BLINT-MS-COPY-001` | 121, 122, 787 | high | off | 100% (76 findings) |
| `BLINT-MS-COPY-002` | 121, 787 | high | on | 100% (42 findings) |
| `BLINT-MS-COPY-003` | 120 | medium | off | 78% (98 findings) |
| `BLINT-MS-COPY-004` | 805 | medium | off | 50% (32 findings) |
| `BLINT-MS-STR-001` | 131 | high | on | 100% (50 findings) |
| `BLINT-MS-STR-002` | 170 | medium | off | 100% (20 findings) |
| `BLINT-MS-SIZE-001` | 467 | medium | off | 100% (1 findings) |
| `BLINT-MS-COPY-005` | 475 | high | off | 100% (44 findings) |
| `BLINT-MS-RET-001` | 787 | high | off | 100% (36 findings) |
| `BLINT-MS-RET-002` | 252 | medium | on | 100% (24 findings) |
| `BLINT-MS-UNINIT-002` | 457 | medium | on | 100% (10 findings) |
| `BLINT-MS-NULL-002` | 690 | medium | off | 100% (52 findings) |
| `BLINT-MS-NULL-003` | 253 | high | on | 100% (10 findings) |
| `BLINT-MS-FMT-002` | 685 | low | off | 63% (16 findings) |
| `BLINT-MS-STACK-002` | 562, 825 | high | off | 48% (124 findings) |
| `BLINT-MS-STACK-003` | 770 | high | off | 95% (44 findings) |
| `BLINT-MS-UNINIT-001` | 457, 908 | low | off | 2% (507 findings) |
| `BLINT-MS-FD-001` | 416, 415 | high | off | 56% (36 findings) |
| `BLINT-MS-FD-002` | 672, 1341 | medium | off | 91% (22 findings) |
| `BLINT-MS-HEAP-007` | 416, 415 | medium | off | 56% (18 findings) |
| `BLINT-MS-HEAP-008` | 401 | high/low | off | 13% (32 findings) |
| `BLINT-MS-IDX-003` | 122, 787, 125 | high | on | 100% (10 findings) |
| `BLINT-MS-IDX-004` | 129, 839 | medium | off | 8% (364 findings) |
| `BLINT-MS-INT-004` | 789 | medium | off | 30% (80 findings) |
| `BLINT-MS-PTR-001` | 822 | low | off | 10% (98 findings) |
| `BLINT-MS-PTR-002` | 469 | medium | off | 50% (24 findings) |
| `BLINT-MS-API-001` | 242 | low (info) | on (review) | counted apart |
| `BLINT-MS-API-002` | 676 | low (info) | on (review) | counted apart |
| `BLINT-MS-HEAP-001` | 416 | high | off | 71% (62 findings) |
| `BLINT-MS-HEAP-002` | 415 | high | off | 100% (8 findings) |
| `BLINT-MS-HEAP-003` | 590 | high | off | 73% (88 findings) |
| `BLINT-MS-HEAP-004` | 761 | high | on | 100% (10 findings) |
| `BLINT-MS-HEAP-005` | 762 | high | on | 100% (46 findings) |
| `BLINT-MS-HEAP-006` | 401 | medium | off | 75% (16 findings) |
| `BLINT-MS-NULL-001` | 690 | medium | off | 19% (62 findings) |
| `BLINT-MS-FMT-001` | 134 | medium | off | 100% (132 findings) |
| `BLINT-MS-INT-001` | 190, 680 | medium | off | 64% (28 findings) |
| `BLINT-MS-INT-002` | 195 | medium | off | 100% (10 findings) |
| `BLINT-MS-INT-003` | 197 | medium | off | 100% (6 findings) |
| `BLINT-MS-IDX-001` | 129, 787, 125 | medium | off | 86% (43 findings) |
| `BLINT-MS-IDX-002` | 193 | low | off | no findings on the subset |
| `BLINT-MS-STACK-001` | 789, 770 | medium | off | 67% (42 findings) |

Rules also claim binary formats beside architectures (`formats` on the
registry entry: `elf`, `pe`, `macho`, `coff`, `wasm`, `dex`). Every production rule
registers `elf`, `pe` and `macho`, the formats its tier-1 corpus and platform
tables measured; WebAssembly and Dalvik binaries have no native instruction
model and are recorded with `unknown-architecture` before a rule runs. A
binary whose format no selected rule claims records its functions with
`platform-not-claimed` rather than clean, the same way an unclaimed
architecture records `unknown-architecture`.

The format alone does not say which platform's contracts a binary was built
for, so the registry also keys claims by platform (`platforms` on the
registry entry): `elf-linux`, `elf-android`, `pe-windows`, `macho-apple` and
`coff-windows`.
An ELF file is `elf-android` when blint reads Android targeting from it
(`.note.android.ident` or bionic's `/system/bin/linker` interpreter) and
`elf-linux` otherwise. A default-on rule claims only the platforms it has a
measured precision on: `elf-linux`, `pe-windows` and `macho-apple`. Android
has no precision arm, so on an Android ELF every default-on rule is recorded
as a `rule` entry with `platform-not-claimed` and the detail `no measured
precision on elf-android`, and a function no selected rule claims there is
recorded with the same reason. Rules off by default claim every platform,
since they are only run when asked for. An unlinked COFF object is stricter:
no rule claims `coff-windows` until a user names it.

#### COFF objects

An object file is recorded as not assessed by default, because no rule has a
measured precision on objects. `--memory-safety-rules` is the way to run the
rules on one anyway: a rule that the option names, by its id or through `all`,
runs on x86-64 and ARM64 objects. `default` does not, and in
`default,BLINT-MS-INT-001` only the rule with an id runs; each of the others gets
a `rule` entry with `platform-not-claimed`. An object for another machine, i386,
ARM64EC and ARM64X among them, stays not assessed whatever is selected, and the
entry's detail names the machine.

```bash
blint -i payload.x64.o -o reports --memory-safety --memory-safety-rules all
```

The analysis reads the object in the same in-memory layout as the
[disassembly](./DISASSEMBLE.md#coff-object-files), with its relocations applied.
Nothing in an object has an address, so the output names places instead:

- `address`, `start` and `function_start` are null, and a `section_location` (or
  `function_section_location`) object has the `section`, its `section_index`,
  the `section_offset`, and the `synthetic_address` under which the metadata's
  `disassembled_functions` lists the same instruction.
- An instruction in a trace has the import's name or `.text[1]+0x24` (the
  section, its number and the offset) in place of each operand that a relocation
  fills in. `imagerel(...)` is an address relative to the image base,
  `secrel(...)` an offset into the linked section and `section(...)` its number.
  ARM64 code builds an address from two instructions, so `page(...)` is the 4 KiB
  page of the place and `pageoffset(...)` its low 12 bits; `secrel_low(...)` and
  `secrel_high(...)` are the halves of an offset into the linked section. A
  branch names its target instead of the distance to it. Any other number is
  printed as the object has it.
- `source` comes from the object's own DWARF sections, once their relocations
  are applied. CodeView records in an object are not read.

What the object does not know stays unknown. The value of an undefined symbol
and the contents of a common block are never read as data. The address of a
symbol works as a pointer, but it is not a known number: a copy whose length is
such an address, which is how code reads a value that the linker sets, has an
unknown length. On ARM64 the same holds for the page and for the low 12 bits, and
the two form an address only when both belong to the same symbol. An absolute
symbol is a number and stays one, and so is a constant that `mov` and `movk`
build. Another object may
replace the default definition of a weak external symbol, so neither its
contents nor what the function does is used for the code that refers to it. The
default function itself is analysed like any other. Code that reads a
variable defined elsewhere is not taken for a call to a function of that name. A
function with a relocation that blint does not apply is not assessed, with the
reason `unsupported-instruction`. A function symbol at the end of its section
names no code and is listed as `not-disassembled`.

An ordinary undefined symbol such as `memcpy` names no library. It is matched to
the summaries of the Windows C and C++ runtimes. `MODULE$Function`, the Beacon
Object File convention, and `__imp_` names are resolved to the library and the
function first, so `MSVCRT$memcpy` is `memcpy` from `msvcrt.dll`.

An object exports nothing (blint does not read `/EXPORT` options in `.drectve`
as exports), so the parameters of its functions are not the outside input that
those of an exported DLL function are, and a rule that needs such an input
reports less on the object than on the DLL. For the same reason the ratio
`landing_pads` of an object is `not_applicable`.

### Memory-safe languages and platform contracts

Every function is attributed to a language from evidence, never from its
name or its file name: the compile unit's `DW_AT_language`, Go's pclntab,
symbol mangling, runtime markers and sections, a WASM module's producers
section, with `unknown` for a function no evidence names. The attribution is
reported in the metadata under `languages` (see [METADATA.md](./METADATA.md))
and is read by the runner for memory-safe code and for calling conventions.
A managed `.NET` assembly is recorded with its `dotnet` marker; its IL method
bodies stay outside the native function list, so no native function is
attributed to `.NET` from an empty symbol table.

Code attributed to Rust, Go or Swift is still analysed, but a finding inside
it is reported only when one of two things holds. Either the defect involves a
crossing from the memory-safe side into C or C++ (the sink is a C function
reached through it, or the C side writes through a pointer the safe side
passed), or it is a raw-pointer store or load that the language's own check
did not cover: no dominating bounds-check branch to the language's panic or
trap function (`panic_bounds_check`, Go's `runtime.panic*` family, Swift's
`_assertionFailure` or `brk`/`ud2`) reaches the access. Findings in C or C++
code linked into a Rust or Go binary are reported like any other C code. The
suppressed findings are listed under `suppressed` in the output file with the
rule, address, function, language and reason; they are never silently
dropped. When the defect is reached from the memory-safe side, the trace
carries a `crossing` step naming the caller, the callee, the call instruction
and its address; a cgo call records the C wrapper `runtime.cgocall` or
`crosscall2` reaches.

Several limits keep that suppression from hiding C defects. A symbol name
prefix such as `rust_` or `swift_` never marks a function as memory-safe
code; only DWARF, Go's pclntab or the language's mangling does. The panic
functions that count as a language check are the bounds-check panics only,
and a call to one is recognised through its GOT relocation as well as a
direct call. A check suppresses a store only when its branch dominates the
store, branches to a bounds-check panic, and compares a value that shares
its source with the store's index. Across a call, the Swift error register
(`x21` on arm64, `r12` on x86-64) is not preserved, and neither are the
Swift and Go ABIInternal return registers. When a binary has both
`.eh_frame` and `.debug_frame` (Go code in a cgo binary), the `.debug_frame`
FDEs are read too, so Go functions get their frame records.

The engine knows the calling convention of the function it analyses or
records it as `abi-not-modelled`. Go functions use ABIInternal (integer
arguments in `rax, rbx, rcx, rdi, rsi, r8, r9, r10, r11` on amd64 and
`x0`-`x15` on arm64, with `r14`/`x28` holding the goroutine pointer) except
the stack-based `.abi0` wrappers; Swift functions use the Swift convention
that keeps `self` in `r13`/`x20` and the error result in `r12`/`x21`; Rust
uses the C ABI. RISC-V 64 is modelled and assessed like the other modelled
architectures rather than borrowing another
model.

Platform runtimes and families are part of the API table and the engine:

- **Windows.** `__security_check_cookie`, `__security_init_cookie` and
  `__GSHandlerCheck` are modelled, with `__report_gsfailure` and
  `__report_rangecheckfailure` terminating the failure path rather than a
  defect path. The x64 `.pdata`/`.xdata` unwind codes give the frame's stack
  allocation and saved-register slots for frame recovery. The CRT and UCRT
  allocation families are separate families in the table:
  `malloc`/`free` from `msvcrt.dll` and the UCRT,
  `_aligned_malloc`/`_aligned_free`, `HeapAlloc`/`HeapFree`,
  `LocalAlloc`/`LocalFree`, `GlobalAlloc`/`GlobalFree`,
  `VirtualAlloc`/`VirtualFree`, `CoTaskMemAlloc`/`CoTaskMemFree` and
  `SysAllocString`/`SysFreeString`. `LocalAlloc` and `GlobalAlloc` share
  the `local` family, because Microsoft's "Global and Local Functions" page
  says the two sets are the same on 32-bit and 64-bit Windows and either
  free releases either allocation. `LocalFree` and `GlobalFree` accept NULL
  (the `LocalFree` page says a NULL handle is ignored), so an unchecked
  `LocalFree(LocalAlloc(...))` is not a NULL defect. The heap rules and
  `BLINT-MS-HEAP-005` read a release as a free when its family is one of the
  heap families: `malloc`, `new`, `new_array`, `heap`, `aligned_malloc`,
  `cotaskmem`, `glib`, `local`, `olestring` (BSTR), `virtual`, `swift` and
  `objc`. `VirtualFree` frees only with `MEM_RELEASE` (0x8000) as its third
  argument; `MEM_DECOMMIT` keeps the reservation and is not a free. So a
  `HeapAlloc` block passed to `LocalFree`, a `LocalAlloc` block passed to
  `HeapFree` and a BSTR passed to `LocalFree` are `HEAP-005`, and a second
  `LocalFree` or `VirtualFree(p, 0, MEM_RELEASE)` of the same block is
  `HEAP-002`. The Windows system DLL entries
  (kernel32, ntdll, ole32, oleaut32, ws2_32) are the `win32` family, which
  every PE reads, so they apply to a binary that links its C runtime
  statically (MSVC `/MT`) or links none. An import call through a register
  the slot was loaded into keeps its name after an earlier call when the
  register is one the binary's convention preserves (`mov rbx, [rip+slot]`
  followed by two `call rbx`; on Windows x64 `rdi` and `rsi` too), through a
  register copy, and in a tail jump that reads the slot (`jmp [rip+slot]`).
  The MSVC and mingw CRTs compile `sprintf`, `snprintf`, `vsprintf`,
  `vsnprintf` and `sscanf` as local wrappers around the UCRT's
  `__stdio_common_vsprintf` and `__stdio_common_vsscanf`. A local function
  that passes its own buffer, count (or `(size_t)-1`), format and va_list
  straight to one of those, or that calls such a wrapper with its own
  buffer, count and format and a va_list over its own variadic arguments, or
  that calls the entry point itself with such a va_list (mingw-w64's
  `snprintf` and `sscanf`), is read as the library function it stands for, so its callers get the same
  copy, overlap and format checks as an imported `sprintf`. Where a call to
  a local function is not one of those shapes, `BLINT-MS-COPY-002` also
  reads the callee's own summary: a write bounded by an argument length
  larger than the destination is reported at the call. MSVC gives a leaf
  function no `.pdata` entry, and a DLL without exports or symbols then
  names no start for it. Code in the gaps between `.pdata` extents that
  follows `int3` (x64) or `udf #0` (ARM64) padding and ends in a return or
  jump is discovered as a function (listed in `discovered_functions` with
  source `pdata-gap`); an `int3` inside a
  function after a call that does not return does not split it. MSVC ARM64
  shrink-wraps functions into contiguous `.pdata` entries whose later
  fragments have no prolog of their own (a packed `PACKED_FRAGMENT` entry,
  or unpacked prolog codes that reach `end_c` before `end`); a fragment that
  starts where the previous entry ends is joined to it, marked
  `fragment_of` in the `exceptions` metadata, and the first entry gets a
  `function_length` covering the whole function. The `_s` secure CRT functions
  carry their destination-size argument as a write limit, so a length above
  it reads as a refused call rather than a write; the copy rules do not
  read the `_s` names yet, so no `_s` call produces a copy finding. The IRP
  fields of a Windows driver dispatch routine
  (`AssociatedIrp.SystemBuffer` at `0x18` on x64/ARM64 and `0x0C` on x86,
  `UserBuffer` at `0x70`/`0x3C`, `Tail.Overlay.CurrentStackLocation` at
  `0xB8`/`0x60`, and in the stack location `OutputBufferLength`,
  `InputBufferLength`, `IoControlCode` and `Type3InputBuffer` at `0x08`,
  `0x10`, `0x18` and `0x20` on x64/ARM64 and at `0x04`, `0x08`, `0x0C` and
  `0x10` on x86) are input sources, per WDK `wdm.h`. The stack-location
  members after the first carry `POINTER_ALIGNMENT`, which is eight bytes
  on 64-bit Windows, and the x86 structure is packed to four bytes.
- **Apple.** arm64e authenticated stubs in `__auth_stubs` (and their
  pointers in `__auth_got`) resolve to the same import names as plain stubs
  and, like `__stubs` and `__stub_helper`, are linker trampolines that are
  never listed or analysed as functions. The compact unwind table ends with
  a sentinel entry one byte past the end of `__text`; it is not a function
  either, and the last real function ends at the end of `__text`. A path
  through a block that ends in a trap with no successor (the `brk #0xc471`
  an arm64e epilogue reaches when authentication fails, `ud2`, `brk` after
  a call that does not return) ends there and is not counted as a dropped
  path, so the authenticated tail `b _free` after `autibsp`, `eor`, `tbz`
  and `brk` is read like the arm64 tail branch,
  and the operand model decodes the PAC forms (`pacibsp`, `autibsp`,
  `retab`, `blraa`, `blraaz`, `braa`, `braaz`, `pacda`, `autda`, `paciza`)
  with their target registers. Objective-C message sends resolve selectors
  from `__objc_selrefs`: sends through `objc_msgSend` and the linker's
  `objc_msgSend$<selector>` stubs to `alloc`, `copy`, `release`, `dealloc`
  and `autorelease` take those selector contracts. `release` drops one
  reference and is not a deallocation, because manual reference counting
  releases a pointer once per `retain` and the object stays valid while
  another reference holds it; only `dealloc` frees. An unknown selector and
  `objc_msgSend_stret` stay conservative, and `objc_msgSendSuper2` only
  summarises allocation selectors because its first argument is the
  `objc_super` structure. The Swift runtime allocation calls
  `swift_allocObject` and `swift_slowAlloc` and the deallocation
  `swift_slowDealloc` carry their own `swift` family, and an Objective-C
  `alloc` and `dealloc` the `objc` family, so either paired with `free` is
  `HEAP-005` and a second `swift_slowDealloc` is `HEAP-002`; the allocations never
  return NULL, because `swift_slowAlloc` crashes when the allocator fails.
  `swift_retain` and `swift_release` change the reference count and are
  conservative calls, not allocations or deallocations. A Mach-O slice with
  `LC_ENCRYPTION_INFO` or `LC_ENCRYPTION_INFO_64` `cryptid` not zero is not
  decoded; every known function is listed as `encrypted-text`. The other
  slices of a universal file are decoded and analysed under their own
  architectures whether the encrypted slice is the primary one or not.
- **Android.** bionic's FORTIFY variants are in the table with the object-size
  argument positions bionic's `bits/fortify` headers declare, which differ
  from glibc's for `__fgets_chk` (stream at 2, object size at 3) and
  `__fread_chk` (stream at 3, object size at 4); the rest of the exported
  `_chk` family (`__write_chk`, `__pwrite_chk`, `__readlinkat_chk`,
  `__sendto_chk`, `__poll_chk`, `__ppoll_chk`, `__memchr_chk`,
  `__memrchr_chk`, `__strrchr_chk`, `__stpcpy_chk`, `__stpncpy_chk`,
  `__mempcpy_chk`, `__strlcpy_chk`, `__strlcat_chk`, `__FD_SET_chk`,
  `__FD_CLR_chk`, `__FD_ISSET_chk`) is recorded with its own positions and
  citations. Scudo is bionic's allocator from Android 11 and stays in the
  `malloc` family.

Precision is the gate's per-rule precision over the committed subset (both
stripped states, every build), excluding the two API reviews, which are
counted apart everywhere. A rule that is off by default says why in its
`precision_note` in the output file.

#### Per-platform claims and measured precision

The default-on rules claim x86-64, AArch64 and ARM32 on Linux, and
x86-64 and AArch64 on the Windows PE (mingw and MSVC) and on macOS (arm64,
arm64e and x86-64) tier-1 builds at both optimisation levels, plain and
stripped. The Windows PE, macOS and Android columns count the findings of
those tier-1 builds, every one of which matched a labelled line with no
negative-control hit; a rule with no finding there is marked `no
findings`.

The precision-arms column is the hand-read review of real binaries:
Debian (amd64, arm64, armhf), Alpine, Fedora, Homebrew and Windows
(x86-64 and arm64) packages, scanned with the shipped defaults (medium
confidence, budgets of 20000 and 2000000 instructions). Each finding was
read against the disassembly and, where known, the upstream source. Every
rule that produced a wrong finding there ships disabled; the rules still
on produced no finding on those binaries, so their precision rests on the
tier-1 measurement. The corpus also carries Android precision arms (three
F-Droid packages' native libraries, see its README), but no Android sample
has been read, so no rule claims `elf-android` and an Android binary
records each of them as not assessed with `platform-not-claimed`.

| Rule | Windows PE | macOS | Android | Precision arms | Default |
| ---- | ---------- | ----- | ------- | -------------- | ------- |
| `BLINT-MS-COPY-001` | 100% (18) | 100% (36) | 100% (16) | 0 of 8 correct | off |
| `BLINT-MS-COPY-002` | 100% (32) | 100% (36) | 100% (24) | no findings | on |
| `BLINT-MS-COPY-005` | 100% (4) | 100% (24) | 100% (16) | 0 of 1 correct | off |
| `BLINT-MS-STR-001` | 100% (6) | 100% (12) | 100% (8) | no findings | on |
| `BLINT-MS-RET-001` | no findings | 100% (12) | 100% (8) | 0 of 10 correct | off |
| `BLINT-MS-RET-002` | 100% (8) | 100% (12) | 100% (8) | no findings | on |
| `BLINT-MS-UNINIT-002` | no findings | 100% (12) | 100% (8) | no findings | on |
| `BLINT-MS-NULL-002` | 100% (16) | 100% (12) | 100% (8) | 0 of 3 read correct (10 findings) | off |
| `BLINT-MS-NULL-003` | no findings | 100% (12) | 100% (8) | no findings | on |
| `BLINT-MS-STACK-003` | 100% (16) | 100% (12) | 100% (8) | 6 of 10 correct | off |
| `BLINT-MS-IDX-003` | 100% (12) | 100% (6) | 100% (4) | no findings | on |
| `BLINT-MS-HEAP-002` | no findings | no findings | no findings | 0 of 2 correct | off |
| `BLINT-MS-HEAP-004` | 100% (10) | 100% (6) | 100% (4) | no findings | on |
| `BLINT-MS-HEAP-005` | no findings | 100% (36) | 100% (24) | no findings | on |
| `BLINT-MS-API-001` | counted apart | counted apart | counted apart | counted apart | on (review) |
| `BLINT-MS-API-002` | counted apart | counted apart | counted apart | counted apart | on (review) |

`i386` is modelled by the engine but is not claimed by the default-on rules
(its gate measurement failed in the earlier package), and MIPS64 has no
precision arm, so the Android armv7-era and Windows i386 tier-1 builds are
recorded as `unknown-architecture` rather than silently clean. The platform
parity test (`tests/test_memsafe_platform_parity.py`, corpus checkout only)
compares each platform's findings with the Linux build of the same fixture
and names every difference with its reason. The ones left are differences in
the binaries, not in the detectors: operator new and delete linked as local
code over `malloc` and `free` (MSVC and mingw), constant-size copies the
compiler inlined, C library calls that mingw links as local routines, the
MSVC `/MT` builds where the whole C runtime is local code with no import
name or symbol, MSVC `/Od` format literals in writable `.data`, a store that
the MSVC line table attributes to the next line, accesses the Linux build
optimised away, and the Mach-O and PE direct binding of the `bin06` helper
call that ELF interposition leaves unresolved. Leaf functions without
`.pdata`, shrink-wrapped ARM64 `.pdata` fragments and the CRT stdio
wrappers no longer cause differences.

### Copies: COPY-001 to COPY-004

`COPY-001` fires when the smallest length a copy can write exceeds the
destination's proven bound: the frame object's extent when the access
partition and the debug information agree on it, otherwise the
saved-register distance; a data object's symbol extent or section bound; or
a heap allocation's constant size. A pointer into a verified object is
bounded by that object. FORTIFY calls whose constant length exceeds their
constant object-size argument fire the same way; both are read as unsigned
`size_t`, and an object size of all ones (`__builtin_object_size`'s
"unknown", which `-O0` builds pass on) bounds nothing. Copies the compiler
inlined (vector stores of loaded registers, `rep movsb`) count at their
total width. A summarised helper called with an over-long exact length
fires at the caller, with both functions named in the trace.

`COPY-002` is the same proof for size-argument calls: `snprintf`, `fgets`,
`read`, `recv`, `readlink`, `strncpy` and `strncat` with a constant size
larger than the destination's proven extent.

`COPY-003` (off by default) reports unbounded copies (`strcpy`, `strcat`,
`sprintf`, `vsprintf`, `scanf("%s")` without a width, `gets`) into a fixed
frame or data object from a source that is not a constant string proven to
fit in immutable bytes. `COPY-004` (off by default) reports a copy length
measured from the source string by a preceding `strlen`, followed back
through registers and frame slots.

None of the copy rules reports a loop that copies one element at a time at a
computed offset as an inlined copy, and none rests on a guessed object
boundary: a single-source extent falls back to the saved-register bound.

### Reviews: API-001 and API-002

`API-001` reports a call to `gets`. `API-002` reports a call to a function on
the Microsoft SDL banned list (`banned.h`, SDL 6.0), keeping the required
and recommended tiers apart in the title. Both are reviews at info severity
and low confidence: a report that a binary calls the function, not that the
call overflows. They are excluded from detector precision in the gate, the
scorer output and here. Run with `--min-confidence low` to see them.

### Heap state: HEAP-001 to HEAP-006

`HEAP-001` and `HEAP-002` use must-information only, from enumerating the
function's paths with the replay entry points: a use or a second free is
reported only when the same object was freed on every enumerated path
reaching it. A pointer freed on some paths only, freed by a callee whose
summary frees on some paths only (`may_frees`), or reset to `NULL` after
the free is not reported. `realloc` moves the old block and does not free
it for these rules. A heap object is named by its allocation site, so once
a site has allocated twice on a path (a loop filling an array, say) a
pointer from it may be either block, and frees and uses through it are not
reported from there on. When the path enumeration is not exhaustive the
rules stay silent for that function.

Where the settled state has lost a pointer's identity, the heap rules and
`HEAP-005` recover the call that produced it from the argument's
definition chain. That walk answers only when every path to the call
reaches the same definition: at a join it follows each predecessor, and it
carries a frame slot across a call only when the engine's own state shows
the callee left the slot alone (a callee handed the slot's address may
replace the pointer). The linear listing order is never read as a path.

`HEAP-003` reports freeing a frame or data address (including a string
literal, and a `realloc` of one) from the settled pointer at the call.
`HEAP-004` reports freeing a heap allocation's address plus a non-zero
constant offset. The engine does not narrow pointer equality, so a free
guarded by a compare of two addresses in the same object
(`if (s->p != s->buf) free(s->p)`, the inline-buffer idiom) still sees the
interior address on the freeing edge; `HEAP-003` and `HEAP-004` stay silent
when such a compare guards the call on every path. A test against NULL reads
one address and is not that guard. `HEAP-005` reports a deallocation from a different
allocator family than the allocation: families come from the API summaries
and the Itanium and MSVC operator new/delete spellings (sized and aligned
forms included), from summarised local allocators and frees, and
header-prefixed allocators (`return p + k`) are their own family keyed by
the prefix width, paired with a free that steps back over the same width.
`HEAP-006` (off by default) reports `p = realloc(p, n)` where the result is
stored back to the only slot holding the old pointer; a second reference
held elsewhere stays silent.

### Unchecked allocations and formats: NULL-001 and FMT-001

`NULL-001` (off by default) reports a dereference of an allocation result
that may be NULL before any comparison of the result itself with zero
reaches it on every path. The guard proof is by dominators over the settled
blocks: the comparing branch must dominate the use, and the use must stay
reachable when the zero edge is removed. A guard on a copy of the pointer
counts; a guard on another value, and (on 64-bit targets) a compare of only
the low half, does not. On 32-bit targets a pointer-width compare in one
register is a guard. An i386 call whose stack pointer the engine lost has
no argument readings and therefore no finding.

`FMT-001` (off by default; published format-string detectors measured
single-digit precision on real binaries, so the hand-read sample decides)
reports a format argument that comes from a parameter of an exported
function, from writable memory, or from the heap, at a format-taking call
or through a function summarised as passing its parameter as a format. A
format in immutable bytes (read-only data, RELRO and `.got` words with no
pending non-relative relocation, as `immutable_bytes` decides) or chosen
between constants is silent. A format passed through a variadic wrapper is
reported at the wrapper's callers, not inside the wrapper.

### Integers, indexes and stack allocations: INT, IDX, STACK

These ship disabled until their gates pass per optimisation level.
`INT-001` reports an allocation size computed by multiplication, shift or
addition on a parameter with no dominating limit or overflow-flag check,
where the same allocation reaches a copy. `calloc` and a checked
`__builtin_mul_overflow` result are silent. `INT-002` reports a signed
length narrowed only from above reaching a size argument. `INT-003` reports
a length truncated for an allocation and used whole for the copy.
`IDX-001` reports a load or store whose proven index range leaves a frame
or data object, a terminator written at the full count of a call that
fills the object (`n = fread(b, 1, sizeof b, f); b[n] = 0`), and an index
that is the unchecked length of a string the caller passed
(`char b[16]; b[strlen(s)] = 0`); the length of the indexed string itself
(`s[strlen(s)] = 0`) stays inside it. `IDX-002` (low confidence) reports a
loop index whose range reaches exactly one past a verified object. Neither
reports a computed index whose upper end is only what its type can hold, such
as `(uint16_t)(n - 100 * q)`; a mask or comparison in the code still counts
as a limit, and an unchecked parameter is still reported. `STACK-001` reports `alloca` or
a variable-length array sized by a parameter or input with no dominating
upper-bound compare. An index counts as bounded by any comparison that
excludes its negative values on the path that reaches the access: a signed test against zero, an unsigned
comparison (`cmp w0, #9` with `b.hi`), a sign-bit test, a mask test, a
conditional compare chain, or the same test made in a local helper the
index was handed to. A bound on a register also holds for the frame slot
it was loaded from or stored to, and for the register it was copied or
offset from, until either changes. Disassembler fragment functions that
start inside another function are skipped by these rules: their entry
state proves nothing.

### Defects through helpers

The families above compose through the function summaries: a copy wrapper
called with a length larger than the caller's buffer, a free through a
destroy function followed by a use, a format passed through a logging
wrapper, and an allocation wrapper whose result is used unchecked. A
summary applies only when the call is bound to the local definition: a
direct call, or a stub call whose symbol cannot be preempted (protected or
hidden visibility, symbolic binding, or an executable). A default-visibility
shared-object PLT call stays conservative, so defects through such helpers
in shared objects are missed by design. Interprocedural traces name both
functions.

### Strings, sizes and overlaps: STR-001, STR-002, SIZE-001, COPY-005

`STR-001` follows an allocation's size argument back through the
all-paths definition chain to a `strlen` of the same string a later
copy writes into the allocation, with no adjustment on the chain, so
`strlen(s) + 1` stays silent. Only a copy that writes the terminator
counts: `strcpy`, `stpcpy`, `strcat`, a `sprintf` whose unbounded `%s`
is the measured string, or a `memcpy`, `memmove`, `strncpy` or
`stpncpy` whose length is proven at least `strlen + 1`. A
length-prefixed `malloc(len); memcpy(p, s, len)` writes no terminator
and stays silent. `STR-002` walks the enumerated paths of a function: a
buffer filled by `strncpy` at the whole of its proven extent, by
`_snprintf` or `_vsnprintf` (which write no terminator when the text does
not fit) without a look at their result, or by
`read`, `recv`, `recvfrom`, `pread` or `readlink`, then read as a
string on that path (by `strlen` and its kin, or by a callee whose
summary reads a string) with no terminating store of zero, no
`memset` of zero covering a byte past the longest fill, and no
terminating call in between. A helper the binary defines is read for
its string and terminator facts even when its call is interposable,
because the facts come from the code compiled here; the memory
effect of such a call stays conservative. `SIZE-001` fires where a
copy or fill size is exactly the pointer width and the destination's
proven extent (a verified frame extent, a debug-info local, a symbol
extent or an allocation size) is larger: the compiler inlines most
labelled shapes into pointer-width loads and stores, which read like
correct field copies, so the rule covers the call form and ships
disabled. `COPY-005` reports a `memcpy`, `strcpy`, `strncpy` or
formatted write whose source and destination are proven into the
same object at proven offsets whose ranges overlap. A global is
identified by the sized symbol that holds the address, never by the
page an AArch64 `adrp` loads, so two globals on one page are two
objects, and a global with no symbol is of unknown origin. At
different offsets the rule needs a proven minimum length larger than
the distance, so `strcpy(t->a, t->b)` between struct members and a
`memcpy` of unknown length stay silent; `memmove` never fires, and
copies between objects of unknown origin stay silent. STR-001
claims x86-64, AArch64 and ARM32; STR-002, SIZE-001 and COPY-005 keep the
x86-64 and AArch64 pair.

### Return values and contracts: RET, UNINIT-002, NULL-002, NULL-003, FMT-002

The contracts come from the API table: which calls return a count
that can exceed the buffer (`snprintf` truncates), which fail
negative (`read` and its kin), which return NULL, and which fail as
`MAP_FAILED` (`mmap`). `RET-001` and `RET-002` follow a result to
the offset, index or length it reaches through moves, slot
round-trips and one or two arithmetic steps, and stay silent when a
dominating branch compares the result or a value derived from it:
a sign test, a `subs` self-compare, a conditional compare, a
conditional select fed by the compare, and a test-bit branch all
count, as does a compare of a copy of the pointer. A chain that
merely crosses a call in an untouched caller-saved register does
not count as derivation. `UNINIT-002` walks the enumerated paths
from a scanf call to a load of its output slot with no store in
between and no test of the result, a conditional select of zero on
the unchecked edge counting as the test. `NULL-002` covers the
may-NULL library returns that are not allocations (`getenv`,
`strchr`, `realpath`, `dlopen` and their kin; allocations are
`NULL-001`'s ground), counting only uses at positions the callee's
entry names. `NULL-003` reports an `mmap` result compared with zero
at pointer width where a use follows on the non-zero edge; a
`MAP_FAILED` compare is silent. `FMT-002` counts integer and
floating variadic arguments separately (floating conversions use
the FP argument registers), counting a register as set when the
call's own block, a spill in the entry block, or a dominating block
writes it, and staying silent when a non-dominating reaching path
might have written it; long-double conversions are not counted.
RET-002, UNINIT-002 and NULL-003 claim x86-64, AArch64 and ARM32;
RET-001, NULL-002 and FMT-002 ship disabled and keep the x86-64 and
AArch64 pair.

### Stack lifetimes and uninitialised reads: STACK-002, STACK-003, UNINIT-001

`STACK-002` reports a frame pointer in the return register at a
return (materialised after the last call, with no other read of the
register on the way to the ret, or reloaded from its slot through
the calls that forgot it), a frame pointer stored through a pointer
into a proven data, heap or parameter object (or through a pointer
loaded from such an object), and a frame address passed to
`putenv`, whose entry says it keeps the string. A frame address
passed to a callee whose summary does not keep it is not reported.
`STACK-003` compares the stack-pointer offset on the edges that
enter a dynamic allocation's loop with the offset on the edges that
come back around it: equal known offsets are silent (a
variable-length array restores the pointer on the back edge), and a
known different offset is a finding. The stack pointer at the
allocation itself is never compared between iterations, because the
probe loop GCC's `-fstack-clash-protection` puts in front of a
variable-length array moves it by a different amount each time. When
the offsets are unknown, a loop whose body never writes the stack
pointer from a saved value and never adds a constant back is
reported. `UNINIT-001` walks the
enumerated paths: a scalar frame slot read with no store to it on
every path, when no writing call could have filled it, and a
callee that reads through its parameter over a frame object with
an unstored byte in the read extent. All three ship
disabled and keep the x86-64 and AArch64 pair.

### Files, descriptors, realloc and leaks: FD-001, FD-002, HEAP-007, HEAP-008

The resource pairs come from the API table: `fopen`, `fdopen` and
`popen` open the file family that `fclose` and `pclose` close, and
`open`, `socket`, `accept` and `dup` return descriptors that
`close` closes. `FD-001` and `FD-002` walk the enumerated paths
with the same may discipline as the heap rules' must walk inverted:
a use, or a second close, reached on a path where the resource was
already closed, with a proven identity (an allocation site, a
parameter, or a value the definition chain ties to one producing
call) and a site that ran once on that path. A close through a
summary counts only when the summary frees on every path, a close
on one branch with the use on the other stays silent, and a close
in a loop over varying descriptors has no proven identity.
`FD-002` is reported at medium severity. `HEAP-007` fires on a
constant zero realloc size outright, and otherwise only where the
size range includes zero and the old block is then read, written
or freed on a path. `HEAP-008` reports a discarded allocation
result at high confidence (the return register overwritten, or
clobbered by the next call, before any read, except tail calls and
allocations a bound caller demonstrably consumes), and, at low
confidence, an allocation freed on some other path that reaches a
return unfreed, unreturned and unhanded on this one. All four claim
x86-64 and AArch64 today and ship disabled.

### Input-derived indexes, sizes and addresses: IDX-003, IDX-004, INT-004, PTR-001, PTR-002

The engine's `from_input` flag feeds these five rules. A value is
from input when it comes from bytes a call the API table marks as
reading from outside the process filled (`read`, `recv`, `fread`,
`fgets`, their FORTIFY forms, the `scanf` family, `getline` through
its buffer pointer, `ReadFile`; `sscanf` only when its string is
input), from a parameter of an exported function, or from `argc`
and `argv` of the program's entry function (found from
`__libc_start_main`'s first argument, `LC_MAIN` or the PE entry, not
from its name). Loads, moves, extensions, shifts, masks and
arithmetic keep the flag; only a store that must overwrite the bytes
clears a mark. The flag is a may-fact settled in a pass after the
fixed point, so it never changes the engine's states, visits or
widening. Function summaries carry input only from real input calls,
so an exported helper called internally does not taint its local
callers. `IDX-003` fires where an
access's constant offset falls at or past the constant size of the
heap allocation it walks from (`calloc` counts both arguments).
`IDX-004` fires where an index from input can step below its object. An
index computed from a parameter, such as a counter over the words of a
byte length, counts only when the code treats it as signed (a sign
extension or a signed branch); the parameter itself, scaled or moved by
a constant, always counts. It stays silent after
an unsigned dominating compare on the same value (matched across
register moves, slot reloads and entry-register copies, including a
flag-setting `subs` whose facts the engine did not keep), an unsigned
remainder (an x86 `div` remainder register, the AArch64
`udiv`/`mul`/`subs` reconstruction, or the magic-multiply
`imul`/`shr` sequence), or a mask provably inside the object.
`INT-004` fires where a heap allocation size is built
from input bytes with no dominating upper-bound compare; a pristine
parameter size stays `INT-001`'s ground. `PTR-001` fires where a
pointer value read from input bytes (a pointer-width load from
input-covered memory or an input call's result) is used as an access
base or an indirect call target with no compare against a known
object; an address built from an unknown base plus an input offset is
not one;
provenance is followed through inlined copies whose vector moves drop
the flag, and a base that reaches a function-entry argument register
is a parameter pointer, never a finding. `PTR-002` fires where a
subtraction between pointers into different objects is used as a
length or index. IDX-004, INT-004, PTR-001 and PTR-002 keep the
x86-64 and AArch64 pair, as do INT-001, IDX-001 and IDX-002. `IDX-003`
ships enabled and claims x86-64, AArch64 and ARM32; the others ship
disabled on their measured precision.

## The corpus gate

`tests/scripts/memsafe_gate.py` is the precision gate. It runs the
memory-safety pass over one build (`--build zig/linux-x86_64-gnu/plain-O2`),
over the subset under `tests/data/memory-safety` (the default), over explicit
binaries, or over a local full-corpus checkout (`--corpus DIR`), scores the
findings with `tests/scripts/memsafe_score.py` per rule, and compares them
with the committed baseline in `tests/data/memory-safety/gate-baseline.json`
(per rule, format, architecture, optimisation level and stripped state:
labels found and missed, findings, negative-control hits, functions not
assessed, and reviews counted apart). It exits non-zero on any
negative-control hit by a default-on rule, on a rise in a disabled rule's
negative-control hits over its baseline, on a default-on rule's precision
below 90%, on a fall in labels found, on a rise in findings beyond the labels
found, or on a rise in not-assessed functions. A disabled rule's measured
negative-control hits stay in the baseline so they cannot grow unnoticed; a
rule is enabled only once it has none. `--write-baseline`
refreshes the baseline; update it only in a change that explains the
movement. `--broken-memcpy` registers a test-only rule that fires on every
memcpy and requires the gate to fail on the negative controls, as a proof
the gate bites. `--cells` also prints the counts by rule, format,
architecture, optimisation level and stripped state. The corpus's
`tools/build_coff.py` writes COFF objects and the DLLs linked from them to
`out-coff` (`--arch aarch64` writes ARM64 ones to `out-coff-arm64`), either of
which `--corpus` accepts as a root of its own; the committed
baseline has no entries for objects, so pass `--baseline none` with it. The exit
code is then 1 for any hit on a negative control, because no baseline accepts
one. The gate does not run in CI; corpus tests stay behind
`BLINT_MEMSAFE_CORPUS_TESTS=1` and the `memsafe_corpus` marker.

## The operand model

`blint.lib.memsafe.isa` turns nyxstone's output into typed, frozen
`Instruction` records without adding a second decoder. Each instruction set has
its own semantics table (`x86_64` and `i386`,
`aarch64`, `arm32` for ARM/Thumb/Thumb-2, `riscv64` with the compressed
extension, `mips32` and `mips64` little and big endian, and `ppc64le`) and two
builders that fill the same record. The structured builder reads nyxstone's
structured disassembly result (`Nyxstone.disassemble_to_structured` on the
`appthreat-nyxstone` fork): instruction boundaries, the mnemonic and operand
text, the control-flow kind and flags, registers read and written with the
implicit ones, memory accesses decomposed into base, index, scale,
displacement, width and direction, resolved branch targets, the ARM condition
and IT state, and the MIPS delay slot. The semantics table layers the facts
the structured result does not carry: sign extension, MIPS partial-word
sides, x86 `rep` count registers, tag-only stores, prefetch directions, the
ARM `pc` read value, the IT mask, and PowerPC's `hi`/`lo` accumulator
registers. The text builder runs the tokenizer-based parsers over nyxstone's
printed text with the same tables; it stays as the fallback for an
installation without the structured API and as an independent check.

`decode_function_bytes` and `decode_binary_function` take a `source` keyword:
`"structured"` (the default when the installed nyxstone has
`disassemble_to_structured`), `"text"`, or `None` for the default. Every
record carries a `source` field naming the builder that filled it; the
engine cannot otherwise tell which builder ran. Instruction boundaries are
identical between the builders because both decode through the same LLVM
layer, so a function's records come from one builder and never mix. An
instruction the structured builder cannot map in full (a load or store whose
access the fork did not decompose) is recorded as `not parsed` with
`UNSUPPORTED_INSTRUCTION_REASON`, exactly as on the text path, and never
falls back to the text parser mid-function.

### Instruction fields and kinds

Every parsed `Instruction` records `address`, `size`, `bytes`, `mnemonic`,
`operand_text`, `arch`, `kind`, `regs_read`, `regs_written`, `memory`,
`immediates`, `target`, `pc_relative_target`, `noreturn` (left `None` for call
resolution to fill), `address_operand` (structured `[base + index*scale + disp]`
for address calculations such as x86 `lea` that do not read or write memory),
`conditional` (true on a call, return, jump or trap that may fall through to
the next instruction because a condition guards it), and `extras` (MIPS
`has_delay_slot`, ARM32 `condition`, `in_it_block`, `it_mask`, `isa_mode`,
`pc_value`, explicit shift modifiers, and x86 `locked`).

| Kind | Meaning |
| ---- | ------- |
| `call` | Direct call with `target` resolved to an absolute address. |
| `indirect-call` | Call through a register or memory operand (`call rax`, `blr x8`, `jalr $25`, `bctrl`). |
| `return` | Function return (`ret`, `bx lr`, `pop {..., pc}`, `jr $ra`, `blr`). |
| `jump` | Unconditional direct branch with `target` resolved. |
| `cond-branch` | Conditional branch with `target` resolved (`je`, `b.ne`, `cbz`, `beq`, `bt`/`bf`). |
| `indirect-jump` | Unconditional branch through a register, memory slot, or table (`jmp rax`, `br x16`, `tbb`, `bctr`). |
| `trap` | Architectural trap or abort instruction (`ud2`, `ud1` with operands, `int3`, `int 0x29`, `hlt`, `brk`, `udf`, `trap`, `ebreak`, `teq`, `tw`). Conditional traps (`into`, MIPS `teq`/`tne`, PowerPC `tw`/`td` with a condition) also set `conditional`. System call entries such as `svc`, `syscall` and other `int n` vectors return to the caller and stay `other`. |
| `other` | Data movement, arithmetic, logic, comparisons, atomics, SIMD/FP, and nops. |

### Register families and semantics tables

Each entry in `regs_read` and `regs_written` is a `RegisterUse(name, family,
width, implicit, high_byte, zero_extends)`. Sub-registers map to their architectural parent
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
size keywords, register width, or mnemonic suffix; `None` when the instruction
does not fix it), `direction` (`read`, `write`, `read-write`, or `prefetch` for
a hint that names an address but never accesses it and cannot fault),
`segment` (`fs`/`gs`), `writeback` (`none`, `pre`, `post`) with
`writeback_offset`, and `pc_relative_address` when addressing through `rip` or
`pc`. Further fields describe what the address arithmetic alone does not:

| Field | Meaning |
| ----- | ------- |
| `offset_register`, `offset_subtract` | The register a post-indexed access adds to (or, with `offset_subtract`, subtracts from) its base after the access. The access itself uses the base alone, so `index` stays empty. `offset_subtract` also marks `-Rm` in ARM offset and pre-indexed forms. |
| `count_register` | The element count of an x86 `rep` string operation (`rcx` or `ecx`). The bytes touched are `width` times that count. |
| `signed` | The load sign-extends into the destination register. |
| `partial_word` | MIPS `lwl`/`lwr`/`ldl`/`ldr`/`swl`/`swr`/`sdl`/`sdr`: `to-ea` or `from-ea` says which part of the aligned word the access covers, worked out from the endianness. |
| `address_unknown` | The address depends on a value the operand text does not show, such as an x86 `bt` with a register bit offset into memory. |
| `tag_only` | The access reads or writes an AArch64 memory tag and no data (`stg`, `st2g`, `ldg`). |
| `vl_scaled`, `vl_unit_divisor`, `vl_unit_count`, `displacement_in_vl_units` | The SVE and SME accesses whose reach scales with the run-time vector length: one contiguous vector load, store, fill or spill moves one vector per active element (`vl_scaled`, `vl_unit_count` vectors at once on `ld2d` and kin), and a `[sp, #1, mul vl]` displacement counts vector lengths (`displacement_in_vl_units`), not bytes. The byte width stays `None`: the binary states no width, and the engine reads the access as a known-unknown extent, never a fixed one. |
| `element_addressed`, `base_is_vector`, `index_is_vector`, `element_container_bytes` | The SVE gathers and scatters: each active element of the vector (`base_is_vector` when the vector itself is the base, `index_is_vector` when it is the index) addresses one access of its own, whose elements are `element_container_bytes` wide. The per-element width may be stated while the element count is the vector length, so the engine keeps the whole access a known-unknown too. |

`RegisterUse.zero_extends` marks a write that clears the bits of the register
above the written part: 32-bit general-purpose writes on `x86_64`, VEX-encoded
`xmm`/`ymm` writes, AArch64 `w` writes and scalar SIMD writes. A write without
it on x86 or AArch64 keeps the upper bits; on RISC-V, MIPS and PowerPC every
write is a full-register write and the flag is never set.

The vector registers (`z0`..`z31`, `p0`..`p15`) resolve as register families
the same way the scalar ones do, and the SVE loads and stores that move them
(`ld1b`, `st1d`, `ld2w`, `prfb` and relatives) are recorded on both builder
paths with the same vector-length facts. The broadcast loads (`ld1rd` and kin)
are the one fixed-width exception: they read one stated element and copy it to
every lane. Predicate-management instructions (`ptrue`, `pfalse`, `pnext` and
kin) move no bytes and stay unmodelled, where the conservative step covers
them.

### Semantics that need care

When an instruction keeps part of its destination, the destination counts as
read as well as written. On x86 that covers `cmov`, FMA accumulators,
register-to-register `movss`/`movsd`, the legacy SSE scalar conversions and
roundings, and `vzeroupper` (which keeps bits 127:0). On AArch64 it covers lane
inserts (`mov v0.s[1], w1`, `fmov v0.d[1], x1`), the narrowing `...2` forms and
the bitfield inserts; on ARM32, single-lane NEON loads; on MIPS, the conditional
moves and the partial-word loads. Zero idioms such as `xor eax, eax` and
`vpxor xmm0, xmm1, xmm1` read no register.

On x86, byte `mul`/`div` use AX only; `push`/`pop` take their slot size from
the operand, so 16-bit forms move rsp by 2; `enter N, 0` lowers rsp by one slot
plus N; `iret` and `enter` with a non-zero nesting level leave the writeback
offset unknown; far returns pop two 32-bit slots unless they are `retfq`.
Segment overrides read `fs`/`gs`, and `eiz`/`riz` are no index. Nyxstone prints
`lock` as its own record; `parse_instructions` sets `extras.locked` on the
instruction that follows it.

On ARM32, block transfers (`ldm`, `stm`, `vldm`, `vstm`, `push`, `pop`) record
the lowest address touched relative to the original base as `displacement`, so
the bytes accessed are `[base + displacement, base + displacement + width)` for
every `ia`/`ib`/`da`/`db` mode. `extras.pc_value` holds the value an explicit
PC source operand reads (address + 8 in ARM state, address + 4 in Thumb); it and
every PC-relative result stay empty when the state is unknown. A flag-setting
data-processing write to PC (`subs pc, lr, #4`) is an exception return.

On RISC-V, a sequence pass pairs each `auipc` with the instruction that
consumes it: a `jalr` or `jr` through that register becomes a direct call or
jump with a resolved target, an `addi` gets `pc_relative_target`, and a load or
store gets `pc_relative_address`. A pairing is forgotten at a branch target,
after any control-flow instruction, at data in code, and when the register is
written again. `lui`, `lis` and `addis` immediates hold the shifted,
sign-extended value. The zero registers (`x0`, `$zero`, and `r0` as the RA of
PowerPC `isel` and `addis`) never appear in reads or writes. On PowerPC,
fixed-point compares and record forms read `xer`, because they copy XER[SO]
into the CR field they set; conditional returns and register branches
(`beqlr`, `bdnzlr`, `bcctr` with a condition) read the CR bit and, where they
decrement it, `ctr`.

### Architectures the engine models

`MODELLED_ARCHITECTURES` names what the engine assesses: `x86_64`,
`aarch64`, `i386`, `arm32`, `riscv64` and `mips64` today. Everything else
stays "unknown architecture" at the whole-binary level, MIPS 32, PowerPC
64 LE and s390x included, and no architecture borrows another's model. On i386 the engine
tracks the integer registers and the stack; the x87 stack is read as
unknown (a store from `st0` forgets the destination rather than naming
its content) and `fs`/`gs` bases stay unknown. A callee may pop bytes past
its return address on i386 (the stdcall, fastcall and thiscall arguments,
and the hidden structure-return pointer a System V callee pops with
`ret 4`), so after each call the stack pointer moves by the count the
binary proves: the callee's `_name@N` decoration, the `ret` of a callee in
the same binary when every return pops the same count (also when the
call goes through a PLT stub for a symbol the binary defines), an unwind row at
the return address that puts the pointer back where the call found it,
nothing for a C library function the API table describes (and, on PE, one
from a C runtime DLL), or, for a PE import, the count the Windows API
table states (`blint/data/win_api_stack.json`, described in the calling
conventions section of docs/DISASSEMBLE.md). Any other callee, an import
no table lists included, leaves the stack pointer unknown rather than
guessed. On ARM32 the engine tracks the
core registers and both instruction states: ARM state with the condition
field, and Thumb and Thumb-2 with `it` blocks, including Thumb-1-only
code, whose conditional forms carry the condition in the operand field
the same way. What is not modelled on ARM32: the user-bank forms of
`ldm`/`stm` (the `^` suffix reads as the ordinary register set), big-endian
byte order, and the vector registers (`s`/`d`/`q`), whose contents stay
unknown. ARM32 `tst` leaves the overflow flag alone and takes the carry
from the shifter, so after it only the equality and sign conditions read
the tested register; `teq` is an exclusive or and states no comparison.
A guarded indirect jump (`bxne r3`, an `it`-guarded `ldrne pc, [r2]`) with
no jump table behind it is a tail call on the edge where it runs, and the
path goes on along the other.

The position-independent idioms (a literal pool load, the GOT-relative
load, the `add pc` base arithmetic) and any load from an address the code
built as a constant read the binary's own bytes only where the program can
never see others: read-only data, RELRO data, and the `.got`, and in each
only a word no dynamic relocation rewrites at load time other than a REL
relative one, which keeps the link-time address every other reading uses.
A writable global is read as unknown, because the program may have
changed it before the load, and so is a slot the loader fills from
another module.

### Data in code

When PowerPC code contains data, such as an inline jump table, each
undecodable run becomes one not-parsed record and decoding continues after it.
The ELFv2 traceback table at the end of a function is left out unless a branch
targets those bytes. MIPS functions decode with the ISA level from the ELF
header (`EF_MIPS_ARCH`), falling back to `mips32r2` or `mips64r2`. A target
that nyxstone rejects gives one not-parsed record for the whole buffer.

### Checking the model

The expected values in `tests/test_memsafe_isa_x86.py`,
`tests/test_memsafe_isa_arm.py` and `tests/test_memsafe_isa_rmp.py` are written
from the architecture manuals, with bytes assembled by llvm-mc 18.
`tests/scripts/measure_isa_forms.py --oracle` compares every parsed instruction
in the memory-safety corpus with capstone 5 and with Ghidra p-code (pypcode),
and groups the disagreements by cause. Neither is a blint dependency; the
script's docstring shows how to run it. Where the manuals and an oracle
disagree, the manuals decide: capstone, for example, does not list the
destination read of `cmov`, reports `cmpxchg` as reading its memory operand
only, and gives no register access lists at all for RISC-V, MIPS and PowerPC.

### What `not parsed` means

When a mnemonic is absent from the semantics table, an operand cannot be read
by the tokenizer, or nyxstone fails to decode bytes inside a function, the
parser returns `Instruction(parsed=False, not_parsed_reason="unsupported-instruction",
not_parsed_detail=...)`. A not-parsed record carries no registers, no memory
accesses, no immediates, and no branch target (enforced when constructed). The
analysis engine treats any function containing a not-parsed instruction as not
assessed with `NotAssessedReason.UNSUPPORTED_INSTRUCTION` rather than guessing
an operand or skipping the instruction.

## Library-function summaries

A call to a library function can write any memory the callee can reach, so
without more knowledge the engine forgets every global, every heap object and
every frame slot whose address has escaped. `blint/data/memsafe/apis.yml`
holds what the C and C++ runtime manuals promise about each function instead:
the arguments it writes and how many bytes, the objects it frees, what it
returns, whether it never returns or returns twice (`setjmp`), and whether it
writes nothing beyond its arguments. Every entry names the platform families
it holds for (glibc, musl, bionic, darwin, msvcrt, ucrt, mingw, wasi, and the
libstdc++, libc++ and Microsoft C++ runtimes) and cites the manual page or
header that makes the promise. The same file is the source of the no-return
names the block graph uses and of the allocator names.

An entry may also carry `argument_widths`, the byte width of each argument
the prototype gives: the width a 64-bit argument needs on a 32-bit target,
where two registers or two stack slots carry one value. The call site reads
that prototype to place every argument, and a callee whose arguments are all
word-sized reads them in registers alone. The ARM EABI run-time helpers
(``__aeabi_memcpy``, ``__aeabi_memmove``, ``__aeabi_memset``, ``__aeabi_memclr``
and the division helpers) have their own entries with the argument orders
the run-time ABI gives: the memset helper takes the length before the fill
value, the clear helper the length alone, and the division helpers write no
memory, cited to ARM IHI 0043.

The engine applies an entry only to a call that the binary's own import tables
name, under the families read from the binary itself (the ELF interpreter and
needed libraries, the Mach-O format, the imported PE DLLs). A local function
that shares a library name never takes the library's summary, and a binary
whose C library is not recognised, such as a BSD libc or a shared object that
names no libc at all, keeps the conservative effect for every call. An entry
marked `effect: conservative` documents the function without narrowing
anything. A printf-style entry narrows only when the format argument is a
constant string in read-only memory that uses no `%n` in any spelling and no
conversion outside the standard set, and a binary that installs an allocation
hook or defines its own allocator loses every "writes only its arguments"
promise.

Adding an entry needs no code change. The loader validates every field and
rejects an entry whose promise it cannot keep, for example a written role with
no write, or a callback, a library global or a second return on an entry that
promises to write only its arguments. `tests/test_memsafe_api_prototypes.py`
checks every entry against the header prototypes that zig ships (parameter
count, variadic mark, and which parameters are pointers), from a snapshot that
`tests/scripts/memsafe_apis_prototypes.py` regenerates.

## Function summaries

The binary's own functions hide the library calls behind them: a wrapper
around `memcpy` writes through its destination parameter, and a wrapper
around `free` frees its argument. `blint/lib/memsafe/summaries.py`
computes what each of the binary's own functions does to its caller's
state, bottom-up over the call graph. The graph's edges are the calls
bound to local definitions (see below). Tarjan's algorithm splits it into
strongly connected components, callees before callers. A function that
does not call itself is analysed once; a component whose members call
each other starts from no summary, which is the conservative rule, and
is iterated until its summaries stop changing or a bound of five rounds
is hit, in which case no member keeps a summary. Each summary is keyed by
the function's entry address, never by its name, and is computed only
from the function's code and the summaries of its callees, so a stripped
binary gets the same summaries as its unstripped twin.

Argument positions follow the convention of the architecture. On the
stack-passing conventions (i386 cdecl, stdcall and fastcall, and the ARM32
positions beyond `r0` to `r3`) the entry state names each incoming slot by
position, the way a register parameter is named on the 64-bit targets, and
a call site reads its arguments from the outgoing slots, whether they were
stored with `mov [esp+n]` or pushed, taking the latest value each slot
holds. For a function the API table describes, `argument_widths` places
the arguments: a 64-bit argument takes an even-odd register pair (AAPCS32
skips a register to align a pair) or two stack words, an AAPCS32
doubleword on the stack is 8-aligned, a `char` or `short` argument is
widened into a word, and whatever misses the registers reaches the stack,
so argument position and register number are not the same thing.

A convention says where a stack argument would sit, not whether a call has
one: on Win64 the slot above the 32-byte home area is the fifth argument of
one call and a local of the caller at the next. A stack slot is read as an
argument when the callee's prototype has that parameter, when a local
callee's summary uses the position, or, for a callee nothing describes,
when a store through the stack pointer fills it for this call, the
positions below it are filled as well, and the slot lies below every local
of the function. A position past the last parameter of a function that is
not variadic is never an argument.

A function summarised from its own code names its positions by where they
sit at its entry, a register and then one stack word after another, and
the call site reads the same places, so the two sides agree whatever the
prototype is. At an i386 tail jump the return address already sits at the
stack pointer and the arguments start one word above it. A position
nothing places keeps the conservative reading, and a written stack
argument that holds no address the state can name forgets every global
and heap object the callee could reach, as a register argument does. The
callee-saved registers are the ABI's to promise: a summary names, per
callee-saved register, an exit (a return or a tail jump) that does not
hand it back as it came in, and the caller drops exactly that register at
the call. The check compares each register's entry cell by identity, so
a register the callee loaded with any value it cannot name counts as
changed; a register the callee never touches, or one a save-and-restore
round trip gives back, stays. A register the prologue saves in the frame
also stays, even when a write through an escaped frame address made the
engine forget its save slot: losing that slot takes an overflow, which
the checks report, and the engine gives every callee without a summary
the same trust. A call to a stack probe (`__chkstk`, `___chkstk_ms`,
`_alloca_probe`, `___chkstk_darwin`) changes only the registers its own
contract names. In a PE image without symbols the helper is recognised
from its code: a loop that walks one register down a page at a time and
touches every page. The frame it probes, constant or computed, then counts
with its full size, on ARM64 in units of 16 bytes. The engine takes the
ABI at its word that a callee changes its own incoming argument slots only for itself: a
caller does not read an outgoing argument slot back after the call
without storing it again.

A summary records, per parameter position, the writes the function makes
through that argument: the length (another parameter with any slack, a
fixed byte count, or unknown), whether the length is exact or only an
upper bound, and the byte offset inside the object where the write
starts. A write made on some paths only, including one a conditional
tail jump makes on its taken edge, is never exact. The summary also
records which parameters the function frees on every path and which on
some path only. A test of the full pointer against zero counts toward an
every-path free, because on the zero edge there is no object to free; a
flag, a reference count or a test of the pointer's low 32 bits does not.
It records what the function returns (a fresh allocation of a named
family that may be NULL, or one of its own arguments unchanged), the
parameter it passes on as a format and where its variadic arguments
start, whether it never returns, whether it returns twice, and whether it
writes only through its arguments.

Some functions may write memory the summary cannot name, and their
summary says so with `writes_anywhere`: a store through a pointer the
state cannot place (one loaded from memory, or one a condition selects),
a call whose memory effect is the conservative rule (no summary, a format
the gate cannot check, an argument passed on the stack), an instruction
that may write memory its operands do not list (a system call, or one the
decoder could not read, such as a masked store), two different
parameters passed on as formats, or a path that runs off the end of the
function into code that is not its own. Such a write may reach any object
the caller holds, including an argument the summary does not name, so
the call takes the conservative memory effect, and only the return,
no-return, free and format facts stand. A function whose paths run off
its end is never read as never returning. A store into a global or a
heap object only takes away the writes-only promise: the call then
forgets every global and heap slot.

The pass hands out a summary only for a function that was fully
analysed: converged and no reason recorded. `analyze_binary` analyses a
whole binary and returns every function's analysis, the summaries, and
the reason each function without one was withheld; `analyze_function`
keeps its signature and takes the chained provider, which answers a call
bound to a summarised local function from the summary and every other
call from the API-summary table. A call is bound to the local definition
when it targets the definition directly, or, on ELF, when the PLT stub
or GOT slot it reaches names a locally defined symbol the load-time
lookup cannot replace: a LOCAL binding, PROTECTED or HIDDEN visibility,
DT_SYMBOLIC or DF_SYMBOLIC, or an executable (ET_EXEC, or ET_DYN marked
DF_1_PIE; an interpreter alone does not make a library an executable).
An exported default-visibility symbol reached through its PLT stub can
be replaced at load time, so that call keeps the conservative effect, and
so does a library call to a name the binary defines itself. On Mach-O and
PE only a direct call to the definition binds.

A function that passes its own parameter on as a format is summarised
with the callee's full effect, and the format gate moves to its callers:
a caller whose format argument is a proved constant with no storing
conversion takes the summary, and any other caller takes the
conservative memory effect. The gate checks a pointer to the start of
the parameter's string only.

At a call that takes a summary, the caller keeps what the summary proves
untouched: the spilled copies of arguments the callee never writes
survive, a bounded write lands as one slot of the written length instead
of forgetting the object, and a callee that returns one of its arguments
hands that pointer back. A callee that returns twice gives its callers a
returns-twice-only summary, and they forget their tracked frame at the
call, the way `setjmp` itself is handled. The summary shapes are pinned
in `tests/test_memsafe_function_summaries.py`, the facts a summary must
not claim in `tests/test_memsafe_summary_soundness.py`, and the engine
fixture rows in `tests/test_memsafe_engine_fixtures.py` run through
`analyze_binary`.

## SARIF

`--sarif` writes `blint.sarif`, one SARIF 2.1.0 log for the whole run. It is
validated in the tests against the official schema committed under
`tests/data/sarif/`. The option works without `--memory-safety` and then holds
only the checks and reviews.

- **Rules** (`tool.driver.rules`) are the memory-safety rules that ran,
  whether or not they produced a result; the check and review rules are
  those that appear in the results. A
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
  `none`, with their evidence in `properties`. Evidence about a COFF object
  names a `section_location` and has no address. A check's or review's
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
  physical location names one artifact, so the two cannot share one. An
  instruction of an unlinked COFF object has no `absoluteAddress`: its
  `fullyQualifiedName` is the section, number and offset, and its function is an
  offset into an address of kind `section`.
  `properties.instructionAddress` holds the address either way. The trace is a `codeFlows` thread flow in order, each step with its
  address, instruction text, `properties.role` and, for `alloc`, `free`, `call`,
  `return` and `check`, SARIF's `kinds`. The fingerprint is under
  `partialFingerprints["blintFingerprint/v1"]` and the `finding_id` under
  `properties.findingId`.
- **Coverage.** `run.properties.memorySafetyCoverage` holds the coverage
  records. `invocations[0].toolExecutionNotifications` has one warning
  (`BLINT-NOT-ASSESSED`) for each binary or slice that was not assessed as a
  whole, one note (`BLINT-NOT-ASSESSED`) for each rule-scope entry (a
  selected rule that ran on none of the binary's functions), and one note
  (`BLINT-PARTIAL-COVERAGE`) for each binary with functions not assessed,
  with the counts per reason. An input that blint failed to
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

### Where each field comes from

| Field | Structured builder | Text builder |
| ----- | ------------------ | ------------ |
| `address`, `size`, `bytes`, `mnemonic`, `operand_text` | The structured result (its text is the text path's). | nyxstone's printed text. |
| `kind`, `conditional` | The fork's control-flow kind and flags; the table sets the model kinds the fork cannot know (the get-PC `bcl` idiom, a conditional trap). | The table's kind per mnemonic, with the fall-through rules per form. |
| `regs_read`, `regs_written` | The fork's register lists through the table's register spelling; the flags and the other registers the table names layer on top. | The printed operands plus the table's implicit lists. |
| `memory` | The fork's decomposed accesses, with the writeback and its offset the fork reports. | The printed operand through the table's addressing modes. |
| `immediates` | The fork's operand values; the branch displacement carries the resolved target. | The printed values. |
| `target`, `pc_relative_target` | The fork's resolved branch targets; MIPS `j`/`jal` and ARM32 resolve per the manual where the analysis does not. | Resolved from the printed operands with the state-correct PC base. |
| `count_register` | The fork's count register of the `rep` operation (the address-size prefix narrows it to `ecx` or `cx`). | The printed operands and the prefix. |
| `locked` | The `lock` prefix record, read from the printed text. | The same record. |
| `signed`, `partial_word`, `address_unknown`, `pc_value`, `it_mask`, `operand_shift` | The semantics table (the structured result carries none of them). | The same table. |
| `tag_only` | The fork's allocation-tags flag on the access. | The printed mnemonic. |
| `source` | `"structured"`. | `"text"`. |

### Not parsed on each path

Both builders record an instruction they cannot map in full as `not parsed`
with `UNSUPPORTED_INSTRUCTION_REASON` and no partial model, and the engine
treats the function as not assessed. On the text path that is an unknown
mnemonic, unreadable operand text, or bytes nyxstone cannot decode. On the
structured path it is the same set plus a load or store whose memory access
the fork did not decompose (`memory_incomplete`) and every form the fork marks
`unpredictable`. The refusals, with their bytes, are listed in
`tests/test_memsafe_isa_expected.py`. The forms only one builder
parses are counted by the corpus script
(`tests/scripts/measure_isa_forms.py --source both`), which runs both
builders over every function and compares the two records field by field.

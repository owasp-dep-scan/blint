# `disassembled_functions` Attribute Documentation

## Overview

The `disassembled_functions` attribute is an optional output of the `blint` binary analysis tool. It provides disassembled machine code and related analysis for functions identified in the binary's metadata (e.g., from symbol tables). This feature requires the `nyxstone` library for disassembly.

When disassembly is enabled, blint also derives a top-level `callgraph` metadata object from each function's `direct_call_targets` list. This provides a compact graph view without re-processing assembly text.

For a pass-by-pass explanation of callgraph computation and analyst triage workflow, see [`docs/CALLGRAPH.md`](./CALLGRAPH.md).

## Prerequisites

- The `extended` extra must be installed (`pip install "blint[extended]"`). It brings the `appthreat-nyxstone` package, which carries LLVM 23 statically linked in its wheels for Linux (glibc and musl), macOS and Windows, so neither LLVM nor a compiler is needed. The package installs the same `nyxstone` module as upstream's `nyxstone` package; the two cannot share an environment.
- Invoke blint cli with `--disassemble`
- Use `--export-callgraph-mermaid` to additionally emit per-binary Mermaid files (`*-callgraph.mmd`) and embed diagrams in `blint-output.html`.
- Use `--export-callgraph-graphml` to emit GraphML files (`*-callgraph.graphml`) for tools like Gephi/Cytoscape.
- Use `--export-callgraph-gexf` to emit GEXF files (`*-callgraph.gexf`) for Gephi-focused workflows.
- `--memory-safety` turns on disassembly and runs the memory-safety rules over the disassembled functions; see [`docs/MEMORY_SAFETY.md`](./MEMORY_SAFETY.md) (including the structured operand model in `blint.lib.memsafe.isa`, which the `appthreat-nyxstone` fork's structured result fills when the installed build has `disassemble_to_structured`, with the text parsers used otherwise or when `source="text"` is passed).
- `--disassemble` also reads the DWARF debug information and adds the `compile_units`
  metadata; the source positions, function ranges and variable extents the debug-info
  reader produces are described in the [debug information guide](./DEBUG_INFO.md).

## Structure

The `disassembled_functions` attribute is a dictionary where each key is a unique string identifying the function by its virtual address and name, in the format "0xADDRESS::FUNCTION_NAME" (e.g., "0x140012345::simple_add"). Using both address and name prevents collisions in cases where multiple functions might share the same name (e.g., in different modules or due to symbol stripping). The value for each key is another dictionary containing the following fields:

| Field Name                    | Type               | Description                                                                                                                                                                                                                                                                                        |
| :---------------------------- | :----------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `name`                        | String             | The name of the function.                                                                                                                                                                                                                                                                          |
| `address`                     | String             | The virtual address of the function entry point (hexadecimal string, e.g., "0x12345").                                                                                                                                                                                                             |
| `assembly`                    | String             | The full disassembled code of the function, with instructions separated by newlines.                                                                                                                                                                                                               |
| `assembly_hash`               | String             | A SHA-256 hash of the entire `assembly` string.                                                                                                                                                                                                                                                    |
| `instruction_hash`            | String             | A SHA-256 hash of the newline-separated list of instruction _mnemonics_ (e.g., "push", "mov", "call").                                                                                                                                                                                             |
| `instruction_count`           | Integer            | The total number of instructions disassembled.                                                                                                                                                                                                                                                     |
| `instruction_lengths`         | List of Integers   | Per-instruction sizes in bytes, aligned one-to-one with the `assembly` lines. A consumer can reconstruct any line's address by prefix-summing lengths from its CFG block's `start` VA; per block, the summed lengths must equal `end` - `start`.                                                   |
| `instruction_metrics`         | Dictionary         | A map of specific instruction types to their counts.                                                                                                                                                                                                                                               |
| `direct_calls`                | List of Strings    | A legacy list of function names identified as targets of _direct_ calls only (e.g., `call 0x123456` where `0x123456` resolves to a known function name). Indirect heuristics and tailcalls are not included here.                                                                                  |
| `has_indirect_call`           | Boolean            | True if the function contains instructions like `call rax` or `call [rax+0x10]`.                                                                                                                                                                                                                   |
| `has_pac`                     | Boolean            | True if the function contains ARM64 Pointer Authentication Code (PAC) instructions (e.g., `pacibsp`, `autibsp`, `retaa`). These instructions sign and authenticate pointers (typically return addresses) to mitigate Return-Oriented Programming (ROP) attacks.                                    |
| `has_system_call`             | Boolean            | True if the function contains system call instructions (e.g., `syscall`, `int 0x80`).                                                                                                                                                                                                              |
| `has_security_feature`        | Boolean            | True if the function contains instructions related to security features (e.g., `endbr64`, `endbr32`).                                                                                                                                                                                              |
| `has_crypto_call`             | Boolean            | True if the function's disassembly text contains patterns indicating cryptographic operations (based on `blint.lib.indicators.CRYPTO_INDICATORS`).                                                                                                                                                 |
| `has_gpu_call`                | Boolean            | True if the function's disassembly text contains patterns indicating GPU-related operations (based on `blint.lib.indicators.GPU_INDICATORS`).                                                                                                                                                      |
| `has_loop` | Boolean | True if the function loops. A back edge in the block graph sets it, and a complete graph that reaches every block without one clears it. When the graph cannot settle the question, the printed direct branches do. |
| `overlapping_branch_count` | Integer | Present only when a direct branch or call lands inside another instruction of the function: how many do. Jumping past an x86 `lock` prefix does not count. |
| `opposing_branch_pair_count` | Integer | Present only when two adjacent conditional branches with opposite conditions share one target and nothing else enters at the second: how many such pairs there are. |
| `memory_transform_loop` | Dictionary | Present only when a small loop rewrites memory in place with an xor, add, subtract or rotate. `writes_executable_section` says whether a destination was read as an address in an executable section. |
| `hash_like_loop` | Boolean | Present, and true, only when a small loop folds loaded bytes into a value it also shifts, rotates or multiplies. |
| `control_flow_evidence` | Dictionary | Present only when the function shows flattened control flow, interpreter style dispatch or opaque predicates (see "Control-flow evidence" below). |
| `decoded_strings` | List of Dictionary | Present only when the function decodes strings from constant bytes with a constant key. The fields are described under `decoded_strings` in `docs/METADATA.md`. |
| `regs_read`                   | List of Strings    | A list of unique register names that are _read_ within the disassembled function code. This provides a high-level view of all registers whose values influence the function's execution.                                                                                                           |
| `regs_written`                | List of Strings    | A list of unique register names that are _written to_ within the disassembled function code. This indicates registers whose values are modified by the function.                                                                                                                                   |
| `used_simd_reg_types`         | List of Strings    | A list of SIMD register types such as FPU, MMX, SSE/AVX etc.                                                                                                                                                                                                                                       |
| `instructions_with_registers` | List of Dictionary | A detailed list providing register usage information for _each individual instruction_ within the function.                                                                                                                                                                                        |
| `function_type`               | String             | A classification of the function based on heuristics. Possible values include: "PLT_Thunk", "Simple_Return", "Has_Syscalls", "Has_Indirect_Calls", or "Has_Conditional_Jumps". If a function doesn't fit these specific categories but is not a simple return, this field will be an empty string. |
| `proprietary_instructions`    | List of Strings    | (Apple Silicon Only) A list of categories for proprietary instructions found (e.g., "GuardedMode", "AMX"). This indicates the use of non-standard hardware features.                                                                                                                               |
| `sreg_interactions`           | List of Strings    | (Apple Silicon Only) A list of categories for interactions with proprietary System Registers (e.g., "SPRR_CONTROL", "PAC_KEYS"). This signals manipulation of low-level security and hardware configuration.                                                                                       |
| `cfg`                         | Dictionary         | The function's control-flow graph metrics (see below). Present for every successfully disassembled function.                                                                                                                                                                                       |
| `fuzzy_hash`                  | String             | A stable hash of the function's normalized mnemonic sequence (operands dropped). Survives register-allocation and immediate drift across compiler versions; intended for cross-version similarity matching.                                                                                        |
| `cfg_hash`                    | String             | A hash of the function's block-graph shape (block/edge counts, complexity, loops, unreachable and indirect branches). More robust to recompilation than byte-level hashes.                                                                                                                         |
| `discovered`                  | String             | Present only for functions recovered by discovery rather than symbols: `"prologue"` (frame-setup pattern scan), `"pdata-gap"` (PE code between `.pdata` extents) `"callsite"` (a direct-call target promoted into a function) or `"import-thunk"` (a PE import thunk that directly follows another one).                                                                                                                    |

### `cfg` Sub-structure

Block-graph metrics computed from the operand model (see `blint/lib/memsafe/isa/`) after the flat instruction metrics. The disassembler builds one operand-model record per instruction of the truncated listing. It re-decodes each contiguous run of the listing through the structured builder with the same nyxstone instance, mode decisions and `$d` spans the listing used, and an instruction whose record does not line up with the listing gets a not-parsed record. The graph reads its control-flow facts from those records alone: the kind (`call`, `return`, `jump`, `cond-branch`, `indirect-jump`, `indirect-call`, `trap`), the resolved target, whether the instruction may fall through, and the MIPS delay slot. No rule in the graph decides a block boundary from the printed mnemonic.

The graph splits at every branch, return, trap and no-return call, at every unparsed instruction, and at every branch, call or jump-table target inside the function (a call to the very next instruction, which only pushes its address, excepted). Other calls do not split blocks (call evidence lives on the callgraph); when a block boundary falls right after a returning call, the call's block falls through into the next one. A call the binary's own import tables name as no-return ends its block with no fall-through edge, because control never comes back; the graph counts it under `noreturn_call_count`. A conditional transfer (a guarded `bxeq lr` or `bxne r3`, a PowerPC `beqlr` or `bnectr`, a conditional trap) counts as a decision and keeps its fall-through edge. A MIPS register trap that compares a register with itself under `eq`, `ge` or `geu` (`teq $zero, $zero`, how compilers spell `__builtin_trap`) always traps and is not a decision. On MIPS the delay-slot instruction belongs to its branch's block and the block's edges leave after the slot. A branch-likely form (`beql` and relatives) runs its slot only when the branch is taken, so the slot is a block of its own: the branch's `conditional` edge enters it, the slot's `jump` edge continues to the branch target, and the not-taken `fallthrough` edge skips it. These forms are also counted under `annulling_slot_branches`. ARM32 `$d` data islands are never instructions and never blocks. An unresolved indirect jump has no edges: the blocks only it could reach are counted as unreachable, and the graph is marked incomplete when the jump had the shape of a table dispatch.

On x86 (32 and 64 bit), AArch64 and ARM32 an indirect jump also gets `jump_table` edges when the dispatch is proven. The proof numbers values rather than register names: every register write gives the register a new value, so a bound only applies to the value the compare actually read, a register copy (including a zero-extending 32-bit copy) carries the value and its bound, a 32-bit write on x86-64 or AArch64 clears the upper half so a 32-bit bound covers the whole register, a frame slot carries the value stored or compared in it until anything writes to it (a store whose address the operands do not give, such as x86 `bts [mem], reg`, clears every slot), and a call, a system call (`syscall`, `svc`, `ecall` and the like) or an unparsed instruction forgets every fact. The dispatch is resolved when all of these hold:

- The index value is bounded, either by a compare against an immediate followed by an unsigned out-of-range branch (`ja`, `jae`, `b.hi`, `b.hs`, `bhi`, `bhs`) with no flag write between them, or by an `and` with an immediate. Only an instruction that writes the flags sets the compare the branch tests, so an AArch64 `sub` without `s` leaves an earlier `cmp` in force, and an immediate printed with a shift (`cmp x0, #1, lsl #12`) is read shifted. A guarded ARM `ldrls pc, [...]` or `addls pc, pc, rN, lsl #2` is its own bound. The bound must cover the width the index is used at, so `cmp dil, 6` alone bounds nothing about `rdi`. It does bound the result of `movzx edi, dil`, and of any other zero extension that keeps the compared bits: `uxtb`, `uxth`, `ubfx`, or an `and` with a mask of low bits. Two copies of the same bits of one value count as one value, which AArch64 code needs when it compares `and w8, w0, #0xffff` and then indexes with `and x8, x0, #0xffff`. A register loaded by a zero-extending byte or halfword load has zeros above it, so there a narrow compare is enough. The bound ends at a write to any part of the register, and it does not pass to a sign extension (`movsx`), to or from a high-byte register such as `ah`, or to an extension that keeps more bits than the compare read. The width of a value is not a bound: an interpreter's `movzx eax, byte ptr [pc]; jmp [8*rax + table]` stays unresolved. An `and` bounds the index and not the table, so if a program declares the remaining values unreachable, the table may be shorter than the mask allows.
- The facts come from the blocks that dominate the jump through fall-through alone. On i386, the position-independent base that the `__x86.get_pc_thunk` call (gcc) or a `call next; pop reg` pair (clang and zig) and the following `add` compute may come from an earlier block when that block dominates the dispatch and no other write to the register lies on a path between them. For this test an unresolved indirect jump or an unparsed instruction may continue at any block, and an unparsed instruction may write any register. A register that calls may change also needs no call on that path.
- The table address is a constant (`lea` or `adr`/`adrp` plus `add`, an ARM `adr` or `add rN, pc, #imm`, the i386 GOT base plus displacement, the displacement of a position-dependent `jmp [8*rax + table]`, or the PC an ARM32 `tbb`, `tbh` or `ldr pc` reads; ARM32 `tbb`, `tbh` and `ldr pc` also take a base register holding such a constant). A `ds` prefix, which is how `notrack` jumps in CET builds print, adds nothing to the address, and in 64-bit code neither do `cs`, `es` and `ss`; a read through `fs` or `gs` names no table. The whole table must lie in one loaded, non-writable region: an ELF section with `SHF_ALLOC` and without `SHF_WRITE` that no writable `PT_LOAD` segment maps, a PE section without `IMAGE_SCN_MEM_WRITE`, or a Mach-O segment whose maximum protection is read-only.
- The entries are read from the binary's bytes with the width and signedness the load uses (absolute, or added to a base, with any shift the add applies; an index that is subtracted or shifted other than left is not a table read), and every entry lands on an instruction start inside the function, outside a delay slot, and not inside the dispatch's own chain. On ARM32 the Thumb parity bit an interworking entry carries is dropped.

Anything short of that stays an indirect jump. When the jump reads a value that came through a scaled index (a load with a scale of two or more, a shifted index, or arithmetic on one), it is counted under `jump_table_unresolved_count` and the graph is marked incomplete. A jump through absolute entries in writable memory is a function-pointer array (a tail call), not a dispatch, and does not make the graph incomplete; a read-only table whose entries leave the function stays unresolved. The ARM `addls pc, pc, rN, lsl #2` form has no table in memory: it jumps into a run of branch instructions, so its targets are `pc + 8 + 4 * i`, and its `jump_tables` record names that run with a width of 4. On RISC-V, MIPS and PowerPC no table is read, so their dispatches are always reported unresolved. Entries are never guessed.

| Field                        | Type           | Description                                                                                                                      |
| :--------------------------- | :------------- | :------------------------------------------------------------------------------------------------------------------------------- |
| `block_count`                | Integer        | Number of basic blocks.                                                                                                           |
| `edge_count`                 | Integer        | Number of distinct intra-function edges (`jump`, `conditional`, `fallthrough`, `jump_table`).                                     |
| `cyclomatic_complexity`      | Integer        | Decisions + 1 (McCabe's metric): conditional branches and the guarded returns, traps and indirect jumps that end a block.          |
| `loop_count`                 | Integer        | Back edges found by a depth-first traversal from the entry block.                                                                 |
| `unreachable_block_count`    | Integer        | Blocks with no path from the entry block: alignment padding, code after a no-return call, and blocks only an unresolved indirect jump could reach. |
| `indirect_branch_count`      | Integer        | Indirect jumps (`jmp rax`, `br x8`, `bx r3`, `jr $t9`), resolved or not.                                                          |
| `out_of_window_branch_count` | Integer        | Direct branches whose target lies outside the disassembled window (tail calls, cross-function jumps).                             |
| `max_block_instructions`     | Integer        | Size of the largest block, in instructions.                                                                                       |
| `tail_call_count`            | Integer        | Unconditional branches leaving the function from its final block (tail calls).                                                    |
| `complete`                   | Boolean        | False when any reason in `incomplete_reasons` applies.                                                                            |
| `incomplete_reasons`         | List of String | Sorted unique reasons: `unsupported_instruction`, `jump_table_unresolved`, `terminator_in_delay_slot`, `not_parsed_delay_slot`, `delay_slot_outside_window`, `branch_into_delay_slot`, `target_not_instruction_start`, `partition_not_settled`; or, with no graph at all, `cfg_not_modelled` or `records_unavailable`. |
| `not_parsed_instructions`    | Integer        | Instructions the operand model could not parse; each ends its block as an unknown terminator with no edge.                        |
| `noreturn_call_count`        | Integer        | Calls the import tables name as no-return; each ends its block with no fall-through edge.                                         |
| `jump_table_unresolved_count`| Integer        | Indirect jumps with the shape of a table dispatch that the rules could not prove.                                                 |
| `unresolved_indirect_jumps` | List of Object | Every indirect jump that received no jump-table edges, sorted by address, with the reason (see below). At most 256 are listed. |
| `unresolved_indirect_jumps_truncated` | Integer | Entries left out of that list. Absent when none were. |
| `jump_tables`                | List of Object | Resolved tables, sorted by address: `at` (the indirect jump), `address` (the table), `entries`, `width`.                          |
| `annulling_slot_branches`    | Integer        | MIPS branch-likely forms, whose slot runs only when the branch is taken.                                                          |
| `landing_pads`, `landing_pad_count` | List of Object, Integer | The C++ landing pads in the listing (see below). Absent when there are none, like the next three. |
| `exception_edges`            | List of Object | `{src, dst, kind: "exception"}` from each block with a call that can throw into a pad to the block the pad starts. Not part of `edges`. |
| `exception_only_block_count` | Integer        | Blocks that are reached from the entry block only over exception edges. They are part of `unreachable_block_count`. |
| `unplaced_landing_pad_count` | Integer        | Pads the exception table names for this code that are not in the listing, such as those in the other part of a split function. |

The reasons mean:

- `branch_into_delay_slot`: a branch targets a delay slot; its edge is left out.
- `target_not_instruction_start`: a branch lands inside the window on no instruction start (an overlapping decode).
- `delay_slot_outside_window`: the window ends on a branch whose slot it does not contain.
- `partition_not_settled`: resolved tables kept cutting each other's proofs.
- `records_unavailable`: the operand-model records could not be built for the function.

### Unresolved indirect jumps

Each entry of `unresolved_indirect_jumps` has `at` (the address of the jump), `kind` and `reason`. It also has `table`, `entry_width`, `bound` (the number of cases the proven bound allows) and `slot` when these were established. `jump_table_unresolved_count` counts only the jumps that make the graph incomplete, so it can be smaller than the list.

The `kind` is `tail_call_slot` for a jump to the pointer held in one constant memory slot, such as an import thunk, which is not a defect. It is `table_dispatch` when the jump looked like a table read, and `computed` for any other register or memory target.

| Reason | Meaning |
| :-- | :-- |
| `slot_target` | The target is whatever the constant slot holds at run time. |
| `target_constant` | The register holds a constant address, which gets no edge here. |
| `value_unknown` | The target comes from a call, an argument, or memory or arithmetic that is not followed. |
| `table_not_constant` | The address of the table is not a known constant. |
| `target_base_not_constant` | A table entry is added to a register whose value is not proven. |
| `table_form_not_read` | The read is indexed in a form that is not turned into targets. |
| `index_not_bounded` | No compare and branch that dominate the jump bound the index. |
| `too_few_entries`, `too_many_entries` | The bound is outside the accepted table sizes. |
| `table_writable` | The table can be read, but it is not in memory reported as read-only. |
| `table_unreadable` | The bytes of the table cannot be read. |
| `target_outside_function` | An entry leads outside the function. |
| `target_not_instruction_start` | An entry lands inside the function on no instruction start. |
| `target_in_delay_slot` | An entry lands on a delay slot. |
| `target_reenters_check` | An entry leads back into the code that proves the bound. |
| `no_memory_view` | The bytes of the image were not available. |
| `architecture_not_read` | No table shapes are read for the architecture. |

### Landing pads

In x86-64, i386 and AArch64 ELF files, catch handlers and the cleanup code that runs destructors are entered by the exception unwinder and by no branch. blint reads the table that names them (`.gcc_except_table`, found through `.eh_frame`) and adds what it says to the graph of each function. Each entry of `landing_pads` has:

| Key | Meaning |
| :-- | :-- |
| `address`, `block` | Where the pad is, and the block that holds it. |
| `kind` | `catch`, `filter` (an exception specification) or `cleanup`. |
| `calls` | The addresses of the calls in the listing that can throw into the pad. |
| `unlisted_entry` | Present, and true, when something else may enter the pad as well: a call in another part of a split function, or an instruction that is not a call (code built with `-fnon-call-exceptions`). |
| `starts_block` | Present, and false, when the pad is inside a block. This happens behind a call that never returns but is not known as such. Such a pad has no exception edge. |

`exception_edges` is a list of its own because an exception does not leave a block at its end. It leaves at the call, and only the callee-saved registers and the stack pointer keep their values. The other parts of blint treat the edges as follows:

- `stack_strings` and `call_site_arguments` follow them on x86-64 and AArch64, with the register and frame state at the throwing call. A pad with an `unlisted_entry` also takes in a state in which nothing is known. On i386 these edges are not followed, because the unwinder also removes pushed arguments from the stack by an amount that is not read.
- `cfg_hash`, `cyclomatic_complexity`, `loop_count`, `unreachable_block_count`, `edge_count` and `has_loop` do not include them, so hashes and comparisons with earlier results stay valid.
- The jump-table proofs, `control_flow_evidence`, `decoded_strings`, the loop facts and the memory-safety engine use the ordinary edges only. They do not analyse code that only an exception reaches.

The tables of ARM32 (`.ARM.extab`), other ELF architectures, relocatable objects, PE and Mach-O files are not read. A binary without section headers has no landing pads in its graphs either.

### Control-flow evidence

For x86-64, i386 and AArch64 functions, `control_flow_evidence` can hold three kinds of fact, each present only when it was found.

`flattening` describes a dispatcher that selects most of the blocks of a function from a state value that those blocks assign: the address of the dispatcher (`header`), where the state lives (`state`), `state_count`, `handler_count` and the share of the blocks the dispatcher dominates (`block_share`). Optimised builds of flattened code are found much less often than unoptimised ones, because the compiler removes part of the state machine.

`interpreter_dispatch` describes jumps through a handler table indexed by a value that is read through an advancing pointer. Ordinary interpreters and formatters have this shape, so it is a neutral fact of severity `info`.

`opaque_predicates` lists the conditional branches that were proven to have one outcome for every input, with `address`, `outcome` and `proof`, and `opaque_predicate_count` gives their number.

An absent key means that nothing was proven, not that the function is free of obfuscation.

### Which architectures have a `cfg`

The graph exists for every instruction set the operand model covers: x86 64 and 32 bit, AArch64, ARM32 (ARM and Thumb, with the per-function mode decisions the disassembler already makes), RISC-V 64 with the compressed extension, MIPS32/64 in both byte orders (with delay slots), and PowerPC 64 LE. Functions whose listing was produced by a disassembler the model does not parse (MIPS16, MicroMIPS) get graphs built from not-parsed records: every block ends as an unknown terminator and the graph is recorded incomplete.

An architecture the operand model does not cover (s390x today, and anything else outside the modelled sets) gets no graph at all: the function record carries `cfg` with `complete: false` and the reason `cfg_not_modelled`, and no block graph, rather than running under another architecture's rules.

`function_metric` review rules can reference these via dotted `check_field` paths such as `cfg.cyclomatic_complexity`.

### Calls treated as no-return

A call ends its block with no fall-through edge when the callee's plain name comes from the binary's own import and stub tables (`call_names.py`: relocation slots, PLT and `.plt.sec` stubs, Mach-O `__stubs` and `__auth_stubs`, PE IAT thunks and delay-load imports), either as the stub a direct call lands on or as the slot an indirect `call [rip + slot]` reads and matches `abort`, `exit`, `_exit`, `_Exit`, `_quick_exit`, `quick_exit`, `__stack_chk_fail`, `__chk_fail`, `__fortify_fail`, `__assert_fail`, `__assert_rtn`, `__cxa_throw`, `__cxa_rethrow`, `_Unwind_Resume`, `longjmp`, `siglongjmp`, `_longjmp`, `ExitProcess` or `__fastfail`, or the no-return sanitizer and bounds-check variants whose names end in `_abort` (the `__ubsan_handle_*_abort` and `__bounds*_abort` forms). A version suffix (`abort@GLIBC_2.4`) and the one underscore Mach-O prefixes are ignored. The recoverable sanitizer handlers without the `_abort` suffix return and keep their fall-through, and so does `TerminateProcess`, which returns when its handle names another process. A local function is never named from its own symbol: a local `my_abort` that returns keeps its fall-through, and calls to local functions that provably never return are future work.

## Function Discovery for Stripped Binaries

Function addresses come from three cooperating sources, tried in order of confidence:

1. **Symbols and load commands**: symbol tables, exports, `LC_FUNCTION_STARTS`, `.pdata` (x64 and ARM64 PE), ObjC method IMPs. An ARM64 `.pdata` entry that is a fragment of the function before it (MSVC shrink-wrapping: a packed `PACKED_FRAGMENT` entry, or unpacked prolog codes that reach `end_c` before `end`) and starts where that entry ends is not a function start; it carries `fragment_of` in the `exceptions` metadata and the function's first entry carries `function_length`, which bounds its disassembly.
2. **Unwind tables**: Mach-O `__TEXT,__unwind_info` and ELF `.eh_frame_hdr`/`.eh_frame` (see `discovered_functions` in the metadata docs). These survive `strip` and carry compiler-grade starts; the ELF path also recovers exact sizes from FDE `pc_range` values. 32-bit ARM ELF carries `.ARM.exidx` (ARM EHABI) instead of `.eh_frame`: one PREL31-decoded row per function, starts only (no extents), read before any heuristic.
3. **Completion passes**:
   - **Prologue scan** (only when symbols + unwind produced fewer than 32 functions): scans executable bytes for compiler frame setups, such as `push rbp; mov rbp, rsp`, `endbr64` + frame setup and Go's stack-guard prologues on x86-64, or `paciasp`, the `stp x29, x30, [sp, #-N]!` frame-push and Go's `ldr x16, [x28+16]` guard on ARM64. Candidates are tagged `source: "prologue"` (lowest confidence).
   - **PE `.pdata` gaps**: MSVC gives a leaf function no `.pdata` entry. In the gaps between `.pdata` extents, code that follows `int3` (x64) or `udf #0` (ARM64) padding and ends in a return or jump before the next padding is a function start; an `int3` after a call that does not return does not split a function, and on ARM64 back-to-back leaf functions are split after a return or branch that no branch in the run targets. A 32-bit x86 PE has no `.pdata`, so its whole code sections are scanned for frame setups and padded function boundaries. An IL-only .NET assembly is not scanned, because its code sections hold IL; mixed-mode and ReadyToRun images are. Tagged `source: "pdata-gap"`.
   - **Call-site promotion** (bounded to a fixpoint): a resolved _direct_-call target that sits in executable memory outside every known function extent (unwind sizes and completed disassemblies) is promoted into a new function and disassembled in turn. Tagged `source: "callsite"`.

On a stripped Go ELF binary (no symbols, no `.eh_frame`), the completion passes recover a working function set (prologue precision measured at 1.00 against the unstripped symbol table on the evaluation corpus).

### Function extents: the size precedence (ELF)

A function's extent must never run past its containing section. Where more
than one source declares a size, the first entry per address in the buckets
the disassembler reads is reconciled by this precedence:

1. **The symbol's `st_size`** (from the `symtab_symbols` / `dynamic_symbols`
   buckets): wins over both other sources;
2. **the unwind-table FDE range** (blint's own `.eh_frame` parse, exact
   `pc_range` values): wins over LIEF's `functions` size;
3. **LIEF's `Binary.functions` size** as listed.

A winning size that is impossible (wrapped at 2^64, or running past the end
of its containing section) is **dropped, not clamped**: the entry then takes
the next-known-start rule below. LIEF needs this repair: its eh_frame walk
misreads CIE augmentations that carry a personality routine (`zPLR`) and
hands out wrapped sizes on stripped C++ libraries (265 of 2,377 functions on
RnHello's arm64 `libc++_shared.so`, each decoding ~162,000 instructions to
the end of `.text`, 1.7 GB of metadata per file). The repair is counted in
`analysis_coverage.functions.function_sizes_rejected` (sizes dropped) and
`function_sizes_corrected` (sizes replaced by a higher-precedence source).
Symbol buckets are never mutated, so `st_size` stays comparable against
`llvm-readelf`.

On Mach-O, a function ends at the next `LC_FUNCTION_STARTS` entry or code
symbol. The linker folds neighbouring compact-unwind entries that share an
encoding, so a size taken from the gap between two entries can span several
functions. Sizes are only ever cut, never grown, and the number of functions
that were shortened is in `function_extent.sizes_corrected`. A Mach-O name that
cannot start a function is not disassembled: an address between the sections of
a segment, such as `__mh_execute_header`, or one in a section without
instructions in a segment that cannot execute, such as a data symbol. An
address that a decoded call reaches is always disassembled. The names left out
are listed in `non_code_names`, each with `name` and `address`, and the
memory-safety coverage does not count them as functions.

### The longest function that is decoded

The size of a function comes from the file, so two limits bound the work it
can cause, on every format. At most 16 MiB of a function are read, and at most
4,194,304 instructions are decoded, which is 16 MiB of four-byte instructions.
Only a run of shorter instructions, such as padding or data that a symbol
claims as code, reaches the second limit first. The limit counts a whole
function, including one whose ARM code is interrupted by data. A record that was
cut by either limit has `decode_limit_reached: true` and describes the part in
front of the cut. A function that ends before the limit has no such field, even
when its size was a guess that reached beyond the limit.
`analysis_coverage` counts these records in `functions.decode_limit_reached`
and lists `function_decode_limit_reached` in `degradations`.

A long function is decoded 4096 instructions at a time, and equal instructions
share their text and their operand record. Neither shows in the output.

## ARM32 (armeabi-v7a): per-function Thumb/ARM mode

A 32-bit ARM binary mixes ARM and Thumb functions (NDK-built armeabi-v7a code
is mostly Thumb, its PLT veneers are ARM), so one disassembler instance in one
instruction set state cannot decode the file. Per function, the mode comes
from, in order of confidence:

1. **Mapping symbols** (`$a` ARM code / `$t` Thumb code / `$d` data, with
   `.N` suffixes) from `.symtab`, scoped to the function's own section (a
   `.text` label says nothing about `.plt` bytes. These also drive the span
   rules below. Only present on unstripped builds.
2. **The symbol's Thumb bit**: `st_value & 1` marks a Thumb function and the
   address is `st_value & ~1`. LIEF's synthetic `__dt_init_array` /
   `__dt_fini_array` functions keep this convention: an array entry's stored
   word is the function pointer, bit 0 included.
3. **Call evidence**: a function already decoded in a known mode states its
   immediate targets' modes: `bl` (and tail `b`) never changes state, so
   the target shares the caller's mode; `blx #imm` exists to switch state,
   so its target takes the opposite. Evidence accrues in worklist order, so
   a caller placed after the target (by address) cannot help it.
4. **Data-pointer evidence**: a linker-relocated word (`.init_array` /
   `.fini_array` entries and other `R_ARM_RELATIVE` slots) that names a
   known function start states its mode by the same interworking bit 0.
   Packed relocations LIEF cannot decode contribute nothing; evidence is
   missed, never guessed.
5. **Neither evidence** (stripped, or unwind-table discoveries): both states
   are decoded and scored; the higher score wins. A stream ending (after
   trailing filler) on a terminator (a return, or a tail branch out of the
   span) scores +2, the shape a real function ends in; every immediate
   `b`/`bl`/`blx` votes +1 when its target is a known function start and −1
   when it leaves the executable ranges (wrong-mode decodes misread the
   halfwords into a spray of nonsense targets); landing exactly on the span
   end scores +1. Ties fall back to Thumb, the NDK default.

Each disassembled function records the outcome as `instruction_mode`
(`thumb`/`arm`) and the deciding evidence as `instruction_mode_source`
(`mapping_symbol`, `symbol_parity`, `call`, `data_pointer`, `arbiter`).

Within a function extent, only `$a`/`$t`-labeled code regions are decoded,
the rule `llvm-objdump` itself applies with mapping-symbol knowledge, so `$d`
literal pools, jump tables and un-labeled inter-section filler are never
disassembled. The skipped ranges are recorded per function as `data_spans`
(see `docs/METADATA.md`); a `instruction_lengths` prefix sum alone no longer
reconstructs line addresses on functions that carry them. Words nyxstone
cannot decode (a literal that forms no valid encoding) are skipped with a
resume on the next word rather than truncating the function at the pool, and
an entry whose address lies in no section at all (an `.ARM.exidx` row naming
inter-section padding) is skipped outright. The 1–3 byte offset probes used
elsewhere are disabled for ARM32: starts are 2/4-byte aligned and a mid-
instruction probe only produces garbage.

### nyxstone triples for 32-bit ARM (measured, nyxstone 0.1.8 / LLVM 18)

| triple                              | ARM state                     | Thumb state                    |
| :---------------------------------- | :---------------------------- | :----------------------------- |
| `arm-unknown-linux-android`         | partial (`bx lr` FAILS)       | n/a (ARM triple)               |
| `armv7-unknown-linux-android`       | correct (`mov r0, #1; bx lr`) | fails at first instruction     |
| `thumbv7-unknown-linux-android`     | garbage (`movs r1, r0`, ...)  | correct (`movs r0, #1; bx lr`) |
| `armv7/thumbv7-…-linux-androideabi` | each correct in its own state | each correct in its own state  |

No single `*-linux-android` triple decodes both states, and blint's
constructed tuple for this ABI (`arm-unknown-linux-android`) cannot decode
core ARM instructions at all, so the disassembler builds two instances from
the tuple's `armv7`/`thumbv7` spellings (environment preserved: `-android`,
`-androideabi`, `-gnu` all behave the same way) and picks per span. Immediates
print decimal (`mov r0, #1`), nyxstone's default style, in both states.

### ARM32 call and control-flow semantics (03/T3)

All rules are text tables over nyxstone's rendering, measured against the
NDK r28c `llvm-objdump` oracle on the A4a fixtures:

- **Calls.** `bl`/`blx` with an immediate operand are direct calls; `blx rN`
  is an indirect call through the register. The immediate is a signed
  PC-relative delta relative to: `addr+4` for Thumb `bl`; `Align(addr+4, 4)`
  for Thumb `blx #imm` (the interworking form targets a 4-aligned ARM
  address and the architecture rounds the base); `addr+8` in ARM state. A
  Thumb callee's address carries the interworking bit in the encoding; the
  resolved target is masked to the aligned start. Immediates parse in every
  IntegerBase style nyxstone can print (`#50`, `#0x32`, `#32h`).
- **Returns.** `bx lr` (any condition code), `pop {…, pc}` and the
  post-indexed `ldr pc, [sp], #4` end a function's linear flow; the
  size-less-window truncation consults them, which is what stops a blind
  window from absorbing the next function's leading bytes.
- **Tail calls.** A trailing unconditional `b #imm` whose target lies
  outside the function's extent is a tail call (PLT thunks, `-Oz` tail
  merging); a target inside is a local branch and creates no edge.
- **Jump tables.** `tbb [pc, rN]`, `tbh [pc, rN, lsl #1]` and
  `ldr pc, [pc, rN, lsl #2]` are intra-function dispatch: counted as
  conditional control flow, never as calls or jumps to outside targets.
- **PC-relative literal materialisation.** `ldr rN, [pc, #imm]` reads a
  literal word (Thumb PC `Align(addr+4,4)`, ARM `addr+8`); `add rN, pc`
  completes it to an absolute address; `ldr rM, [rN, #off]` through the
  completed base records the slot address. `blx` through such a register
  reports an `indirect_hint` named from the slot when the slot is a GOT
  entry with a relocation, and an unnamed hint when it is a vtable level
  (JNIEnv-style double indirection resolves no name; that is the JNI
  wave's model, not a guess).
- **PLT thunks.** A direct call or tail call to a `.plt` stub resolves the
  stub's exact address and names it from the import the stub transfers to,
  so the callgraph edge carries the imported name. The decoding lives in
  [`blint/lib/call_names.py`](../blint/lib/call_names.py) and covers every
  stub section; see [Named calls](#named-calls) below.
- **Function identity.** ARM32 function identity is the 2-byte-aligned
  address: symbol `st_value`s carry the Thumb bit, resolved call targets do
  not, and the discovery/promotion/window sets all work in the aligned
  space so a Thumb callee is never re-discovered as its own twin.

## Named calls

Every call whose target reaches an imported function carries the imported
name on its `direct_call_targets` record (`target_name`), and the call
graph surfaces it as an external `import` edge. The names come from the
binary's own tables only, through `blint/lib/call_names.py`: relocation
slots, the MIPS GOT layout, the dyld binding and indirect symbol tables,
and the PE import directories. Stripping a binary changes no name,
because stripping removes the static symbol table and none of these.

| Form | Formats and architectures | Where the name comes from |
| --- | --- | --- |
| `.plt`, `.plt.got`, `.iplt` | ELF, every architecture blint disassembles (x86-64, i386, AArch64, ARM32, RISC-V 64, MIPS64, PowerPC 64, s390x) | The stub's own GOT reference: the `jmp [rip + disp]` (plain, endbr or bound prefix; on i386 the absolute `jmp *abs32` and the PIC `jmp *disp(%ebx)` against `.got.plt`), the AArch64 `adrp x16`/`ldr x17` pair (keyed at the `bti c` that opens a BTI entry), the ARM32 `add ip, pc` entry with two `add`s or, from GNU ld's `--long-plt`, three (and the `bx pc; nop` Thumb veneer in front of it), the RISC-V `auipc`/`ld` pair, the PowerPC TOC-loading thunk (`addis 12, 2`/`ld 12`, or its short `ld 12, disp(2)` form), the s390x `larl`/`lg` entry. The GOT slot's relocation names the import. `.MIPS.stubs` entries load the lazy resolver, not the import, so they are named by the dynamic symbol index the entry passes in `$t8`. |
| `.plt.sec` | ELF x86-64 (CET builds) | The same rip-relative jump under `endbr64`; the `.rela.plt` slot names it. `llvm-objdump` prints these entries unnamed, so the corpus scorer checks them against the relocations. |
| GOT without a PLT (`-fno-plt`) | ELF x86-64 (`call [rip + slot]`), MIPS (`lw`/`ld $t9, disp(base)` then `jalr $t9`), AArch64 and RISC-V 64 loads through a computed page | The slot's relocation; on MIPS the GOT layout is derived from the dynamic tags (`DT_MIPS_LOCAL_GOTNO`, `DT_MIPS_GOTSYM`) and the dynamic symbol table, because MIPS binds no JUMP_SLOT relocations. `$gp` comes from the static `_gp` symbol while it is present and from the linkers' `.got + 0x7ff0` convention once stripped. The base may be any register whose value the function computed from `$gp`, or from `_gp_disp` and the entry address in `$t9`, the way clang's o32 code keeps the GOT pointer in `$16`. |
| PowerPC 64 thunks | ELF ppc64 and ppc64le, ELFv1 and ELFv2, both linkers | lld's `__plt_*` thunks in `.text` and GNU ld's `.glink` and `.init` entries load their slot TOC-relatively (r2 is TOC + 0x8000): `addis 12, 2, ha` then `ld 12, lo(12)` (`addis 11` and `ld 12, lo(11)` on ELFv1, whose slot is a function descriptor), or the short `ld 12, disp(2)` when the displacement fits, and then branch through CTR (`mtctr 12`, `bctr`); a TOC load without that branch is a local function and keeps its own name. The call usually lands on the thunk's TOC save (`std r2, 24(1)`, `40(1)` on ELFv1) one instruction earlier, which carries the same name. The slot's relocation names the import. The lazy `.glink` branch entries carry no slot reference and stay unnamed rather than being paired with relocations by position. |
| Mach-O `__stubs`, `__auth_stubs` | Mach-O x86_64, arm64, arm64e | The section's `reserved1` indexes the indirect symbol table and `reserved2` states the entry size, so both stub sections decode the same way. The binding table supplies the dylib through the two-level namespace. Only the one underscore Mach-O adds to C symbols is dropped: `___error` is `__error`. |
| PE IAT thunks and `__imp_` calls | PE x64, i386, ARM64 | The `.text` thunk's `jmp [rip + disp]` (absolute on i386; the `adrp x17`/`ldr x17`/`br x17` triple on ARM64) resolves onto an IAT entry, which the import directory names with its DLL, and the call reads the same `dll::name` as a call through the slot. A REX.W `jmp [rip + disp]` is a compiler's tail call inside a function, not a thunk. Linkers emit thunks without symbols, often after the last function, so a thunk that a direct `call` or `jmp` targets is also a function boundary. A `call [iat]` through a delay-load slot names from the delay-load directory: LIEF gives delay-load entries no slot address, so the slot is the descriptor's IAT plus the entry's position, and the `delay_imports` metadata rows carry it as `iat_address`. |

A stub whose reference cannot be decoded stays unnamed and is never named
from its position in the section; the corpus measurement
(`tests/scripts/call_name_coverage.py`) counts such sites under
`reference_gap`. A name that sits at a stub address without evidence of
its own (the synthesized `sub_<addr>`, the linkers' `__plt_*` and
`.plt_call.*` thunk spellings) is replaced by the import name.

The RISC-V, PowerPC 64 and s390x call shapes are recognized directly:
`auipc` + `jalr` with the destination as base (the PLT pair) is a direct
call and `auipc` + `jr` a tail call (nyxstone prints the `auipc` immediate
unsigned, so it is sign-extended); a `jalr` through a register a load
filled from a computed page is an `indirect_hint` named from the slot; `bl` (PowerPC, including nyxstone's
`.-delta` operand form) and `brasl` (s390x) are direct calls; a trailing
PowerPC `b` outside the function is a tail call. A number the resolver
cannot place never travels as a callee name.

### Symbol versions and libraries

The metadata records stay name-only; the engine reads versions and
libraries through `call_name_lookup(parsed_obj, metadata)`, keyed by the
address a call lands on (stub, slot or thunk), which returns the name, the
symbol version, and the supplying library. The version comes from the GNU
version tables behind the relocation's symbol (`memcpy` binds
`GLIBC_2.14`). The library comes from the binary where it can: the Mach-O
two-level namespace names the dylib, the PE import directory names the
DLL, and ELF needs the resolved dependency closure, which the lookup takes
from the metadata's symbol-provider map. Intermediate state stays out of
the metadata JSON.

## Calling conventions

Every reader of a calling convention takes its facts from one table,
`blint/lib/abi.py`: argument, return, caller-saved and callee-saved
registers, the stack rule (where arguments beyond the registers sit,
the slot size, and any home or shadow area the caller must reserve),
the stack, frame and link registers, the minimum stack alignment at a
call, and the variadic rule. Each record names the ABI document and
section its values come from, and register names are the operand
model's families (`rdi`, `x0`, `r3`; RISC-V `a0` is `x10`, MIPS `$a0`
is `r4`, PowerPC prints bare numbers `3`-`10`). The caller-saved set is
everything a call may leave changed: the volatile general-purpose,
floating-point and vector registers, and the link register the call
itself writes.

The conventions modelled: SysV x86-64, Win64, i386 cdecl, stdcall and
fastcall, AAPCS32 in its hard-float and soft-float builds, AAPCS64,
Apple's arm64 variant, RISC-V LP64D, MIPS o32 and n64, and PowerPC 64
ELFv2.

**How one is picked.** The format and the architecture decide most of
it: PE x86-64 is Win64, ELF and Mach-O x86-64 are SysV; a Mach-O or
`*-apple-*` arm64 slice takes Apple's variadic variant and every other
arm64 takes AAPCS64; a Mach-O 32-bit ARM slice is the base standard
(Apple's iOS ARMv6/ARMv7 convention passes floats in core registers),
except watchOS `armv7k`, which is the hard-float variant. The binary's
own evidence settles the rest: the ELF `e_flags` word carries the ARM
float ABI (`EF_ARM_ABI_FLOAT_HARD`/`SOFT`; with neither bit set the
base standard passes floats in core registers), the MIPS ABI field and
the ELF class (the field in bits 12-15 is `1` for o32, while o64 and the
EABIs are not modelled; an ELF64 with no ABI field is n64, and n32's
`EF_MIPS_ABI2` is not modelled), the RISC-V float ABI (only
`EF_RISCV_FLOAT_ABI_DOUBLE`, LP64D, is modelled), and the PowerPC ABI
level (bits 0-1: `2` is ELFv2; `1`, the big-endian ELFv1 function
descriptor ABI, is not; `0` leaves it unspecified, which is ELFv2 on
little-endian and undecided on big-endian). An empty triple names no
architecture and is never read as x86-64. On i386 PE the default is
cdecl, and a call site whose resolved callee carries a Microsoft
decoration reads that callee's own convention instead: `_name@N` is
`__stdcall`, `@name@N` is `__fastcall`.

**The Windows API table.** A 32-bit PE import is usually undecorated, so
its name does not say what it pops. `blint/data/win_api_stack.json`
states, per module and entry point, the argument bytes, the argument
count and whether the function is `cdecl`, derived from the signatures in
Microsoft's SDK and WDK metadata (the file's header names the packages,
versions and digests; `tests/scripts/generate_win_api_stack.py`
regenerates it). It is read only for calls the import tables resolve to
an import of a 32-bit PE image. API set contract names resolve through
their host, and ordinals through blint's ordinal table. A module the
table lists answers only for the names it lists, another module is not
guessed about, and a name with no stated module answers only when every
module listing it pops the same bytes. The table leaves out what it
cannot prove: types defined only for other architectures, a few entries
where the 32-bit import libraries disagree with the metadata, and the
whole of `ntoskrnl.exe` and `hal.dll`, which export `__fastcall`
functions the metadata does not mark as such.

**`abi_not_modelled` and `model_not_available`.** A binary whose
convention the table cannot decide is never analysed with another
architecture's or another convention's record. The per-function
analysis method says `abi_not_modelled` for it (counted in
`call_site_arguments_coverage.functions_no_abi`, mirrored as the
`callsite_abi_not_modelled` degradation), and `model_not_available`
when the table has the convention but the interpreter has no
instruction model for it. An s390x function, for example, reports
`abi_not_modelled` and no arguments rather than being decoded with
x86-64 rules.

**Call-site argument recovery per architecture.** The recovery runs
the same CFG fixed point everywhere; what differs is where the
convention puts arguments.

- x86-64 (SysV and Win64) and arm64 (AAPCS64 and Apple's variant)
  read the integer argument registers: `rdi, rsi, rdx, rcx, r8, r9` /
  `rcx, rdx, r8, r9`, `x0`-`x7`. On Win64 `rsi` and `rdi` survive a
  call, so a value staged in them before an earlier call still reads
  at the next one.
- i386 reads the stack at the offsets the cdecl/stdcall records state
  (4-byte slots at `esp+0` at the call, written by `push` sequences or
  `mov [esp+N]` stores). A fastcall-decorated callee reads `ecx`,
  `edx`, then the stack. On PE a callee may pop its own arguments
  (`__stdcall`) and an undecorated name does not say whether it does.
  For an import the Windows API table lists, the stack pointer moves by
  the bytes it pops (none for `cdecl`, so the caller's own `add esp, N`
  still applies). The call has to be direct, through an absolute import
  slot, or through a register that only one slot's value can have
  reached. Such a callee may have written through a frame address it was
  passed, so the slots from that address upward are forgotten. After any
  other call, one to a local function included, the stack pointer is rebased to a fresh base: slots the caller addresses
  through `ebp` keep their values, while `esp`-relative slots from before
  the call are no longer located.
- ARM32 reads `r0`-`r3`, then the stack at `sp+0` in 4-byte slots
  (the fifth argument onward).
- RISC-V reads `a0`-`a7`; MIPS `o32` reads `$a0`-`$a3` with stack
  arguments from `sp+16` behind the 16-byte home area, `n64` reads
  `$a0`-`$a7` with stack arguments from `sp+0`; both apply the branch
  delay slot before a call's effects, which is where compilers stage
  arguments at `-O2`.
- PowerPC 64 reads `r3`-`r10`; arguments past them sit at `sp+0x60`,
  after the 64-byte parameter save area the caller reserves at
  `sp+0x20`.

**Which stack slots are arguments.** No prototype says how many
arguments a callee takes, so the stack positions a record reports are
bounded by what the caller visibly does. Only slots written since the
previous call count: the callee owns the stack arguments it was passed
and may change them, and saved registers or locals stored before that
call are not this call's arguments. A convention with argument
registers reads the stack only when the caller wrote every argument
register since the previous call, because a callee with stack
arguments receives all its register arguments first. The read stops at
the first slot not written since that call, trailing slots whose value
is unknown are dropped, and a decorated i386 PE callee is read no
further than the `N` bytes its decoration states. An i386 PE import the
Windows API table lists with a fixed parameter list is read no further
than the bytes of its parameters. Writes the models do
not decode (x87 and SSE stores, read-modify-write instructions on
memory, VFP and NEON stores, a stack pointer moved by a register amount)
forget the bytes or the stack pointer rather than leave an earlier
value behind. A local that happens to sit directly above the outgoing
area and was written since the previous call can still extend the run
on i386, where every argument is on the stack.

**Positions and floats.** A position counts argument slots, not C
parameters: a 64-bit value takes two positions on a 32-bit target (an
aligned register pair on ARM32 and MIPS o32, two stack slots on i386).
The record reads integer registers and stack slots only. Where a
convention passes a float there (every float on i386 and AAPCS32
soft-float, unnamed floats under Win64, AAPCS32 hard-float, RISC-V, the
MIPS ABIs and PowerPC ELFv2), the reported value is the float's bit
pattern; nothing in the record says the slot held a float, so a consumer
must know the callee's parameter types before reading a position as a
size. SysV x86-64 and AAPCS64 classify unnamed floats into the
SSE/vector registers, which the record never reads, and Apple's arm64
puts every variadic argument on the stack.

## `instruction_metrics` Sub-structure

The `instruction_metrics` dictionary contains counts for specific categories of instructions found during disassembly:

| Field Name                  | Type    | Description                                                                                   |
| :-------------------------- | :------ | :-------------------------------------------------------------------------------------------- |
| `call_count`                | Integer | Number of `call` instructions.                                                                |
| `conditional_jump_count`    | Integer | Number of conditional jump instructions (e.g., `je`, `jne`, `jg`, `jle`, and `b.eq`, `cbz` or `tbnz` on AArch64).                     |
| `xor_count`                 | Integer | Number of `xor` instructions.                                                                 |
| `shift_count`               | Integer | Number of shift/rotate instructions (e.g., `shl`, `shr`, `rol`, `ror`).                       |
| `arith_count`               | Integer | Number of arithmetic/logical instructions (e.g., `add`, `sub`, `imul`, `and`, `or`).          |
| `ret_count`                 | Integer | Number of `ret` instructions.                                                                 |
| `jump_count`                | Integer | Number of `jmp` instructions.                                                                 |
| `simd_fpu_count`            | Integer | Number of `simd` instructions.                                                                |
| `unique_regs_read_count`    | Integer | Number of unique registers read within the function (aggregated from all instructions).       |
| `unique_regs_written_count` | Integer | Number of unique registers written to within the function (aggregated from all instructions). |

The call, branch and return counts use each architecture's own spellings,
as nyxstone prints them: `bl`/`blr` on AArch64; `jal`/`jalr` and
`beqz`-style branches on RISC-V; `jal`/`jalr $t9` and `beq`/`bnez` on
MIPS; `bl`/`bctrl`, `bt`/`bf`/`bdnz` and `blr` on PowerPC 64;
`brasl`/`basr`, the masked `jne`/`jgne`/`ber` and compare-and-branch
forms, and `br` on s390x. Loop detection reads their branch targets the
same way: offsets from the branch on RISC-V, MIPS (`bnez $2, -4`) and
PowerPC (`.-8`), absolute addresses on s390x. `has_indirect_call` on these
targets means a transfer through a register: a RISC-V `jalr`/`jr` whose
base no `auipc` set just before, a PowerPC transfer through CTR, an
s390x `basr`.

### `instructions_with_registers` Sub-structure

Each element in the `instructions_with_registers` list is a dictionary corresponding to a single disassembled instruction. It contains:

| Field Name     | Type            | Description                                                                                      |
| :------------- | :-------------- | :----------------------------------------------------------------------------------------------- |
| `regs_read`    | List of Strings | A list of register names that are _read_ as part of this specific instruction's operation.       |
| `regs_written` | List of Strings | A list of register names that are _written to_ as part of this specific instruction's operation. |

#### Understanding Register Usage

The `regs_read` and `regs_written` fields (both globally for the function and per-instruction) provide a first-pass approximation of register usage. They analyze the textual representation of the assembly instruction.

- **`regs_read`**: Indicates registers whose current value is used by the instruction.
  - Example: `add rax, rbx`
    - `regs_read`: `["rax", "rbx"]` (The values in `rax` and `rbx` are inputs to the addition).
- **`regs_written`**: Indicates registers whose value is modified or set by the instruction.
  - Example: `add rax, rbx`
    - `regs_written`: `["rax"]` (The result of `rax + rbx` is stored back into `rax`).
- **Implicit Operands**: Some instructions implicitly read or write specific registers (e.g., `push`/`pop` use `rsp`; `call`/`ret` affect `rsp` and `rip`). The analysis attempts to account for common implicit behaviors for certain instruction types, but coverage might not be exhaustive.
- **Memory Operands**: Instructions accessing memory via addresses calculated from registers (e.g., `mov rax, [rbx + rcx*2]`) indicate that `rbx` and `rcx` are read (used for address calculation). The destination `rax` is written.
- **Limitations**: This analysis is based on parsing the assembly text string. It provides a good approximation for common instructions but might be inaccurate for highly complex or obfuscated code, or for instructions not explicitly handled in the parsing logic.

---

## Use Cases

1.  **Binary Fingerprinting and Diffing:** Compare binaries by matching functions based on their `assembly_hash` or `instruction_hash`. This helps identify identical or modified functions between different versions or variants of a binary.
2.  **Vulnerability Detection:** Identify functions containing specific instruction patterns or sequences associated with known vulnerabilities or insecure coding practices. The `instruction_metrics` can highlight functions with unusual numbers of certain instructions.
3.  **Malware Analysis:** Analyze the disassembled code for suspicious patterns, such as indirect calls (`has_indirect_call`), system calls (`has_system_call`), or cryptographic operations (`has_crypto_call`). The `assembly` field allows for manual inspection.
4.  **Code Similarity Analysis:** Group functions based on their `assembly_hash` or `instruction_hash` to find duplicated or similar code blocks within a binary.
5.  **Function Characterization:** Quickly assess the nature of a function using the `function_type` field and boolean flags (`has_loop`, `has_security_feature`, etc.). This can help prioritize analysis or identify specific types of functions (e.g., PLT thunks).
6.  **Call Graph Approximation:** Use the top-level `callgraph` object, which is derived from per-function `direct_call_targets` entries (including `kind` values such as `direct`, `indirect_hint`, and `tailcall`) and confidence scoring.
    - blint now emits this approximation directly in top-level metadata as `callgraph` with deterministic node IDs and counted edges.
    - Ambiguous targets (same symbol name in multiple internal nodes) and unresolved targets are emitted under `callgraph.external`.
7.  **Security Feature Verification:** Confirm the presence of control-flow integrity features.
    - **Intel CET:** Check `has_security_feature` for `endbr` instructions.
    - **ARM64 PAC:** Check `has_pac` for pointer signing instructions. This confirms that protections claimed in headers are actually compiled into the code.
8.  **Register Usage Analysis:**
    - **Identify Potential Arguments:** Functions that read specific registers (especially those used for argument passing conventions like `rcx`, `rdx`, `r8`, `r9` on Windows x64 or `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9` on System V AMD64 ABI) at the beginning might be taking arguments via those registers.
    - **Track Data Flow:** By examining `instructions_with_registers`, you can trace how data moves through registers within a function. For example, seeing `rax` written by one instruction and then read by a subsequent one.
    - **Detect Register Preservation:** Check if a function modifies callee-saved registers (like `rbx`, `rbp`, `r12-r15` on x64) without restoring them, which might violate calling conventions or indicate specific behavior.
    - **Spot Unusual Register Patterns:** Functions that read or write an unusually large number of registers might be complex, perform context switching, or manipulate state extensively.
9.  **Analyzing Proprietary Hardware Features (Apple Silicon):**

The `proprietary_instructions` and `sreg_interactions` fields provide powerful insights into how software leverages Apple's custom silicon features. This is critical for security research, anti-tampering analysis, and performance tuning on macOS and iOS.

- **Detecting Advanced Security Hardening:**
  - Use Case: A kernel extension or system daemon uses hardware-enforced memory permissions that are stronger than standard ARM features.
  - blint Findings: The sreg_interactions list contains "SPRR_CONTROL" or "GXF_CONTROL".
  - Analysis: This indicates the function is setting up or entering a "Guarded Execution" mode (GXF) or manipulating the Secure Page Table (SPRR). This code is highly security-sensitive and is likely part of Apple's core operating system defenses, such as protecting kernel memory or DRM components.

- **Identifying Anti-Debugging and Anti-Emulation:**
  - Use Case: A protected application wants to detect if it's being run under a debugger or in an emulator. It does this by reading hardware performance counters, which behave differently in virtualized environments.
  - blint Findings: The sreg_interactions list contains "PERF_COUNTERS".
  - Analysis: This is a strong indicator of an anti-analysis technique. The function is likely measuring execution time or specific hardware events to detect anomalies caused by debuggers or emulators
- **Finding Performance-Critical Code:**
  - Use Case: A high-performance application uses Apple's custom matrix co-processor for machine learning or signal processing tasks.
  - blint Findings: The proprietary_instructions list contains "AMX" (Apple Matrix Coprocessor).
  - Analysis: This function is a candidate for performance analysis. It directly leverages specialized hardware, and any changes to it could have significant performance implications.
- **Locating Kernel-Level Pointer Authentication Logic:**
  - Use Case: The kernel is configuring Pointer Authentication (PAC) keys to protect its own function pointers from being overwritten in an attack.
  - blint Findings: The sreg_interactions list contains "PAC_KEYS".
  - Analysis: This function is manipulating the hardware keys used for pointer signing and authentication. It is a critical part of the system's control-flow integrity and a high-value target for security researchers.

---

## Examples

Example 1: Standard x64 Arithmetic

Consider a simple function that adds two numbers passed in `rcx` and `rdx`, stores the result in `rax`, and returns.

**Disassembly Snippet:**

```assembly
simple_add:
   push rbp
   mov rbp, rsp
   mov rax, rcx  ; Move first argument (rcx) to rax
   add rax, rdx  ; Add second argument (rdx) to rax
   pop rbp
   ret
```

**Corresponding `disassembled_functions` Entry (Simplified):**

```json
{
  "0x140012345::simple_add": {
    "name": "simple_add",
    "address": "0x140012345",
    "assembly": "push rbp\nmov rbp, rsp\nmov rax, rcx\nadd rax, rdx\npop rbp\nret",
    "instruction_count": 6,
    "instruction_metrics": {
      "arith_count": 1,
      "call_count": 0,
      ...
      "unique_regs_read_count": 4,
      "unique_regs_written_count": 3
    },
    "regs_read": ["rbp", "rsp", "rcx", "rdx"],
    "regs_written": ["rbp", "rsp", "rax"],
    "instructions_with_registers": [
      {
        "regs_read": ["rbp", "rsp"],
        "regs_written": ["rsp"]
      },
      {
        "regs_read": ["rsp"],
        "regs_written": ["rbp"]
      },
      {
        "regs_read": ["rcx"],
        "regs_written": ["rax"]
      },
      {
        "regs_read": ["rax", "rdx"],
        "regs_written": ["rax"]
      },
      {
        "regs_read": ["rsp"],
        "regs_written": ["rbp", "rsp"]
      },
      {
        "regs_read": ["rax", "rsp"],
        "regs_written": ["rsp"]
      }
    ]
    ...
  }
}
```

Example 2: Analyzing ARM64 PAC Compliance

This example demonstrates how `has_pac` helps analysts confirm that a critical function is protected by Return Address Signing.

**Disassembly Snippet (ARM64 Windows):**

```assembly
secure_function:
   pacibsp                      ; Sign return address (LR) using SP and Key B
   stp    x29, x30, [sp, #-16]! ; Save frame pointer and signed LR to stack
   mov    x29, sp               ; Setup frame pointer
   ...
   ldp    x29, x30, [sp], #16   ; Restore frame pointer and signed LR
   autibsp                      ; Authenticate return address (check signature)
   ret                          ; Return (will fault if signature mismatch)
```

**Corresponding `disassembled_functions` Entry:**

```json
{
  "0x140001000::secure_function": {
    "name": "secure_function",
    "has_pac": true,
    "assembly": "pacibsp\nstp x29, x30, [sp, #-16]!\nmov x29, sp\n...\nldp x29, x30, [sp], #16\nautibsp\nret",
    "instruction_metrics": { ... },
    ...
  }
}
```

**Analysis:**
The presence of `has_pac: true` and the visible `pacibsp`/`autibsp` instructions confirm that this function is actively hardened against ROP attacks. If `has_pac` were false for a critical function in a high-security binary, it would indicate a potential vulnerability or build misconfiguration.

Example 3: Analyzing an Apple Silicon Security Function

Consider a hypothetical function on macOS that configures memory permissions.

```
_configure_secure_memory:
   stp    x29, x30, [sp, #-16]!
   mov    x29, sp
   mrs    x0, s3_6_c15_c1_0  // Read SPRR_CONFIG_EL1
   orr    x0, x0, #1         // Set the SPRR_CONFIG_EN bit
   msr    s3_6_c15_c1_0, x0  // Write back to enable SPRR
   ldp    x29, x30, [sp], #16
   ret
```

Corresponding `disassembled_functions` attribute:

```json
{
  "0x1000abcde::_configure_secure_memory": {
    "name": "_configure_secure_memory",
    "address": "0x1000abcde",
    "assembly": "stp x29, x30, [sp, #-16]!\nmov x29, sp\nmrs x0, s3_6_c15_c1_0\norr x0, x0, #1\nmsr s3_6_c15_c1_0, x0\nldp x29, x30, [sp], #16\nret",
    "proprietary_instructions": [],
    "sreg_interactions": [
      "SPRR_CONTROL"
    ],
    "regs_read": ["x29", "x30", "sp", "x0"],
    "regs_written": ["x29", "x30", "sp", "x0"],
    "instructions_with_registers": [
      // ...
      {
        "regs_read": [],
        "regs_written": ["x0"]
      },
      // ...
    ]
    ...
  }
}
```

---

## Disassembly Approach: Strengths and Limitations

blint's disassembly engine is designed for resilience, especially when analyzing stripped firmware (extracted using [binwalk](https://github.com/ReFirmLabs/binwalk)) and other non-standard binaries.

```
[ Get Function Address & Size from Metadata ]
                |
                V
 [ Fetch Bytes (Dual-Strategy) ]
  /                           \
[1. Manual Segment Lookup]   [2. LIEF VA-to-Offset] --> (Whichever succeeds first)
                |
                V
 [ Disassembly Heuristic ]
  /         |          \
[ LLVM Tuple? ] [ MIPS16? ] [ microMIPS? ] --> (For each mode, also try small offsets 0-3 and smaller disassembly)
                |
                V
 [ SUCCESS ] -> [ Analyze Instructions & Generate Metrics ]
```

- _Strength:_ Hybrid Byte Fetching. blint first attempts a manual, segment-based calculation to find a function's bytes, which is highly effective for firmware where symbol addresses may not align with LIEF's standard view. If that fails, it falls back to LIEF's canonical virtual_address_to_offset method, which correctly handles standard ELF files. This hybrid approach maximizes the number of functions found.
- _Strength:_ Multi-Mode Disassembly. Thanks to nyxstone and LLVM, blint supports a range of architecture and cpu supported by LLVM. For MIPS binaries, blint doesn't just assume one instruction set. It intelligently attempts to disassemble a function as MIPS32, then MIPS16, and finally microMIPS. This is crucial for correctly analyzing firmware binaries that mix standard and compressed instruction sets.
- _Strength:_ Mach-O and PE coverage. nyxstone only initializes LLVM's ELF object backend, so blint remaps Mach-O (`*-apple-*`) and PE (`*-windows-msvc`) target triples onto an equivalent ELF triple for the disassembler instance only (instruction decoding is identical across object formats) while keeping the real `llvm_target_tuple` in the metadata. This is what enables disassembly of macOS/iOS and Windows binaries.
- _Strength:_ Imported-call resolution. For Mach-O, blint resolves calls made through `__stubs` (via the indirect symbol table) and the GOT (via the dyld binding table) to their demangled imported symbol names. These are recorded at call sites and surfaced in the callgraph as external `import` edges instead of being misattributed to internal functions.
- _Strength:_ Offset Probing. blint also probes small offsets (0-3 bytes) from the reported function address. This handles common cases where a symbol points to a data word or is slightly misaligned from the first true instruction.
- _Limitation:_ Heuristic Register Analysis. The `regs_read` and `regs_written` attributes are generated by a _pattern-matching_ heuristic, not a full data-flow analysis. They provide a good overview but may be inaccurate for complex instructions or unusual addressing modes. They are best used for initial triage, not for precise exploit development.
- _Limitation:_ Heuristic Register Analysis. The `regs_read` and `regs_written` attributes are generated by a _pattern-matching_ heuristic, not a full data-flow analysis. They provide a good overview but may be inaccurate for complex instructions or unusual addressing modes. They are best used for initial triage, not for precise exploit development.

---

## COFF Object Files

The code of a COFF object cannot be decoded in place. Compilers give most
functions a section of their own that starts at offset zero, and every
reference to another section or to an undefined symbol is a relocation whose
bytes are still a placeholder. For an x86, x86-64 or ARM64 object,
`blint/lib/coff_image.py` therefore does the part of a linker's work that the
decoding needs. It works on copies and writes nothing to disk.

**Addresses are synthetic.** The loaded sections are placed one after another
from `0x2b000000`, grouped by permission and in file order, so the addresses
never overlap and are the same on every run. They are not where the code is
loaded when it runs. Each function record also carries `section`,
`section_index` and `section_offset`, which locate the function in the file.
The [`coff_layout`](./METADATA.md#for-coff-object-files) block lists the
address given to each section.

A record that has `synthetic_addresses: true` uses addresses of this layout
throughout: in its key, its blocks, its call targets, its jump tables and the
numbers of its listing. The call targets, jump tables and callgraph nodes also
have a `section_location` with the `section`, `section_index`,
`section_offset` and `synthetic_address`. A function without a symbol is named
after its place: `sub_1_20` starts at offset `0x20` of section 1. The name is the
same wherever it occurs, in `discovered_functions`, in the callgraph and in
`call_site_arguments`.

On x86, `relocated_operands` lists the lines whose operand is a number that the
layout put there. Each has the `line`, the `instruction` with the operands as
the object states them (`lea eax, [.rdata[2]+0x4]`), and the `operands` with
their `synthetic_address`, or their `synthetic_offset` for a distance from the
image base. Any other number in the listing is the program's own, even when it
has the value of an address of the layout: a call or a jump table through such a
constant has no known target. Branches and RIP-relative operands print
distances, which follow from the layout.

**Relocations** are applied with the addends stored in the section bytes:

| Machine | Types |
| :------ | :---- |
| x86-64 | `ADDR64`, `ADDR32`, `ADDR32NB`, `REL32`, `REL32_1` to `REL32_5`, `SECTION`, `SECREL` |
| x86 | `DIR32`, `DIR32NB`, `REL32`, `SECTION`, `SECREL` |
| ARM64 | `BRANCH26`, `BRANCH19`, `BRANCH14`, `PAGEBASE_REL21`, `REL21`, `PAGEOFFSET_12A`, `PAGEOFFSET_12L`, `ADDR64`, `ADDR32`, `ADDR32NB`, `REL32`, `SECTION`, `SECREL`, `SECREL_LOW12A`, `SECREL_HIGH12A`, `SECREL_LOW12L` |

A relocation that cannot be applied leaves the bytes as they are. It is
counted in `coff_layout.relocations_skipped` as `unknown_type`,
`site_outside_section`, `target_unavailable` or `out_of_range`, and
`analysis_coverage.degradations` gains `coff_relocations_skipped`.

**Calls to undefined symbols** resolve to the normalised import name. Each
undefined symbol gets a slot in a synthetic import table, so a call through
`__imp_SECUR32$LsaConnectUntrusted` appears as
`SECUR32.dll::LsaConnectUntrusted` in `direct_calls`, in the callgraph's
`external` list and in `call_site_arguments`. A direct call to an undefined
symbol is named the same way. A call through the memory of a symbol without
the `__imp_` prefix, as in `extern void (*fp)(int); fp(7);`, goes to whatever
the variable holds and names no callee.

**The image base.** `__ImageBase` is the start of the layout, as it is the
start of the image when a linker defines it. A jump table of image-relative
addresses, which MSVC and clang write for `switch`, is therefore followed like
one in a linked image.

**32-bit x86 conventions.** The import name has lost its decoration, so each
entry of `direct_call_targets` carries it as `decorated_name`, and the
argument recovery reads the convention from there: `_LsaClose@4` is stdcall and
`@name@12` fastcall. `callee_pop_bytes` is stated for cdecl and stdcall. A
fastcall name counts the arguments in registers too, without saying which those
are, so no count is stated for one with arguments. The convention table has no
vectorcall (`name@@16`), and calls to such a function have no recovered
arguments.

**Function extents.** A function ends at the next function symbol, at a table
of three or more adjacent pointer relocations (a jump table that the compiler
placed in the code section) or at the end of its section. Bytes between two
known functions are not searched for more. Code in a section without a
function symbol is: its start is taken for a function (`section-start`), and
the rest is searched as in a PE. What is found there is listed in
`discovered_functions` by section and offset. A code section that defines
functions is decoded even when its flags tell the linker to drop it, because a
loader need not heed them.

**A weak function** that the object defines is listed under its own name, not
under the compiler's name for the default, and calls to it stay in the object.

Limits:

- Other machines, ARM64EC and 32-bit ARM among them, are not decoded.
  `disassembly_skipped` carries `coff_machine_not_supported`, or
  `coff_layout_failed` when the tables are too damaged to lay out.
- An ordinary undefined symbol names no library, so `ExitProcess` in an object
  is not [treated as no-return](#calls-treated-as-no-return), which requires
  the library to be known.
- The memory-safety rules run on x86-64 objects only when they are
  [selected explicitly](./MEMORY_SAFETY.md#coff-objects). Otherwise the coverage
  record says `platform-not-claimed` even when the functions were disassembled.

---

## More Than One Instruction Set in One File

Two inputs carry more than one instruction set, and blint never decodes
bytes under an architecture that does not own them. Both splits run the same
disassembler once per instruction set and tag every function record with what
it was decoded as.

### Universal Mach-O: every slice

A fat binary is one Mach-O per slice. The primary slice keeps the top-level
keys (`functions`, `disassembled_functions`, `call_site_arguments`, ...), so a
thin build's output is exactly what it always was. With `--disassemble`, every
other slice is decoded under its own architecture and lands in the
`slice_disassembly` block, keyed by fat index:

```json
"slice_disassembly": {
  "1": {
    "index": 1,
    "arch": "arm64e",
    "binary_type": "MachO",
    "triple": "aarch64-apple-macosx",
    "architecture": "aarch64",
    "convention": "apple-arm64",
    "functions": [ ... ],
    "discovered_functions": [ ... ],
    "disassembled_functions": { ... },
    "call_site_arguments": [ ... ],
    "call_site_arguments_coverage": { ... },
    "functions_disassembled": 134
  }
}
```

- `arch` is the cpu type and subtype spelling the slice's header names
  (`x86_64`, `x86_64h`, `arm64`, `arm64e`, `arm64e.x1`; an unknown arm64
  subtype becomes `arm64.subtypeN`). Every function record in the block
  carries the same value in its `slice` field, so a merged view always knows
  where a function came from. The subtype does not change the decode: arm64e
  and arm64e.x1 are AArch64 (Apple's pointer-authentication variants, decoded
  with the standard feature set, so `paciasp` and the arm64e.x1-only
  `pacibsppc` come out as instructions, not data), and `llvm_target_tuple`
  stays the plain architecture.
- `convention` is the calling convention the slice's call sites are read
  under (`apple-arm64` on arm64 slices, `sysv-x86_64` on x86_64 slices);
  `convention_reason: "abi_not_modelled"` appears instead of `convention`
  when the architecture has no record, and call-site recovery then refuses
  rather than borrowing another convention's registers.
- The slice runs the same function discovery a thin build's primary slice
  gets, so a slice's function set and windows match what the same code
  produces as a thin file.
- Stack-built strings and the callgraph are per-binary facts that stay on the
  primary slice's keys; slice blocks carry call-site arguments but not them.
- A slice whose encryption protects its code gets
  `disassembly_skipped: "fairplay_encrypted"` in its block, and a slice that
  fails to parse gets `slice_not_parseable`, instead of a decode.

### ARM64EC and ARM64X: the CHPE code range map

An ARM64EC image is a PE whose executable code mixes AArch64 code (compiled
to the ARM64EC ABI) with real x86-64 code, and an ARM64X image adds a third
kind. Which bytes are which is stated nowhere in the COFF header: an ARM64EC
image carries `AMD64` in its machine field so x64 tooling accepts the file,
and an ARM64X image carries `ARM64`. The authority is the code range map in
the CHPE load configuration (Microsoft documents it as
`IMAGE_ARM64EC_CHPE_METADATA` in "Understanding Arm64EC ABI and assembly
code"). blint reads it for exactly these images into `chpe_code_ranges`:

```json
"chpe_code_ranges": {
  "status": "parsed",
  "version": 2,
  "ranges": [
    {"start": "0x1000", "end": "0x2bb0", "type": "arm64ec"},
    {"start": "0x3000", "end": "0x4010", "type": "x86_64"}
  ]
}
```

The range types are `arm64`, `arm64ec` and `x86_64` (LIEF names the last
AMD64), the addresses are RVAs, and the map exists only on these images, so
every other PE's metadata is unchanged. With `--disassemble`, each kind is
decoded by its own run with its own triple, and the results merge into
`disassembled_functions` with two extra fields per record:

- `code_range`: the range kind the function sits in (`arm64`, `arm64ec` or
  `x86_64`).
- `arch_target`: the target that decoded it and whose convention its call
  sites are read under. ARM64 and ARM64EC ranges decode as AArch64; the
  ARM64EC kinds keep the `arm64ec-pc-windows-msvc` spelling, which selects
  the ARM64EC convention in the ABI table rather than plain AAPCS64.

Stack-built strings and call-site arguments are recovered per kind with that
kind's convention, so x64 ranges are read under Win64 and the ARM64EC ranges
under the ARM64EC record. The image's nominal `llvm_target_tuple` becomes
`arm64ec-pc-windows-msvc` or `arm64x-pc-windows-msvc`: neither of the header's
architectures speaks for the whole image.

What refuses, by design:

- An ARM64EC or ARM64X image whose code range map is missing or unreadable is
  not disassembled at all: `disassembly_skipped` carries
  `chpe_code_range_map_unavailable`, and no architecture is guessed from the
  header.
- A function whose decoded extent crosses a boundary between range kinds is
  dropped and named in `disassembly_skipped_functions` with the reason
  `crosses-code-range` (the memory-safety coverage record lists it under the
  same reason): a listing that changes instruction set mid-way is two
  functions' bytes, and decoding it with either architecture would be a
  guess. Every decoded byte is checked, not just the two ends, and a function
  that starts in a gap no range covers is dropped the same way with the reason
  `outside-code-range`.

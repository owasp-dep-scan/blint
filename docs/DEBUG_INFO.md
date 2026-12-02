# Debug information in blint

blint reads the DWARF debugging information a binary's compiler left behind, on every format blint parses: ELF, Mach-O, PE and WebAssembly. This document describes what the reader returns, where it finds the bytes, the options and budgets that control it, and what it deliberately does not do.

The reader lives in `blint/lib/debuginfo/` and decodes DWARF versions 2 to 5 with [pyelftools](https://github.com/eliben/pyelftools) from section bytes that [lief](https://lief.re) already parsed, so a scan parses each binary once.

## What it returns

For one binary the reader produces:

- **The line table**: every row the state machine emits, with its address, resolved source file, line, column, statement flag and end-of-sequence marker. `address_to_line(address)` answers for one address; `lines_at(address)` returns every position an address carries when compilers share one instruction between several lines.
- **Subprograms**: every concrete function range, from `DW_AT_low_pc`/`DW_AT_high_pc` pairs and from `DW_AT_ranges` (`.debug_ranges` and `.debug_rnglists` alike), named through the linkage name, the name, or the abstract origin. `function_at(address)` picks the smallest containing range, the way the memory-safety truth files do.
- **Inlined subroutines**: one record per range with the call file, line and column it was inlined from, and the unit's own source file, which tells a call site in the user's code from one in a header.
- **Local variables and parameters**: name, declaration file and line, a decoded frame location where the expression is a plain frame-base offset (`DW_OP_fbreg`), a call-frame-address offset, or a register (plus offset), and the type extent: array dimensions multiplied out, the element size included. Any other location expression is recorded as `not_decoded` with its opcode names, never guessed.
- **Compile units**: the language (a `DW_LANG_*` name and its raw code), the producer string and the DWARF version.

A binary without debug information yields an empty result: no error, no source positions, nothing logged above debug level. A malformed section is recorded with its name and the parser error, and the rest of the read goes on; the same applies to budgets (below). The reader never raises through a scan.

## Where the bytes come from

- **ELF**: the `.debug_*` sections. `SHF_COMPRESSED` sections are decompressed (zlib always; zstd when the optional `zstandard` module is installed, and reported as not decoded otherwise, without adding a dependency), and legacy `.zdebug_*` sections (`ZLIB` marker plus big-endian size) are decompressed too. Decompression stops at the size the section's header declares and at `BLINT_MAX_DEBUG_SECTION_BYTES` (default 1 GiB per section); a stream that would produce more is recorded as an error instead of being decompressed. A `.gnu_debuglink` section and the `.note.gnu.build-id` note are read when the caller asks for separate-debug-file following.
- **Mach-O**: the binary's own `__DWARF` segment when present, otherwise the `.dSYM` bundle beside it (`<name>.dSYM/Contents/Resources/DWARF/<name>`). The bundle's UUID must match the binary's `LC_UUID`; a mismatched bundle is ignored with a warning, because line numbers from another build are worse than no source positions. For a universal binary the reader reads the slice blint already analyses, the fat image's first slice; reading every slice is separate work.
- **PE**: sections named `.debug_*`, including names longer than eight characters, which are resolved through the COFF string table (lief reports them as `/<offset>`). The CodeView record of the debug directory (signature, GUID, age, PDB path) is returned as-is; PDB contents are not read.
- **WebAssembly**: the `.debug_*` custom sections, read from the module headers directly. DWARF addresses in a wasm module are code offsets, which is also what the line rows carry, so no translation applies.

Separate debug files are followed only when the binary itself carries no debug information. The lookup searches the binary's own directory (and its `.debug` subdirectory) plus the directories given with `--debug-dir` or `BLINT_DEBUG_DIR`, and nowhere else:

1. `<directory of the binary>/<debuglink name>`, then `<directory of the binary>/.debug/<debuglink name>`, then `<debug dir>/<debuglink name>` and `<debug dir>/<absolute directory of the binary>/<debuglink name>` (the layout GDB and the distributions use, such as `/usr/lib/debug/usr/lib/x86_64-linux-gnu/libz.so.1.debug`). The name is treated as a plain file name, so a link with a separator or a colon (a Windows drive or stream) in it is unusable, and the candidate file's CRC32 must match the one the section records.
2. `<root>/.build-id/<first two hex digits>/<remaining digits>.debug` for each root, from the GNU build id note. The file found there must carry the same build id.

Every candidate, and the `.dSYM` bundle's DWARF file, is resolved with its symbolic links and must still lie inside one of the searched directories.

## Options, environment variables and budgets

- `--debug-info`: read the compile units into the metadata under the `compile_units` key. Only each unit's own attributes are read for this, not its line table or entries, and they are read after the parse cache (`--cache`), so a `.dSYM` bundle or debug file added later is seen by the next run. Without it (or `--disassemble`, which implies it) the reader does not run and existing output is unchanged.
- `--debug-dir DIR` (repeatable), plus `BLINT_DEBUG_DIR` (`os.pathsep`-separated): directories searched for separate debug files, after the binary's own directory.
- `BLINT_MAX_DEBUG_COMPILE_UNITS` (default 4096), `BLINT_MAX_DEBUG_DIES` (default 1000000) and `BLINT_MAX_DEBUG_LINE_ROWS` (default 2000000): per-binary caps. A limit of 0 means unlimited. Exceeding one stops that binary's read, keeps everything read so far, and records which budget stopped it and at what limit.

## The `compile_units` metadata key

With `--debug-info` or `--disassemble`, the metadata JSON gains one key, `compile_units`: a list with one record per compilation unit.

```json
[
  {
    "name": "/corpus/src/binary/bin08_cpp_families.cpp",
    "comp_dir": "/tmp/build",
    "producer": "Homebrew clang version 22.1.8",
    "language": "DW_LANG_C_plus_plus_14",
    "language_code": 33,
    "dwarf_version": 4
  }
]
```

`name` and `comp_dir` are as the compiler recorded them. An empty list means the binary carries no debug information. Nothing else in the metadata changes.

## Known limits

- Relocatable objects (`.o`, `ELF REL`) are not read: their DWARF needs relocations applied before its strings and addresses mean anything, and the reader records the object as not read instead of returning wrong names. blint's analyses run on linked binaries.
- PDB contents are not read. The CodeView record that names the PDB (path, GUID, age) is returned on PE binaries so a later reader can find the file.
- A zstd-compressed section on a machine without the optional `zstandard` module is reported as not decoded, with its name, in the reader's error list.
- Split DWARF (`.dwo` files, `-gsplit-dwarf`) is not followed.

## Checking it

The reader is checked against the memory-safety corpus truth files, which `llvm-dwarfdump` derived. `tests/scripts/debuginfo_truth_check.py` compares the line rows, function ranges, inlined calls and every labelled address for a truth index; without arguments it checks the repository's own subset (`tests/data/memory-safety/truth-index.json`), and `--corpus DIR` checks a corpus checkout. The bundled tests in `tests/test_debuginfo.py` run in the default suite: one build per format, the stripped twins, a missing and a mismatched dSYM, compressed and legacy sections, the separate-debug-file lookups, the budgets and the lookup rules.

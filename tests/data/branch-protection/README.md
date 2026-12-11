# Branch-protection and CFI fixtures

Tiny executables whose `.note.gnu.property` notes, dynamic tags and
instruction streams cover the facts `tests/test_branch_protection.py` reads.
Every binary is under 3 KB and links nothing, so each variant differs from
its twin exactly in the marking or instruction its name names.

| Binary | What it carries |
| --- | --- |
| `aarch64-bti-pac-standard` | `GNU_PROPERTY_AARCH64_FEATURE_1_AND` with BTI, PAC and GCS, `bti c` landing pads and one `paciasp`/`autiasp` pair. |
| `aarch64-bti-noteless` | The same instructions as `aarch64-bti-pac-standard`, with the property ANDed to zero by `prop-zero.o`, so no note. |
| `aarch64-plain` | Neither the note nor the instructions; the negative control for both. |
| `aarch64-pauth-abiaa` | `GNU_PROPERTY_AARCH64_FEATURE_PAUTH` (platform 0x10000002, version 0x7ff) and no BTI/PAC bits. |
| `aarch64-memtag-sync` | The generic `DT_AARCH64_MEMTAG_MODE/_HEAP/_STACK` tags beside the Android `.note.android.memtag` note, both synchronous. |
| `aarch64-kcfi` | One kCFI check before the indirect call in `pick` (`brk #0x8222` after the minus-four load and compare). |
| `aarch64-kcfi-baseline` | The same sources without `-fsanitize=kcfi`; the negative control. |
| `x86_64-kcfi` | The x86-64 twin of `aarch64-kcfi` (`ud2` after the `add r10d, [target - 4]`). |
| `x86_64-kcfi-baseline` | Its negative control. |
| `riscv-cfi` | `GNU_PROPERTY_RISCV_FEATURE_1_AND` with both CFI bits, a `lpad` landing pad and `sspush`/`sspopchk`. |
| `riscv-plain` | Neither property nor landing pad; the negative control. |
| `aarch64-be-bti-pac` | A big-endian (`aarch64_be`) build of the marked sources: the note carries BTI, PAC and GCS. |
| `aarch64-memtag-stack-async` | `-fsanitize=memtag-stack` in async mode: `DT_AARCH64_MEMTAG_HEAP` is present with value 0 and `_STACK` with value 1. |
| `x86_64-kcfi-prefix` | The kCFI probe with `-fpatchable-function-entry=16,16`: the check reads the hash at `[rcx - 0x14]`. |
| `aarch64-kcfi-prefix` | The same with `-fpatchable-function-entry=4,2`: the check loads `[x2, #-0xc]`. |
| `riscv64-kcfi` | RISC-V kCFI: `lw t3, -0x4(t1)`, a compare branch and `ebreak` before both indirect calls. |
| `riscv64-kcfi-baseline` | The same sources without `-fsanitize=kcfi`; the negative control. |

## Rebuilding

`build.sh` rebuilds everything from `src/`. LLVM 23 clang and `ld.lld` do
the AArch64, x86-64 and RISC-V links (the llvm formula ships no ELF linker,
so `ld.lld` comes from the lld formula); the Android NDK r27 clang builds
the memtag executable. The recorded commands:

```sh
LLVM=/opt/homebrew/opt/llvm/bin
LLD=/opt/homebrew/opt/lld/bin/ld.lld
NDK=$HOME/Library/Android/sdk/ndk/27.0.11902837/toolchains/llvm/prebuilt/darwin-x86_64/bin
sh build.sh
sh build-extra.sh
```

`build-extra.sh` builds the six edge-case fixtures at the end of the table.

Notes the commands encode:

- `-mbranch-protection=standard` on LLVM 23 emits the AArch64 feature note
  with BTI, PAC and GCS, `bti c` in every function and `paciasp`/`autiasp`
  in the non-leaf ones. `prop-zero.s` carries the same note with a zeroed
  feature value, and the linker ANDs the properties over every input, so
  `aarch64-bti-noteless` keeps the instructions but loses the note, the
  same outcome the tier-1m probes observed for executables linked against
  unmarked start files.
- The PAuth ABI marking needs the `aarch64-linux-pauthtest` triple with the
  `-fptrauth-*` options; the plain `aarch64-linux-gnu` target rejects them.
  clang writes the note itself, so no assembly is needed for it.
- LLVM 23 knows zicfilp/zicfiss only as experimental extensions
  (`-menable-experimental-extensions`) and has no RISC-V branch-protection
  flag, so the compiler emits no property and no landing pads: the note is
  written by hand in `src/riscv-cfi.s` beside a hand-placed `lpad 0` and
  the `sspush`/`sspopchk` pair, exactly what the RISC-V ELF psABI documents
  for `GNU_PROPERTY_RISCV_FEATURE_1_AND`. The NDK is the only toolchain at
  hand whose lld emits the generic `DT_AARCH64_MEMTAG_*` tags.

No build uses debug information and no binary records a path.

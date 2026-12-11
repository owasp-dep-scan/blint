#!/bin/sh
# Rebuilds every binary in this directory from src/. Run from a directory
# that holds src/ (any directory works: no binary records a path, no build
# uses debug information). Toolchains: Homebrew LLVM 23 clang, its lld
# (brew's llvm formula ships no ELF linker, so ld.lld comes from the lld
# formula), and the Android NDK r27 clang for the memtag executable.
#
#   sh build.sh
set -e
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
LLD=${LLD:-/opt/homebrew/opt/lld/bin/ld.lld}
NDK=${NDK:-$HOME/Library/Android/sdk/ndk/27.0.11902837/toolchains/llvm/prebuilt/darwin-x86_64/bin}

# --- AArch64 branch protection: the marked build, its twin whose property
# was ANDed away by an object carrying a zeroed note, and the plain twin.
"$LLVM/clang" --target=aarch64-linux-gnu -mbranch-protection=standard -O1 -w \
    -x c src/square.c -c -o sq-marked.o
"$LLVM/clang" --target=aarch64-linux-gnu -mbranch-protection=standard -O1 -w \
    -x c src/compute.c -c -o co-marked.o
"$LLVM/clang" --target=aarch64-linux-gnu -mbranch-protection=standard -O1 -w \
    -x c src/bp-main.c -c -o bp-main-marked.o
"$LLVM/clang" --target=aarch64-linux-gnu -O1 -w -x c src/square.c -c -o sq-plain.o
"$LLVM/clang" --target=aarch64-linux-gnu -O1 -w -x c src/compute.c -c -o co-plain.o
"$LLVM/clang" --target=aarch64-linux-gnu -O1 -w -x c src/bp-main.c -c -o bp-main-plain.o
"$LLVM/clang" --target=aarch64-linux-gnu -c src/prop-zero.s -o prop-zero.o
"$LLD" bp-main-marked.o co-marked.o sq-marked.o -o aarch64-bti-pac-standard --entry=_start -nostdlib
"$LLD" bp-main-marked.o co-marked.o sq-marked.o prop-zero.o -o aarch64-bti-noteless --entry=_start -nostdlib
"$LLD" bp-main-plain.o co-plain.o sq-plain.o -o aarch64-plain --entry=_start -nostdlib

# --- PAuth ABI: the aarch64-linux-pauthtest triple makes clang emit
# GNU_PROPERTY_AARCH64_FEATURE_PAUTH itself; the note survives the lld link.
# square comes in unmarked, so the linked note carries the PAUTH property
# alone and no BTI/PAC bits.
"$LLVM/clang" --target=aarch64-linux-gnu -O1 -w -x c src/square.c -c -o sq-pauth.o
"$LLVM/clang" --target=aarch64-linux-pauthtest -fptrauth-intrinsics -fptrauth-calls \
    -fptrauth-elf-got -O1 -w -x c src/pauth-src.c -c -o pauth-body.o
"$LLVM/clang" --target=aarch64-linux-pauthtest -fptrauth-intrinsics -fptrauth-calls \
    -fptrauth-elf-got -O1 -w -x c src/bp-main.c -c -o pauth-entry.o
"$LLD" pauth-entry.o pauth-body.o sq-pauth.o -o aarch64-pauth-abiaa --entry=_start -nostdlib

# --- Android memtag: NDK r27 emits both the .note.android.memtag note and
# the generic DT_AARCH64_MEMTAG_* dynamic tags for the same build.
"$NDK/clang" --target=aarch64-linux-android24 -fsanitize=memtag \
    -fsanitize-memtag-mode=sync -march=armv8.5-a+memtag -O1 -w \
    -x c src/mt-lib.c -c -o mt-lib.o
"$NDK/clang" --target=aarch64-linux-android24 -fsanitize=memtag \
    -fsanitize-memtag-mode=sync -march=armv8.5-a+memtag -O1 -w \
    -x c src/memtag-main.c -c -o mt-main.o
"$NDK/clang" --target=aarch64-linux-android24 -fsanitize=memtag \
    -fsanitize-memtag-mode=sync -march=armv8.5-a+memtag -nostdlib \
    -o aarch64-memtag-sync mt-main.o mt-lib.o

# --- kCFI: the check before the one indirect call in pick(), and its
# baseline twin built from the same sources without -fsanitize=kcfi.
for arch in x86_64 aarch64; do
    "$LLVM/clang" --target=$arch-linux-gnu -fsanitize=kcfi -O1 -w \
        -x c src/kcfi-probe.c -c -o kcfi-body-$arch.o
    "$LLVM/clang" --target=$arch-linux-gnu -O1 -w \
        -x c src/kcfi-probe.c -c -o kcfi-body-$arch-plain.o
done
"$LLVM/clang" --target=x86_64-linux-gnu -fsanitize=kcfi -O1 -w \
    -x c src/kcfi-main-x86_64.c -c -o kcfi-entry-x64.o
"$LLVM/clang" --target=x86_64-linux-gnu -O1 -w \
    -x c src/kcfi-main-x86_64.c -c -o kcfi-entry-x64-plain.o
"$LLVM/clang" --target=aarch64-linux-gnu -fsanitize=kcfi -O1 -w \
    -x c src/kcfi-main-aarch64.c -c -o kcfi-entry-a64.o
"$LLVM/clang" --target=aarch64-linux-gnu -O1 -w \
    -x c src/kcfi-main-aarch64.c -c -o kcfi-entry-a64-plain.o
"$LLD" kcfi-entry-x64.o kcfi-body-x86_64.o -o x86_64-kcfi --entry=_start -nostdlib
"$LLD" kcfi-entry-x64-plain.o kcfi-body-x86_64-plain.o -o x86_64-kcfi-baseline --entry=_start -nostdlib
"$LLD" kcfi-entry-a64.o kcfi-body-aarch64.o -o aarch64-kcfi --entry=_start -nostdlib
"$LLD" kcfi-entry-a64-plain.o kcfi-body-aarch64-plain.o -o aarch64-kcfi-baseline --entry=_start -nostdlib

# --- RISC-V CFI: LLVM 23 knows zicfilp/zicfiss only as experimental
# extensions and has no RISC-V branch-protection flag, so the compiler emits
# no property and no landing pads. The note is written in assembly beside a
# hand-placed lpad/sspush/sspopchk, and ld.lld carries it into the binary.
"$LLVM/clang" --target=riscv64-linux-gnu -march=rv64ima_zicfilp1p0_zicfiss1p0 \
    -menable-experimental-extensions -c src/riscv-cfi.s -o riscv-cfi.o
"$LLD" riscv-cfi.o -o riscv-cfi --entry=_start -nostdlib
"$LLVM/clang" --target=riscv64-linux-gnu -march=rv64ima -c src/riscv-plain-main.s -o riscv-plain-main.o
"$LLD" riscv-plain-main.o -o riscv-plain --entry=_start -nostdlib

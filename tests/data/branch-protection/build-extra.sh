#!/bin/sh
# Rebuilds the fixtures for the edge cases of the readers: a big-endian
# AArch64 build, a stack-only memtag build, kCFI checks behind patchable
# function prefixes, and a RISC-V kCFI build. Same toolchains as build.sh.
#
#   sh build-extra.sh
set -e
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
LLD=${LLD:-/opt/homebrew/opt/lld/bin/ld.lld}
NDK=${NDK:-$HOME/Library/Android/sdk/ndk/27.0.11902837/toolchains/llvm/prebuilt/darwin-x86_64/bin}

# --- Big-endian AArch64: lief hands the note description back as
# little-endian words whatever the file's byte order, which is what the
# reader must not swap a second time.
for src in square compute bp-main; do
    "$LLVM/clang" --target=aarch64_be-linux-gnu -mbranch-protection=standard -O1 -w \
        -x c src/$src.c -c -o be-$src.o
done
"$LLD" be-bp-main.o be-compute.o be-square.o -o aarch64-be-bti-pac --entry=_start -nostdlib

# --- Stack-only memtag: lld writes DT_AARCH64_MEMTAG_HEAP with value 0, so
# the tag's presence is not the answer, its value is.
"$NDK/clang" --target=aarch64-linux-android24 -fsanitize=memtag-stack \
    -fsanitize-memtag-mode=async -march=armv8.5-a+memtag -O1 -w \
    -x c src/mt-lib.c -c -o mts-lib.o
"$NDK/clang" --target=aarch64-linux-android24 -fsanitize=memtag-stack \
    -fsanitize-memtag-mode=async -march=armv8.5-a+memtag -O1 -w \
    -x c src/memtag-main.c -c -o mts-main.o
"$NDK/clang" --target=aarch64-linux-android24 -fsanitize=memtag-stack \
    -fsanitize-memtag-mode=async -march=armv8.5-a+memtag -nostdlib \
    -o aarch64-memtag-stack-async mts-main.o mts-lib.o

# --- kCFI behind patchable function prefixes (the Linux kernel's
# CALL_PADDING on x86-64 and CALL_OPS on arm64): the type hash moves to
# -(prefix + 4) from the callee.
"$LLVM/clang" --target=x86_64-linux-gnu -fsanitize=kcfi -fpatchable-function-entry=16,16 \
    -O1 -w -x c src/kcfi-probe.c -c -o kcfi-pfx-x64.o
"$LLVM/clang" --target=x86_64-linux-gnu -fsanitize=kcfi -fpatchable-function-entry=16,16 \
    -O1 -w -x c src/kcfi-main-x86_64.c -c -o kcfi-pfx-entry-x64.o
"$LLD" kcfi-pfx-entry-x64.o kcfi-pfx-x64.o -o x86_64-kcfi-prefix --entry=_start -nostdlib
"$LLVM/clang" --target=aarch64-linux-gnu -fsanitize=kcfi -fpatchable-function-entry=4,2 \
    -O1 -w -x c src/kcfi-probe.c -c -o kcfi-pfx-a64.o
"$LLVM/clang" --target=aarch64-linux-gnu -fsanitize=kcfi -fpatchable-function-entry=4,2 \
    -O1 -w -x c src/kcfi-main-aarch64.c -c -o kcfi-pfx-entry-a64.o
"$LLD" kcfi-pfx-entry-a64.o kcfi-pfx-a64.o -o aarch64-kcfi-prefix --entry=_start -nostdlib

# --- RISC-V kCFI and its baseline twin.
"$LLVM/clang" --target=riscv64-linux-gnu -march=rv64imac -fsanitize=kcfi -O1 -w \
    -x c src/kcfi-probe.c -c -o kcfi-body-rv.o
"$LLVM/clang" --target=riscv64-linux-gnu -march=rv64imac -fsanitize=kcfi -O1 -w \
    -x c src/kcfi-main-riscv64.c -c -o kcfi-entry-rv.o
"$LLVM/clang" --target=riscv64-linux-gnu -march=rv64imac -O1 -w \
    -x c src/kcfi-probe.c -c -o kcfi-body-rv-plain.o
"$LLVM/clang" --target=riscv64-linux-gnu -march=rv64imac -O1 -w \
    -x c src/kcfi-main-riscv64.c -c -o kcfi-entry-rv-plain.o
"$LLD" kcfi-entry-rv.o kcfi-body-rv.o -o riscv64-kcfi --entry=_start -nostdlib
"$LLD" kcfi-entry-rv-plain.o kcfi-body-rv-plain.o -o riscv64-kcfi-baseline --entry=_start -nostdlib

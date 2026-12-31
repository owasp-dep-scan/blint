#!/bin/sh
# Build narrow.c for every compiler, level and link mode, and derive the truth.
# Runs inside the container that Dockerfile describes. Arguments name the
# binaries to build; without any, all of them are built.
set -eu
WANTED=" $* "
mkdir -p bin asm
COMMON="-ffreestanding -fno-stack-protector -fomit-frame-pointer -fno-asynchronous-unwind-tables -w"

one() { # name, compiler, linker driver, level, link mode, extra flags
    case $WANTED in "  " | *" $1 "*) ;; *) return 0 ;; esac
    name=$1; cc=$2; ld=$3; level=$4; link=$5; extra=$6
    case $link in
        pie) cflag=-fPIE; lflag="-static-pie -Wl,--no-dynamic-linker" ;;
        nopie) cflag=-fno-pie; lflag="-no-pie -static" ;;
    esac
    # shellcheck disable=SC2086
    $cc $COMMON $extra $cflag "$level" -S -o "asm/$name.raw.s" narrow.c
    # Label each indirect jump, so the linked file says where it is.
    python3 truth.py label "asm/$name.raw.s" "asm/$name.s"
    # shellcheck disable=SC2086
    $cc $extra $cflag -Wa,-L -c -o "asm/$name.o" "asm/$name.s"
    # shellcheck disable=SC2086
    $ld $extra $lflag -nostdlib -Wl,--discard-none -Wl,--build-id=none -Wl,-z,noseparate-code -Wl,-z,max-page-size=4096 \
        -o "asm/$name.full" "asm/$name.o"
    python3 truth.py derive "$name" "asm/$name.s" "asm/$name.full" "asm/$name.json"
    # The committed and measured file has only the function names left.
    "${ld%-gcc}-strip" --discard-all --strip-debug --remove-section=.comment -o "bin/$name" "asm/$name.full"
}

for opt in O1 O2 Os; do
    for mode in pie nopie; do
        one "x86_64-gcc-$opt-$mode" x86_64-linux-gnu-gcc x86_64-linux-gnu-gcc "-$opt" $mode "-fcf-protection=none"
        one "x86_64-gcc-$opt-$mode-cet" x86_64-linux-gnu-gcc x86_64-linux-gnu-gcc "-$opt" $mode "-fcf-protection=full"
        one "x86_64-clang-$opt-$mode" "clang --target=x86_64-linux-gnu" x86_64-linux-gnu-gcc "-$opt" $mode ""
        one "x86_64-clang-$opt-$mode-cet" "clang --target=x86_64-linux-gnu" x86_64-linux-gnu-gcc "-$opt" $mode "-fcf-protection=full"
        one "aarch64-gcc-$opt-$mode" aarch64-linux-gnu-gcc aarch64-linux-gnu-gcc "-$opt" $mode ""
        one "aarch64-clang-$opt-$mode" "clang --target=aarch64-linux-gnu" aarch64-linux-gnu-gcc "-$opt" $mode ""
        one "arm32-gcc-$opt-$mode-arm" arm-linux-gnueabihf-gcc arm-linux-gnueabihf-gcc "-$opt" $mode "-marm"
        one "arm32-gcc-$opt-$mode-thumb" arm-linux-gnueabihf-gcc arm-linux-gnueabihf-gcc "-$opt" $mode "-mthumb"
    done
done
python3 truth.py merge asm truth.json

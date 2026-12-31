#!/bin/sh
# Rebuild bin/<target>-<opt>/*.so from src/ with zig cc. Run it from this
# directory. Every object carries DWARF; dataalias also gets a stripped
# copy with no symbol table beyond the dynamic one, and bodystore a copy
# without call-frame information. The tools needed are zig, llvm-strip
# and llvm-objcopy.
set -eu
FLAGS="-g -fPIC -shared -fno-sanitize=all -fno-stack-protector -U_FORTIFY_SOURCE -Wno-fortify-source -Wl,--build-id=none -ffile-prefix-map=$PWD=/src"
for target in x86_64-linux-gnu aarch64-linux-gnu; do
    for opt in O0 O2; do
        out="bin/$target-$opt"
        mkdir -p "$out"
        for name in escape halfread libcall dataalias alloca inline endptr escsaved tls digits; do
            zig cc -target "$target" "-$opt" $FLAGS -o "$out/$name.so" "src/$name.c"
        done
        zig cc -target "$target" "-$opt" $FLAGS -o "$out/samename.so" src/samename1.c src/samename2.c
        llvm-strip --strip-all -o "$out/dataalias-stripped.so" "$out/dataalias.so"
    done
done
# The prologue alone describes these frames: no unwind tables, and the
# .debug_frame the debug information would carry removed.
zig cc -target aarch64-linux-gnu -O2 $FLAGS -fno-unwind-tables -fno-asynchronous-unwind-tables \
    -o bin/aarch64-linux-gnu-O2/bodystore-nocfi.so src/bodystore.c
llvm-objcopy --remove-section=.debug_frame bin/aarch64-linux-gnu-O2/bodystore-nocfi.so
zig cc -target x86_64-linux-gnu $FLAGS -o bin/x86_64-linux-gnu-O2/shrinkwrap.so src/shrinkwrap.s
for opt in O0 O2; do
    mkdir -p "bin/i386-linux-gnu-$opt"
    zig cc -target x86-linux-gnu "-$opt" $FLAGS -fomit-frame-pointer -o "bin/i386-linux-gnu-$opt/sret.so" src/sret.c
done

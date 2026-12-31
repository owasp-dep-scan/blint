#!/bin/sh
# Builds the landing-pad programs and keeps the assembly each came from. Run it
# in an Ubuntu 24.04 container of the target platform (see README.md).
#
# The local labels of the assembly stay in the *.labels files, which truth.py
# reads. The programs themselves have them removed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
arch=$(uname -m)
out=$here/$arch
mkdir -p "$out"
link="-nostdlib -Wl,-z,max-page-size=4096 -Wl,-z,noseparate-code -Wl,--build-id=none -Wl,--discard-none"

finish() { # tag, link flags; expects $out/$tag.s
    tag=$1; shift
    as $AS_FLAGS --keep-locals -o "$out/$tag.o" "$out/$tag.s"
    "$CC" $link "$@" -o "$out/$tag.labels" "$out/$tag.o"
    objcopy --strip-debug --discard-locals "$out/$tag.labels" "$out/$tag"
    rm "$out/$tag.o"
    echo "built $out/$tag"
}

AS_FLAGS=
for level in 0 2; do
    CC=g++
    g++ -O$level -fPIC -S -o "$out/gcc-O$level.s" "$here/pads.cpp"
    finish gcc-O$level -shared
    CC=clang++
    clang++ -fno-addrsig -O$level -fPIC -S -o "$out/clang-O$level.s" "$here/pads.cpp"
    finish clang-O$level -shared
done

CC=g++
# A position-dependent program, whose tables hold absolute pointers.
g++ -O2 -fno-pie -S -o "$out/gcc-O2-nopie.s" "$here/pads.cpp"
finish gcc-O2-nopie -no-pie -static -Wl,-e,plain -Wl,--unresolved-symbols=ignore-all
g++ -O2 -fPIC -fnon-call-exceptions -S -o "$out/gcc-O2-noncall.s" "$here/pads.cpp"
finish gcc-O2-noncall -shared

cp "$here/lpstart-$arch.s" "$out/lpstart.s"
finish lpstart -shared

if [ "$arch" = x86_64 ]; then
    AS_FLAGS=--32
    g++ -m32 -O2 -fPIC -fno-stack-protector -S -o "$out/gcc-O2-m32.s" "$here/pads.cpp"
    finish gcc-O2-m32 -m32 -shared
    AS_FLAGS=
    CC=clang++
    clang++ -fno-addrsig -O2 -fPIC -fbasic-block-sections=all -S -o "$out/clang-O2-bbsections.s" "$here/pads.cpp"
    finish clang-O2-bbsections -shared
fi

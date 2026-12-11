#!/bin/sh
# Rebuild bin/x86_64/cold.so and bin/aarch64/cold.so from src/cold.c with
# GCC 14 in the corpus image, blint-memsafe-gcc:trixie, which is built from
# configs/gcc-image in the memory-safety corpus. Run it from this directory.
# The image is an arm64 image, so plain gcc builds AArch64 and the x86-64
# build uses the cross compiler.
set -eu
mkdir -p bin/x86_64 bin/aarch64
build() {
    prefix="$1"
    out="$2"
    docker run --rm -v "$PWD:/work" -w /work blint-memsafe-gcc:trixie sh -c "
        ${prefix}gcc -O2 -g -fPIC -shared -fno-stack-protector \
            -freorder-blocks-and-partition -Wl,--build-id=none -Wl,-z,max-page-size=4096 \
            -ffile-prefix-map=/work=/src -o $out src/cold.c &&
        ${prefix}strip --strip-debug $out"
}
build x86_64-linux-gnu- bin/x86_64/cold.so
build '' bin/aarch64/cold.so

# Cold fragment fixtures

`src/cold.c` has three functions. `process` has a branch that calls a `cold`
function and rejoins the hot path; GCC moves that branch into the local symbol
`process.cold`. `process_with_helper` calls `helper.constprop.0`, a GCC clone
that is a function of its own and not a fragment.

`bin/x86_64/cold.so` and `bin/aarch64/cold.so` are built by `build.sh` with GCC
14.2 from the `blint-memsafe-gcc:trixie` image (`configs/gcc-image` in the
memory-safety corpus, a Debian trixie arm64 image, so plain `gcc` targets
AArch64 and `x86_64-linux-gnu-gcc` is the cross compiler). From this directory:

    ./build.sh

which runs, in the container with this directory mounted at `/work`:

    x86_64-linux-gnu-gcc -O2 -g -fPIC -shared -fno-stack-protector \
        -freorder-blocks-and-partition -Wl,--build-id=none \
        -Wl,-z,max-page-size=4096 -ffile-prefix-map=/work=/src \
        -o bin/x86_64/cold.so src/cold.c
    x86_64-linux-gnu-strip --strip-debug bin/x86_64/cold.so

and the same two commands with `gcc` and `strip` for `bin/aarch64/cold.so`.
`-ffile-prefix-map` keeps the build directory out of the binaries, and
`strip --strip-debug` drops the DWARF and keeps the symbol table, which the
`.cold` and `.constprop` symbols live in.

`tests/test_memsafe_cold_fragments.py` asserts the engine's states against
addresses read off `objdump -d` of these two builds, so rebuilding with another
compiler version means rereading them.

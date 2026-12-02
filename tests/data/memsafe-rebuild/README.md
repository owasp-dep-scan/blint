# Rebuild pair for the memory-safety fingerprint test

`padded/binary__bin01_libc_call_sizes.so` is
`tests/data/memory-safety/src/binary/bin01_libc_call_sizes.c` built for x86-64
Linux with the flags of `tests/data/memory-safety/build.py` (`-O2`), with
`pad.c` linked in front of it. The padding moves every function of the fixture
to a higher address and leaves its code as it was, so it is a rebuild of the
same source with another layout. `tests/test_memsafe_rebuild.py` compares it
with the build in `tests/data/memory-safety/bin/zig/linux-x86_64-gnu/plain-O2/`.

To build it again, from the repository root, with zig 0.17.1 and
`llvm-objcopy` from LLVM:

```bash
D=tests/data
zig cc -target x86_64-linux-gnu -fno-sanitize=all -O2 -g -fno-stack-protector \
  -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
  -ffile-prefix-map=$PWD/$D/memory-safety=/corpus -ffile-prefix-map=$PWD/$D/memsafe-rebuild=/rebuild \
  -std=gnu11 -w -shared -fPIC \
  $D/memsafe-rebuild/pad.c $D/memory-safety/src/binary/bin01_libc_call_sizes.c \
  -o $D/memsafe-rebuild/padded/binary__bin01_libc_call_sizes.so
llvm-objcopy --compress-debug-sections=zlib $D/memsafe-rebuild/padded/binary__bin01_libc_call_sizes.so
```

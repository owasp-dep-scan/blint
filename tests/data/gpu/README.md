# GPU code object fixtures

These carriers are built with LLVM alone, without a vendor SDK.

```bash
clang --target=amdgcn-amd-amdhsa -mcpu=gfx900 -c device.c -o amdgcn-gfx900.o
clang --target=x86_64-linux-gnu -O2 -c host.c -o host.o
clang-offload-bundler --type=o --inputs=host.o,amdgcn-gfx900.o \
    --targets=host-x86_64-unknown-linux-gnu,hipv4-amdgcn-amd-amdhsa--gfx900 \
    --outputs=bundle-gfx900.o
llvm-offload-binary --image=file=amdgcn-gfx900.o,triple=amdgcn-amd-amdhsa -o offload-binary.o
llvm-objcopy --add-section ".llvm_offloading=offload-binary.o" \
    --set-section-flags .llvm_offloading=readonly,alloc host.o host-gpu.o
clang --target=spirv64-unknown-unknown -O0 -c spirv-dev.c -o spirv64.spv.o
llvm-objcopy --add-section ".spirv_module=spirv64.spv.o" \
    --set-section-flags .spirv_module=readonly,alloc host.o host-spirv.o
zig cc -target x86_64-linux-gnu -O2 -Wl,--no-gc-sections host-gpu.o main.c -o host-gpu-linked
zig cc -target x86_64-linux-gnu -O2 -Wl,--no-gc-sections host-spirv.o main.c -o host-spirv-linked
```

The CUDA fatbin in `host-fatbin.o` is assembled by hand around a short PTX
payload: a fatbin header with magic `0xBA55ED50`, version 1 and a 16-byte
header, followed by one PTX entry with a 64-byte entry header that names
sm_80 and carries no compressed flag. It is embedded with
`llvm-objcopy --add-section .nv_fatbin=... --set-section-flags .nv_fatbin=readonly,alloc`
and linked into `host-fatbin-linked` the same way as above. The section
must be `alloc`: objcopy's `exclude` flag makes the linker discard it.
`blint/lib/gpu_objects.py` documents the layouts it reads.

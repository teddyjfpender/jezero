# C ABI

Run `zig build abi` to install the native library and
[starknet_zig.h](include/starknet_zig.h) under `zig-out`.
Run `zig build wasm` to build the same ABI for a WebAssembly host.
All fixed integers and field words in libstarknet_zig are big-endian.

# C ABI

Run `zig build abi` to install the native library and
[starknet_zig.h](include/starknet_zig.h) under `zig-out`.
Run `zig build wasm` to build the same ABI for a WebAssembly host.
Jezero retains the `libstarknet_zig` library, `starknet_zig.wasm` artifact,
and `sz_` symbols for compatibility. All fixed integers and field words in
the ABI are big-endian.

# Starknet hash benchmarks

Use the [workspace benchmark harness](../../../../bench/README.md) to compare
Pedersen and Poseidon with the pinned Rust `starknet-crypto` implementations.
The same 128 input records exercise both the pair and eight-input APIs.
Each measurement checks a common output checksum before recording timing.

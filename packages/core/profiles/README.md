# Starknet-family profiles

`blakenet(suite, genesis_id)` selects a PSTC suite and its exact execution genesis. The Starknet JSON-RPC profiles `starknet_mainnet`, `starknet_sepolia`, `starknet_devnet` and `perseverance_devnet` select explicit chain IDs and RPC versions. Use `starknet(chain_id, versions)` for a custom deployment.

Build and run package tests with `zig build test` from this directory using Zig 0.17.1. The workspace conformance tests run with `scripts/check` at the repository root. See [CONTRACT.md](CONTRACT.md) for the API boundary.

# Starknet-family profile contract

Blakenet suite and genesis are explicit. The registry encodes PSTC v1 algorithm 1 for BLAKE3 and algorithm 2 for BLAKE2s.

A Starknet profile selects the expected chain ID and permitted releases of the Starknet RPC. Custom profile construction rejects a chain ID outside the Stark field and empty RPC version sets. The Perseverance devnet profile allows RPC 0.9.0 and 0.10.2, bound to chain ID `MADARA_DEVNET`. The stock devnet preset defaults to Sepolia's chain ID and includes the legacy 0.7.1 wire. Presets include their family in compile-time identity, so the Sepolia and development types stay distinct.

The package has version 0.0.0 and its public API may change before the first release.

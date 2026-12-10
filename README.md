# starknet-zig

A Starknet-family client SDK with a Zig core. One profile switch selects the network's rules:
Starknet, the Starknet-compatible Perseverance devnet with post-quantum accounts, or a strict
Blakenet (BLAKE2s or BLAKE3, and hash-neutral for whatever comes next). Fast, standalone
cryptography packages sit underneath: BLAKE, Keccak/SHA-3/SHAKE, SHA-2, Pedersen/Poseidon, Stark
ECDSA, P-256, Falcon, SLH-DSA/SPHINCS+ (built on fastslhdsa) and XMSS. A C ABI and bindings, in the
manner of Voltaire, sit on top.

Status: specification only. Read [SPEC.md](SPEC.md) first, then [AGENTS.md](AGENTS.md).
[docs/blakenet-facts.md](docs/blakenet-facts.md) records where each Blakenet rule comes from.

# Starknet vector provenance

`rust-oracle.json` is generated with `starknet-crypto` 0.8.1 and
`starknet-core` 0.16.0 at [85906137](https://github.com/xJonathanLEI/starknet-rs/tree/85906137d634c86b07de20fa33071e5cf186ce21)
(MIT or Apache-2.0), and `starknet-types-core` 0.2.4 at
[840f2777](https://github.com/starknet-io/types-rs/tree/840f277714bd2271849e27f1c6c972cd816fd183)
(MIT). The V2 CASM reference uses the Rust Blake2Felt primitive with the
[Starknet sequencer's segment composition](https://github.com/starkware-libs/sequencer/blob/8b140e199e21e87d0480d1c0a8f34b419801c1af/crates/starknet_api/src/contract_class/compiled_class_hash.rs).
Class inputs are the repository's canonical counter Sierra and CASM artifacts.
The Cargo lockfile pins the test-only dependency tree.

Regenerate from the workspace root with
`CARGO_TARGET_DIR="$PWD/.zig-cache/starknet-oracle" cargo run --quiet --locked --manifest-path vectors/starknet/oracle/Cargo.toml > vectors/starknet/rust-oracle.json`.

`sequencer-v3.json` is a direct copy of
`protocol/types/mp-transactions/src/test_data/sequencer_transaction_hash_vectors.json`
from the Perseverance monorepo at `5343a76c2c725b664b13525823ddb5e19190141b`
(Apache-2.0), including original Starknet sequencer vectors and a Sepolia
SNIP-36 V3 record. To refresh the exact file from a checked-out source, run
`git -C ../perseverance show 5343a76c2:protocol/types/mp-transactions/src/test_data/sequencer_transaction_hash_vectors.json > vectors/starknet/sequencer-v3.json`.

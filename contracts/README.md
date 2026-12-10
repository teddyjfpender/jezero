# SDK fixture contracts

The counter has one ABI across the Starknet, BLAKE2s, and BLAKE3 layouts. It
exposes `get`, `increment` with an `Incremented` event, and
`increment_and_revert`. Strict Blakenet smoke tests use
`write_read(value, revert_after)` to exercise a single authenticated storage
slot on both the successful and reverted execution paths. The Starknet
layout uses a normal storage member. Each strict layout uses the corresponding
PVID role-4 slot for `Counter.value`. The Zig tests rederive both constants.

`contracts/check` uses Scarb 2.19.0 to run the contract tests and reproduce
the canonical flattened Sierra files. Sierra files include the newline
emitted by jq. The two strict CASM files contain the exact byte sequence
exported by the Perseverance node compiler, including its JSON field order
and final byte. Their checksums cover those bytes.

To reproduce strict CASM, build the `pq-blockifier` example
`export_declared_casm` at the revision in [the devnet pin](../devnets/blakenet/PIN).
Point `PERSEVERANCE_CASM_EXPORTER` at the executable when running
`contracts/check`. The gate then compares current compiler output directly
with the committed CASM. Pass `--refresh` when intentionally updating the
fixture artifacts and their checksums.

`storage_maps` exercises a felt key, a nested felt key pair and a `ByteArray`
key. The text map uses a key wrapper whose Pedersen path includes the full
Cairo `ByteArray` serialization. The live SDK harness writes six independent
entries and compares every getter with a raw read from the SDK-derived slot.
`contracts/check` builds the map contract with Scarb. The live harness builds
its declaration artifacts in its own temporary directory.

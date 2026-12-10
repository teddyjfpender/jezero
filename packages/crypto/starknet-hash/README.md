# Starknet hash primitives

Use `pedersen` and `pedersenMany` for native address derivation and legacy
Starknet hash chains. Use `poseidon`, `poseidonSingle`, `poseidonMany`,
`PoseidonSponge` and `hades` for the Starknet Poseidon domains. The
`Blake2Felt` streaming type and `blake2FeltMany` implement the field encoding
used for the Starknet V2 compiled class hash.

Every primitive takes canonical Stark field inputs as `u252`. The Pedersen
window table uses public-data indexing. See [CONTRACT.md](CONTRACT.md)
for the preconditions and [asset notes](assets/SOURCE.md) for regeneration.

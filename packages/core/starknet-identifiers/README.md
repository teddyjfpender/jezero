# Starknet identifiers

Import `starknet-identifiers` and instantiate `Network(profile)` with an
explicit Starknet profile. Use its typed address, storage key, block hash,
transaction hash, nonce, Sierra hash and compiled-class hash wrappers.

`contractAddress` accepts the deployer and effective salt for the targeted
account or deployment factory. `storageKey` takes the storage member name and
the ordered Cairo key hashes. `selector` implements the Starknet selector
convention, including the two default-entrypoint aliases.

`ParsedSierra.parse` and `ParsedCasm.parse` decode supported artifacts.
`compiledClassHash` takes the Starknet Poseidon V1 or Blake2s V2 hash version.

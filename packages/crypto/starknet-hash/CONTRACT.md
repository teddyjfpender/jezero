# Starknet hash contract

Pass field elements strictly below `modulus`. The package hashes protocol
inputs and representations without allocation. Pedersen and Blake2Felt process
public inputs and use input-dependent paths. The package supplies no signing
path or secret-data side-channel qualification.

Distinct Poseidon domains separate two-element, single-element and padded array
hashing. `PoseidonSponge.finalize` and `Blake2Felt.finalize` leave their state
unchanged, so callers can snapshot an incremental digest.

The fast Pedersen path uses a precomputed Montgomery point table. The portable
path computes scalar multiples without the table. Both are exercised against
identical pinned third-party vectors. No backend speed comparison has been
measured.

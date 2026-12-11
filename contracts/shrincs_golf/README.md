# SHRINCS Golf account

`ShrincsGolfAccount` is an experimental Cairo account for the promoted
2,758-byte stateless entry at `721eb1e`. It implements the signature decoder,
weighted digest, few-time signature and four hypertree layers directly in
Cairo. The contest certificate covers the abstract classical single-user
random-oracle model. [Promoted entry and score](https://github.com/Layr-Labs/shrincs.golf/pull/800#issuecomment-7612066814)

The account has two builds. Add the Scarb feature `blake2s` to select unkeyed
BLAKE2s-256 over the full 64-byte frames. The existing build uses SHA-256.
Choose the corresponding keys and signatures for each deployed class. Both
builds use the same account ABI. The oracle choice is independent of the
network's transaction and storage hashes.

The constructor takes the 16-byte verification key as one big-endian `u128`.
Invoke, Declare and DeployAccount validation bind signatures to the Starknet
V3 transaction hash encoded as 32 big-endian bytes. The signature uses 89 Cairo
felts. The first 88 carry 31 big-endian bytes each, and the last carries 30.
The account also exposes SNIP-6 signature verification.

## Build and test

Use Scarb 2.19.0 from the `contracts` directory. The separate target directory
keeps the BLAKE2s artifacts alongside the SHA-256 artifacts.

```sh
cd contracts

scarb --offline build --package sdk_shrincs_golf
RAYON_NUM_THREADS=1 scarb --offline test --package sdk_shrincs_golf --features reference_vectors

export SCARB_TARGET_DIR="$PWD/target/shrincs-golf-blake2s"
scarb --offline build --package sdk_shrincs_golf --features blake2s
RAYON_NUM_THREADS=1 scarb --offline test --package sdk_shrincs_golf \
    --features blake2s,reference_vectors --print-resource-usage
```

Each build emits `sdk_shrincs_golf_ShrincsGolfAccount` Sierra and CASM under
its target directory's `dev` subdirectory. `scripts/check` builds and tests
both oracles. Each BLAKE2s reference test runs with a 100-million Cairo test
gas budget. The fixtures cover deep and shallow routes, changed message,
key or signature data, and rejection of a valid SHA-256 signature by the
BLAKE2s build. [Frozen fixtures and provenance](../../vectors/shrincs-golf/SOURCE.md)

## Validation measurements

Interleaved tests on an Apple M4 Max with Scarb 2.19.0 used the same
transaction digest and public test seed. Each oracle generated its own key
and signature.

| Build | Estimated Cairo test gas for reference Invoke |
| --- | ---: |
| Direct SHA-256 at Jezero `f08b70b` | 4,418,548,565 |
| BLAKE2s-256 with packed chain rounds and optimized decoding | 63,882,420 |

The BLAKE2s build used about 69× less estimated gas in that test. Stock
Starknet Devnet 0.12.0 accepted the class declaration and the account's
signed DeployAccount and Invoke. The node traces recorded 136,200,000 and
136,120,000 validation L2 gas, respectively. Those traces use the stock
Devnet meter. Strict Blakenet still requires a native account scheme and
matching replay support. [Live runner and receipt commands](../../bench/shrincs-golf/README.md)

From the repository root, regenerate the Cairo vectors and WOTS tables with
the commands below. The [independent replay](../../bench/shrincs-golf/README.md)
regenerates the JSON fixtures from the pinned generator and signer.

```sh
python3 -B contracts/shrincs_golf/generate.py
python3 -B contracts/shrincs_golf/generate-wots-table.py
cd contracts
scarb --offline fmt --package sdk_shrincs_golf
```

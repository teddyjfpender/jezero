# SHRINCS Golf account

`ShrincsGolfAccount` is an experimental Cairo account for the promoted
2,758-byte stateless `shrincs.golf` entry at `721eb1e`. Its constructor takes
the 16-byte public key as one big-endian `u128`. Invoke, Declare and
DeployAccount validation bind signatures to the Starknet V3 transaction hash,
encoded as 32 big-endian bytes. The signature uses 89 Cairo felts. The first
88 carry 31 big-endian bytes each, and the last carries 30 bytes. The account
also exposes SNIP-6 signature verification. [Promoted entry and score](https://github.com/Layr-Labs/shrincs.golf/pull/800#issuecomment-7612066814)

The verifier implements the signature decoder, weighted digest, few-time
signature and four hypertree layers directly in Cairo. It evaluates the
contest's abstract HASH call with the standard Cairo SHA-256 helper over
the full 64-byte frames. The upstream certificate covers the abstract
classical single-user random-oracle model. The concrete instantiation and
Cairo port remain experimental. [Image and signature provenance](../../vectors/shrincs-golf/SOURCE.md)

Scarb 2.19.0 builds Sierra and CASM into `contracts/target/dev`. The tests
use three fixtures from the original signer, covering deep and shallow
routes. They also verify rejection of a changed message, key, and signature.

```sh
cd contracts
scarb --offline build --package sdk_shrincs_golf
RAYON_NUM_THREADS=1 scarb --offline test --package sdk_shrincs_golf --features reference_vectors
```

The original reference Invoke validation test reported the following
estimated gas on an Apple M4 Max with Scarb 2.19.0.

| Verifier | Estimated Cairo test gas |
| --- | ---: |
| RV64 interpreter in Cairo | 11,641,201,633 |
| Direct Cairo | 4,418,548,565 |

The direct port reduced estimated gas by 62.0%. The reference signature
still takes 2,262 hash queries, or 4,524 SHA-256 compression blocks with
padding. Stock Starknet Devnet 0.12.0 accepted declaration, then rejected a
signed DeployAccount during validation with `RunResources has no remaining steps`.
Strict Blakenet has a 100-million validation gas budget and would also need a
native account scheme and matching replay path.

The [independent replay](../../bench/shrincs-golf/README.md) regenerates the
test fixtures. From the repository root, regenerate the Cairo fixture and
WOTS table constants and run the formatter.

```sh
python3 -B contracts/shrincs_golf/generate.py
python3 -B contracts/shrincs_golf/generate-wots-table.py
cd contracts
scarb --offline fmt --package sdk_shrincs_golf
```

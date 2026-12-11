# SHRINCS Golf account

`ShrincsGolfAccount` is an experimental Cairo account for the promoted
2,758-byte stateless `shrincs.golf` entry at `721eb1e`. Its constructor takes
the 16-byte public key as one big-endian `u128`. Invoke, Declare and
DeployAccount validation bind signatures to the Starknet V3 transaction hash,
encoded as 32 big-endian bytes. The signature uses 89 Cairo felts. The first
88 carry 31 big-endian bytes each, and the last carries 30 bytes. The account
also exposes SNIP-6 signature verification. [Promoted entry and score](https://github.com/Layr-Labs/shrincs.golf/pull/800#issuecomment-7612066814)

The verifier interprets the exact promoted RV64 image in Cairo and bounds the
modeled cycles. It evaluates the contest's abstract HASH call with standard
SHA-256 over the complete input bytes. The upstream certificate covers the
abstract classical single-user random-oracle model. This concrete instantiation
and Cairo interpreter remain experimental. [Image and signature provenance](../../vectors/shrincs-golf/SOURCE.md)

Build the account and run the test that validates a signature produced by the
original RV64 signer. The second vector test changes the message and expects
rejection. Scarb 2.19.0 emits Sierra and CASM to `contracts/target/dev`.

```sh
cd contracts
scarb --offline build --package sdk_shrincs_golf
RAYON_NUM_THREADS=1 scarb --offline test --package sdk_shrincs_golf --features reference_vectors
```

The local positive validation test on Apple M4 Max reported about 11.64 billion
estimated Cairo test gas. This measurement is specific to the interpreter and
the fixed reference signature. Stock Starknet Devnet 0.12.0 accepted declaration
of the class, then rejected a signed DeployAccount during validation with
`RunResources has no remaining steps`. The direct interpreter also exceeds the
100-million validation gas budget used by the pinned strict runtime. Strict
Blakenet would need a native account scheme and a matching replay path.

Use the [native replay harness](../../bench/shrincs-golf/README.md) to generate
the image and expendable test signatures. From the repository root, regenerate
the Cairo constants with the export directory and run the formatter.

```sh
python3 contracts/shrincs_golf/generate.py --images /path/to/exported/images
cd contracts
scarb --offline fmt --package sdk_shrincs_golf
```

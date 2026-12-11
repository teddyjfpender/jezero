# SHRINCS Golf vectors

The source is Layr-Labs/shrincs.golf at
`721eb1ef768d7a80b1fe85584948f258de0e18c6` (Apache-2.0). Yukon promoted
portlandhodl's submission `d6a13e25-fe3c-4c6e-8515-f015542bf8c6` on
2026-12-11. Its rank uses a 2,758-byte signature and 25,114 aggregate bytes
of code and data. The implementation inherits the parameters and wire format
of altantosun's fractional path-splitting construction and GumbiiDigital's
compressed images. [Promoted submission and score](https://github.com/Layr-Labs/shrincs.golf/pull/800#issuecomment-7612066814),
[construction parameters](https://github.com/Layr-Labs/shrincs.golf/pull/790),
[image lineage](https://github.com/Layr-Labs/shrincs.golf/pull/798),
[source license](https://github.com/Layr-Labs/shrincs.golf/blob/721eb1ef768d7a80b1fe85584948f258de0e18c6/LICENSE).

- `images.json` gives the sizes and SHA-256 digests of the exact six code and
  data blobs. Code consists of little-endian 32-bit instructions. The Python
  exporter output was compared byte-for-byte with Lean 4.36.0 evaluation of the
  image declarations projected into a standalone module.
- `sha256.json` records deterministic key generation, signing, and verification
  with the pinned images executed by Unicorn 2.1.4. The fixture stores the
  public test seed, 32 message bytes, 16 verification-key bytes, and 2,758
  signature bytes in their memory order. Flipping one bit in each of the
  message, verification key, or signature independently produces rejection.
  The accepted case used 171,143 RV64 instructions and 2,262 HASH calls,
  totaling 493,007 competition cycle units.
- `sha256-shallow-layer1.json` and `sha256-shallow-layer3.json` use the same
  seed and signer with 32-byte big-endian message values 5 and 8. These
  signatures exercise a shallow branch at layer 1 and layer 3, respectively.
  The original verifier accepted both and rejected independent changes to
  each message, key and signature.
- `blake2s.json` and `blake2s-message-{1,5,8}.json` use the same pinned
  RV64 images and Unicorn 2.1.4 with Python's unkeyed `hashlib.blake2s` at
  its default 32-byte output length. The seed is the byte sequence
  `00…1f` in all four vectors. The first message is the same sequence.
  The other messages are the 32-byte big-endian encodings of 1, 5, and 8.
  The promoted verifier accepts all four signatures with the BLAKE2s-256
  oracle and rejects a separate single-bit change to each message, key, or
  signature. Each accepted case runs 2,262 HASH calls over complete 64-byte
  inputs. The public key and signatures are specific to this oracle.

The SHA-256 fixtures hash the full HASH input with ordinary SHA-256 padding.
The first accepted vector's 2,262 calls each hash 64 bytes, so SHA-256
processes 4,524 compression blocks including padding. The upstream
certificate covers a classical single-user random-oracle experiment where
the oracle returns 32 bytes. Both concrete hash instantiations are
experimental. [Competition rules](https://github.com/Layr-Labs/shrincs.golf/blob/721eb1ef768d7a80b1fe85584948f258de0e18c6/RULES.md#scope).

Use the [replay setup](../../bench/shrincs-golf/README.md) to export the pinned
images and install Unicorn. From the repository root, regenerate the BLAKE2s
fixtures with the same scratch directory.

```sh
"$shrincs_scratch/venv/bin/python" -B bench/shrincs-golf/replay_vectors.py \
    "$shrincs_scratch/images" vectors/shrincs-golf/blake2s.json --oracle blake2s
for message in 1 5 8; do
    "$shrincs_scratch/venv/bin/python" -B bench/shrincs-golf/replay_vectors.py \
        "$shrincs_scratch/images" "vectors/shrincs-golf/blake2s-message-$message.json" \
        --oracle blake2s --message "$(printf '%064x' "$message")"
done
python3 -B contracts/shrincs_golf/generate.py
python3 -B contracts/shrincs_golf/generate.py --check
```

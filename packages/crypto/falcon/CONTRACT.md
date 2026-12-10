# Falcon-512 contract

- `PublicKey.fromEncoded` accepts the Falcon header byte `0x09` followed by 512
  coefficients of 14 bits each, most significant bit first. It converts the key
  to the account's NTT root ordering. `PublicKey.fromPacked` accepts the native
  29-word representation. `PublicKey.constructor` prefixes these words with
  the Cairo array length.
- `Signature.decode` expects a 1,926-byte native envelope. The tag
  `PVS1\x00\x02` is followed by 29 words for the signature polynomial, two
  160-bit salt limbs and 29 words for the multiplication hint. A word is 32
  bytes, big-endian. Each packed polynomial uses two nine-digit base-12,289
  halves per word, with eight digits in the last word's low half. Unused space
  must be zero.
- `verify` accepts the original 32-byte digest in big-endian order. Hash-to-point
  consumes all of it in little-endian order. Strict Blakenet uses BLAKE2s
  hash-to-point on both transaction hash suites. The verifier checks the
  multiplication hint on all 512 roots of the Falcon ring and the joint
  squared-norm bound of 34,034,726.
- Standard-key import and hint verification use a radix-2 transform in the
  account's square-root ordering. Tests compare every monomial and dense
  polynomials against direct modular evaluation. The packed key and signature
  encodings are stable across the transform.
- Verification and conversion use fixed-size storage and work on public data.
  Callers integrating private keys supply their own signer.

The package is version 0.0.0. Its public API may change before the first release.

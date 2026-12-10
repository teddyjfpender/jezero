# P-384 with SHA-384

The Zig module `p384` signs and verifies 48-byte SHA-384 digests using
P-384. Import a private scalar with `Key.fromSecret` or generate one with
`keyGen`. Sign with `key.sign(io, digest)` and verify with
`p384.verify(key.publicKey(), digest, signature)`.

`PublicKey.fromSec1` accepts compressed and uncompressed keys.
`Signature.fromBytes` imports a 96-byte IEEE P1363 signature.
`signWithEntropy` is available for host bindings that supply their own
CSPRNG bytes. `signDeterministic` reproduces RFC 6979 signatures.

The tests use frozen RFC 6979, NIST ACVP and CAVP vectors and run on native
ARM64 and WASI. The package is usable independently of network profiles.

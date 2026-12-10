# P-384 prehash signature contract

This package owns ECDSA with a 48-byte SHA-384 digest and the P-384 group
order. Import and verification reject zero and out-of-range scalars.
Public-key import accepts compressed and uncompressed SEC1 encodings of
finite curve points. Signatures use 96-byte big-endian IEEE P1363
encoding. Verification accepts high and low S and correctly processes a
digest whose scalar reduction is zero.

Default signing consumes fresh caller or host entropy. It computes two
nonce candidates, selects a valid signature, and verifies the equation
before returning. Deterministic signing uses RFC 6979 without the additional
entropy input and takes the same release path. Exhausting both nonce
candidates returns `NonceExhausted`. A failed release check returns
`FaultDetected`. Host entropy acquisition failures propagate to the caller.
Key generation returns `ScalarExhausted` if neither of its two secure random
scalar candidates is in range. Callers must supply fresh CSPRNG entropy to the
explicit-entropy entry point and manage erasure of their own secret buffers.

The version 0.0.0 API may change before the first release. The standards-based
byte encodings are covered by frozen vectors across versions. The package
uses the Zig standard library with zero allocation. Binary side-channel
qualification remains open.

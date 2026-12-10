# Stark ECDSA contract

The key is a nonzero scalar below the Stark curve order. The message digest and
signature (r) must be smaller than 2^251, and (r) must be nonzero.
Verification also applies the original Stark ECDSA bounds to (s) and its
inverse. A well-formed signature for a different message returns false.
Verification accepts both possible y-coordinates for the compressed public key.
Recovery requires the parity of the ephemeral point.

The implementation allocates nothing. Local key derivation uses a fixed
252-bit projective schedule and masked point selection. RFC 6979 evaluates
128 DRBG candidates per attempt, then selects the earliest in-range scalar.
The signing operation executes both nonce attempts before selecting a usable
candidate and validates the completed signature through the public verification
implementation. Unusable candidates and a failed signature check return typed
errors. Side-channel evidence and target limits are recorded with the audit
commands.

Hedged signing calls the operating system entropy source and propagates entropy
errors. Host bindings may supply fresh entropy through `signWithEntropy`.

# Stark ECDSA

`Key.fromSecret` imports a 32-byte big-endian Stark scalar. `Key.publicKey`
returns its public x-coordinate. `Key.sign` hedges RFC 6979 with fresh host
randomness and verifies the signature before returning it. For a foreign
runtime, `Key.signWithEntropy` accepts 32 bytes from that runtime's CSPRNG.
`Key.signDeterministic` produces a reproducible signature and also verifies
the result. Call `Key.deinit` to clear owned key bytes.

Use `verify` with the account's public x-coordinate and a Starknet digest.
`recover` consumes the parity field of a recoverable signature.

See [the contract](CONTRACT.md) for scalar ranges and
[the side-channel check](bench/README.md) for the current evidence.

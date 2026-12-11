# SLH-DSA

`Fips205(variant)` exposes the twelve standard SHA2 and SHAKE parameter sets
through the pinned fastslhdsa implementation. It provides key generation,
verification, pure and prehashed signing, and deterministic variants. The
caller supplies the output storage and fresh random bytes for hedged signing.

Run `zig build test -Dslh-dsa=true` from the repository root with Zig 0.17.1.
The vectors cover NIST ACVP key generation and signing for all twelve sets and
the Perseverance pure SHA2-128s message and signature. See the
[vector sources](../../../vectors/slh-dsa/SOURCE.md) and the [API contract](CONTRACT.md).

## Experimental internal BLAKE3

Build the package with `experimental_blake3=true` to use
`experimental_blake3.Scheme(.blake3_128s)`. It implements the
[PQC Suite B](https://github.com/PQC-Suite-B/signatures/tree/b392fe82d2d9770142477a576a758a233888bc0a/slh-dsa)
128s, 128f, 192s, 192f, 256s and 256f parameter sets. Each scheme has distinct
key and signature types, a pure signing interface with context bytes, and
hedged and deterministic signing. The caller supplies fresh entropy to the
hedged operation and owns output storage.

The build generates an overlay of the pinned fastslhdsa source in Zig's cache.
That overlay adds scalar BLAKE3 hashing and retains the same signing fault checks.
Tree compression, secret derivation, message randomization and the internal
message digest all use the BLAKE3 XOF. Perseverance's experimental
native scheme 3 signs the BLAKE2s or BLAKE3 transaction digest with SLH-DSA-SHA2-128s.
The BLAKE3 variant exposes raw algorithm types for standalone use. It has no
account scheme ID, OID or implicit network profile.

Run `zig build test -Dslh-blake3=true` from the repository root. See the
[Suite B vector source and regeneration command](../../../vectors/slh-dsa/blake3/SOURCE.md).
The WASI build covers the signing and verification vectors. Native targets
also exercise the upstream fault injector, which uses 64-bit atomic counters.

# SLH-DSA

`Fips205(variant)` exposes the twelve standard SHA2 and SHAKE parameter sets
through the pinned fastslhdsa implementation. It provides key generation,
verification, pure and prehashed signing, and deterministic variants. The
caller supplies the output storage and fresh random bytes for hedged signing.

Run `zig build test -Dslh-dsa=true` from the repository root with Zig 0.17.1.
The vectors cover NIST ACVP key generation and signing for all twelve sets and
the Perseverance pure SHA2-128s message and signature. See the
[vector sources](../../../vectors/slh-dsa/SOURCE.md) and the [API contract](CONTRACT.md).

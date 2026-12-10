# Blakenet account calls

`Accounts(profile)` exposes multicall encoding, hedged P-256 signing, verified external Falcon-512 signatures, and native deploy and upgrade calldata. `ExternalFalcon` accepts a callback over the profile-branded transaction digest and verifies its result with the account's public key before attaching it.

Build and run package tests with `zig build test` from this directory using Zig 0.17.1. The workspace conformance tests run with `scripts/check` at the repository root. See [CONTRACT.md](CONTRACT.md) for the API boundary.

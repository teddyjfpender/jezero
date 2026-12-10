# Perseverance wallet provider

`Client(profile)` checks the node identity and exposes head, submit, status, receipt and storage witnesses.

`getVerifiedClass` authenticates exact Sierra and CASM for a source ID.
`getClassAt` derives that ID from the proven contract leaf before fetching its
artifacts. Both calls take an independently trusted checkpoint.

Build and run package tests with `zig build test` from this directory using Zig 0.17.1. The workspace conformance tests run with `scripts/check` at the repository root. See [CONTRACT.md](CONTRACT.md) for the API boundary.

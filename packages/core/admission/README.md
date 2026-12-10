# Strict declaration preflight

`check(allocator, sierra, casm, limits)` checks artifact size, version, word counts, Sierra libfuncs and CASM entry-point builtins.

Build and run package tests with `zig build test` from this directory using Zig 0.17.1. The workspace conformance tests run with `scripts/check` at the repository root. See [CONTRACT.md](CONTRACT.md) for the API boundary.

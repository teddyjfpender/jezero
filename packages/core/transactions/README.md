# PVID transaction wire

`Wire(profile).prepare`, `Prepared.finish`, and `Wire(profile).inspect` support Invoke, Declare and DeployAccount.

Build and run package tests with `zig build test` from this directory using Zig 0.17.1. The workspace conformance tests run with `scripts/check` at the repository root. See [CONTRACT.md](CONTRACT.md) for the API boundary.

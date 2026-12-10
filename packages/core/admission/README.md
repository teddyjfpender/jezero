# Strict class preflight

`check(allocator, sierra, casm, limits)` checks artifact size, version, word counts, Sierra libfuncs and CASM entry-point builtins.

`checkExecutable(allocator, casm, selector)` checks the pinned strict Blakenet
declared-call image and finds the selected external entry point. It returns a
typed error for an unsupported CASM shape and works independently of
declaration admission. For a live case where declaration succeeded and the
execution image failed, see the [dynamic storage probe](../../../devnets/blakenet/storage-map/README.md).

Build and run package tests with `zig build test` from this directory using Zig 0.17.1. The workspace conformance tests run with `scripts/check` at the repository root. See [CONTRACT.md](CONTRACT.md) for the API boundary.

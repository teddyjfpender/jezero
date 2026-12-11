# Working on Jezero

Start with [SPEC.md](SPEC.md) for public behavior and the package's
`CONTRACT.md` for its boundary. The workspace adapts the mixed-project guidance
from [Engineering Practices at 9a626a9](https://github.com/starknet-innovation/engineering-practices/tree/9a626a9024d2c16c5c9fe11f19d37fd328af9755).

## Where to work

| Path | Boundary |
| --- | --- |
| `packages/crypto` | Zig hash and signature primitives |
| `packages/core` | Profiles, typed identifiers, transactions, proofs and ABI values |
| `packages/transport` | RPC codecs and transport contracts |
| `packages/sdk`, `abi`, `bindings/ts` | Zig SDK, C and WASM surface, and TypeScript consumer API |
| `contracts` | Cairo account and application fixtures |
| `tests/acceptance`, `vectors` | Workspace contract tests and independently sourced fixtures |
| `devnets`, `bench` | Live interoperability and performance measurement |

For a new work slice, identify the consumer and the acceptance check, name the
paths being changed, and give each parallel worker a separate worktree and a
disjoint boundary. Keep fixture provenance with the vector. Move existing
consumers through an explicit migration if their contract changes. Record the
reason, compatibility impact, and rollback for changes to a public contract,
dependency, or enforcement rule. Git retains prior implementations.

## Local checks

Use the Zig pin in [`.zigversion`](.zigversion) and the Scarb pin in
[contracts/.tool-versions](contracts/.tool-versions). Use Node 22 or later for the
standard TypeScript package. The [binding guide](bindings/ts/README.md) specifies
the additional requirements for native FFI.

```sh
npm ci --prefix bindings/ts --ignore-scripts
scripts/check
```

| Command | Evidence |
| --- | --- |
| `scripts/check-source` | Zig formatting and AST checks, dependency boundaries and generated conformance |
| `scripts/check-source --staged` | The same checks and Cairo formatting against a disposable export of the Git index |
| `scripts/check` | Source checks, Cairo fixtures, Zig Debug/ReleaseSafe/ReleaseFast tests, C ABI and TypeScript |
| `scripts/check --cross` | The full local gate and cross compilation for the listed CPU targets |
| `scripts/check --oracles` | The full local gate and independent Starknet and Perseverance fixture regeneration |
| `scripts/check --live` | The full local gate and strict Blakenet transaction workflows with the pinned runtime |
| `bench/run --help` | Native crypto measurement options and separate [Cairo benchmark commands](bench/README.md) |

Set `PERSEVERANCE_CASM_EXPORTER` to use the explicit oracle gate. The
[live harness guide](devnets/blakenet/README.md) lists the stricter runtime
requirements. Cross compilation establishes that code builds for the target.
It takes a device run to establish native behavior there.

For staged-source feedback in a new clone, enable the repository's hook.

```sh
git config --local core.hooksPath .githooks
```

The hook exports the indexed files into a temporary directory. The full
`scripts/check` remains the commit gate. Push CI runs `scripts/check --cross`
on its configured Linux and macOS runners. Record the commands you ran and
the scope they actually cover. Keep timing receipts separate from conformance
and live network receipts, with the hardware, tool versions, workload, and
paired before/after samples.

## Adoption status

Jezero uses native workspace gates and an exact-index source hook. The
upstream release controls for invariant-owner approval, historical consumer
replay, security receipts, and required hosted statuses are separate adoption
work. Existing package-local tests still use native Zig and Cairo discovery.
Add workspace acceptance tests by behavior and keep test fixtures outside
production modules. The maintainer is [@teddyjfpender](https://github.com/teddyjfpender).

# Strict Blakenet replacement regression

Run the fixture against the [pinned validator source](../PIN) with the same
environment as the [strict Blakenet harness](../README.md). Set
`PERSEVERANCE_CASM_EXPORTER` to the checkout's `export_declared_casm` executable
and `SCARB` to Scarb 2.19.0. The fixture builds its two contracts offline and
uses the exact CASM from that exporter.

```sh
python3.12 -B devnets/blakenet/upgrade/probe.py
```

Use `--suite blake2s` or `--suite blake3` to exercise one suite. The harness
prints the validator and OxCairo runtime digests and runs each suite on a fresh
loopback network.

The SDK declares and deploys two classes and verifies their exact CASM against
the certified height-four checkpoint. The original contract's replacement
entrypoint checks the caller before invoking Cairo's `ReplaceClass` syscall.
The SDK's `ConnectedAccount.upgrade` submits the four-word call. A separate
pure entrypoint with four arguments triggers the same pinned verifier refusal.
After each refusal the SDK verifies the unchanged certified head, original
class and account nonce 4. A pure two-argument entrypoint of the same control
class then succeeds with that nonce and advances the certified head to height
five. Both suites produced these results on the local validator builds with
the [recreated OxCairo runtime](../README.md).

The exact gate is the strict declared-call plan's two-word direct-call
requirement. The [plan](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/apps/node/perseverance/src/validator/commitment/declared_plan.rs#L32-L46)
checks it before opening the class image. A replacement proof also needs to
run the old class's authorization logic, authenticate the signed full source
ID and already declared replacement, bind the syscall to the target's class
leaf, and preserve storage and nonce under the ordinary account and fee
checks. The strict success wrapper currently accepts a two-argument child
with one return word. The strict storage replay only handles its fixed storage
syscall sequence. New proof programs need pins in the strict policy manifest.
[Account replay](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/domains/execution/pq-snos/src/casm_dispatch/account_call.rs#L87-L114)
[Storage guest syscall rules](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/protocol/cairo/pq-os/cairo/pq_os/guest_syscalls.cairo#L25-L73)

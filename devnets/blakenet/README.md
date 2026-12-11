# Strict Blakenet smoke test

The harness provisions one fresh single-voter validator per suite with a public
P-256 development key and loopback-only bindings. It validates the Zig
provider's genesis and authority checks and independently verifies the storage
witness from that RPC. The full run also submits a STRK transfer, verifies its
recipient balance and sender nonce, and runs a counter through declaration,
deployment, a storage write and a reverted write. Each SDK verifies the final
block's Ed25519 certificate and uses that checkpoint to prove the counter value.
A separate node command verifies the same storage witness against the resulting
block. `--capture-certificate <new-directory>` also verifies the certificate
with the upstream offline verifier and records both genesis frames and the
exact package for offline conformance tests.

Set `PERSEVERANCE_SOURCE` to a checkout of the source revision in [PIN](PIN),
`PERSEVERANCE_BIN_DIR` to the directory holding the two fixed-suite node
executables, and `PV` to the corresponding operator CLI. For transaction
inclusion, set `PERSEVERANCE_OX_LARGE_V3_DIR` to that node release's qualified
OxCairo bundle. The native node checks the bundle itself.

```sh
scripts/check --genesis-only
scripts/check --live
```

The full gate runs the Zig and Node.js clients against separate fresh chains
for each suite. To run a single workflow after building its client, use
`python3 devnets/blakenet/run.py --suite blake3 --binding ts` or choose
`--binding zig`.

The Node.js run uses the [shared ERC-20 assertions](../../bindings/ts/test/live-erc20.mjs)
also run by the stock Starknet fixture. Both configured backends check the same
named transfer and balance calls, balance delta, receipt and nonce. The strict
fixture additionally exercises a nonzero high balance limb and checks that a
storage-backed balance call refuses an unrelated authenticated class.

The test reports the node executables' SHA-256 digests and the runtime's
SHA3-384 digest, uses random namespaces and fresh temporary directories, and
stops only its own child process. Run the source checkout's operator
instructions to regenerate the validator and CLI binaries.

The locally rebuilt OxCairo audit executable used source revision
`9a620d812772759ac6274e634d43e3041ef11c15` and the audit patch pinned by
Perseverance. It produced SHA3-384
`a9d969ca28c606d8b11c346051ef7f31bcd63c2f02381b8a90700c0626dd22b18532173c21d99b6df6c399ea36f74bab`.
The local validator builds substituted this digest in a temporary copy of the
Perseverance source and retained all six Cairo program pins. A full run against
the original release binaries still requires the executable pinned in [PIN](PIN).

## External Falcon-512 smoke test

The Falcon harness generates a disposable key for each suite. It checks that
the Zig SDK rejects a changed signer response, then transfers 1 STRK, verifies
the recipient balance and sender nonces, declares the counter, and checks the
exact compiled CASM. The native verifier independently checks the final balance
witness.

Prepare the PR 636 development signer using the pinned Perseverance checkout's
`docs/operator/native-init.md` instructions. The harness uses the signer script
from `PERSEVERANCE_SOURCE`, the Python executable in the prepared signer
virtual environment, and a local tprest/falcon.py checkout at
`5145a818c9512b4a443507d3375e75dae3076af6`. It reads these inputs in place and
uses fresh local directories for the keys and validator databases. Running the
harness itself requires no dependency downloads.

```sh
export PERSEVERANCE_SOURCE=/path/to/perseverance
export PERSEVERANCE_BIN_DIR=/path/to/validator/bin
export PERSEVERANCE_OX_LARGE_V3_DIR=/path/to/qualified/ox-large-v3
export PV=/path/to/pv
signer_home=/path/to/prepared/signer/runtime

python3 -B devnets/blakenet/falcon.py \
  --signer-python "$signer_home/venv/bin/python" \
  --falcon-library "$signer_home/falcon.py"
```

Use `--suite blake2s` or `--suite blake3` to exercise one validator. Set
`ZIG` if Zig 0.17.1 is outside your `PATH`.

## P-256 account deployment

Run the dedicated DeployAccount smoke test with the same validator and OxCairo
environment. It uses public development keys funded only on temporary chains.

```sh
python3 -B devnets/blakenet/deploy-account.py
```

The fixture derives a counterfactual P-256 address with a nonzero salt, proves
the account is absent, and sends it 3 STRK. The new key signs DeployAccount at
nonce 0, then spends 1 STRK at nonce 1. The SDK checks the deployed address, the
authenticated class and nonces, and the balances after fees. The native verifier
independently checks the recipient's 1 STRK credit. Use `--suite` to select one
validator.

To run the same workflow through the TypeScript SDK, first build the bindings
with `scripts/check-bindings`.

```sh
python3 -B devnets/blakenet/deploy-account.py --binding ts
python3 -B devnets/blakenet/deploy-account.py --binding bun
NODE_FFI=/path/to/ffi-enabled/node python3 -B devnets/blakenet/deploy-account.py --binding node-native
```

`ts` uses Node.js and WASM. `bun` and `node-native` use the native Zig library.
Node's native backend needs an FFI-enabled Node.js build.

## Contract replacement

The SDK encodes the native replacement call with `PVID_REPLACE_V1`, two
source-ID limbs, and the VM class handle. The pinned strict validator's
declared-call verifier accepts two calldata words for a direct nonfactory
Invoke. It rejects the four-word replacement with RPC `-32000` and
`unsupported native Invoke at index 0`.
[Replacement identity check](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/domains/execution/pq-blockifier/src/deployment.rs#L59-L87)
· [Strict declared-call selection](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/apps/node/perseverance/src/validator/commitment/declared_plan.rs#L32-L46)

On both local scratch validators, the Zig SDK declared the original and
replacement classes and deployed the original at height 3. After rejection,
the head stayed at height 3 and authenticated state proofs confirmed the
original class ID and sender nonce 3.

The [replacement regression](upgrade/README.md) uses `ConnectedAccount.upgrade`
and two pure control calls to verify the rejection under a certified checkpoint.

The [dynamic storage-map probe](storage-map/README.md) records both suites'
CASM size rejections and the compact BLAKE2s variant's hint rejection.

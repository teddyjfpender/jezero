# Mixed Perseverance PQ devnet fixture

This fixture starts a fresh one-validator, loopback-only Perseverance devnet with `--dev --pq-only`, one Falcon-512 SHAKE hint account and one SLH-DSA account. It checks the genesis account classes and uses the Zig SDK to submit a V3 Invoke transferring 37 FRI of STRK from the Falcon account over RPC 0.10.2. The external Rust signer reads the run's disposable Falcon key file. The SDK matches the public key against the account, verifies the 60-felt SHAKE signature, submits, then checks the accepted receipt, event, nonce, fee and balances. The fixture resets only the run it created.

Run from the `starknet-zig` repository root. Use the repository-pinned Zig and Python 3.12 or later. The fixture archives the signer source at Perseverance commit `5343a76c2c725b664b13525823ddb5e19190141b`, then builds the signer adapter in scratch storage with Rust 1.96.1 and the committed Cargo lockfile. The locked Rust dependencies need to be available in the local Cargo cache.

```sh
python3 devnets/perseverance/test-live.py \
  --perseverance-source /path/to/perseverance \
  --dev-bundle /path/to/dev-bundle \
  --operator /path/to/pv
```

The bundle supplies `perseverance-node-dev` and `network-genesis-dev` with their `SHA256SUMS` entries. Use `--bundle-manifest` if your trusted checksum manifest is stored separately. The fixture checks both binaries before startup and requires the node's `dev-profile: enabled` version line. A local build of the matching Perseverance source can produce this pair with its `make dev-node-build` target.

The verified Apple Silicon bundle used these pins:

| File | SHA-256 |
| --- | --- |
| `perseverance-node-dev` | `5bda7c95ca22125ac8e82f7c18bfa86c9ca1d3011f08918e7e83d3430c838d19` |
| `network-genesis-dev` | `5988c67b3c4437232fa4b4ac8005329c3f432be831277cd15f003a26782bf83d` |

The verified Falcon account used class `0x06a2ec8ea4779cd8b7cb505ea5e7ae585c71a018628218b90c85372f575122ef` and accepted Invoke `0x2bacdd7c90c68c8c6e8caddd5478717462948e63227bb1f2ec4aed01af49c70`.

Add `--slh-reference --wallet /path/to/network-wallet` to exercise the upstream operator's SLH relay after the Zig SDK Falcon transfer. This checks the operator's successful relay part receipts and the final account Invoke, with a 1 STRK refund. The operator and its wallet prepare and submit the SLH approval transactions.

The standalone devnet checks remain available separately in the [Starknet RPC live harness](../../packages/transport/starknet-rpc/README.md).

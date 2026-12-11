# Starknet JSON-RPC provider

Select a profile and an endpoint. Opening checks that the endpoint serves the requested chain ID and a supported RPC release.

```zig
const sz = @import("jezero");
const Net = sz.Network(sz.profiles.starknet_sepolia);

var http = try sz.Http.init(io, allocator, url);
defer http.deinit();
var provider = try Net.Provider.open(allocator, http.transport());
defer provider.deinit();

const tip = try provider.blockHashAndNumber();
const nonce = try provider.getNonce(.pending, account_address);
var page = try provider.getEvents(.{
    .from_block = .{ .number = tip.block_number },
    .chunk_size = 50,
});
defer page.deinit();
```

Use `starknet_devnet` for stock Starknet Devnet with the Sepolia chain ID. Use `perseverance_devnet` for the separately provisioned Starknet-compatible chain with the `MADARA_DEVNET` chain ID. To use custom chain IDs or explicit RPC version sets, construct a profile with `profiles.starknet`. Strict Blakenet endpoints use their own provider.

The provider covers block height and transaction hashes, storage and contract reads, class data, account nonce, status and receipts, event filters and pagination, V3 submission, fee estimation and transaction simulation. See [CONTRACT.md](CONTRACT.md) for lifetime and version guarantees.

From this directory with the repository-pinned Zig compiler, `zig build test` runs deterministic wire tests and `python3 test-live.py` exercises a locally installed `starknet-devnet`. The live runner creates a single temporary node with a fixed disposable account and a randomly allocated loopback port.

Pass `--signed` to the live runner to also submit a V3 Invoke signed against the SDK's digest by a locked `starknet-crypto` test oracle. The oracle receives the disposable account's secret on stdin. It is used only by the live test and has no role in the SDK or its bindings.

Pass `--local-signed` to exercise the SDK's optional Stark signer, a connected-account Invoke, modern UDC deployment and a typed ERC20 transfer that prefunds a V3 DeployAccount. Pass `--counter` to additionally build the Scarb counter fixture and exercise V3 Declare, deployment, event decoding and rollback after a revert. The full counter flow was verified on the pinned stock Starknet Devnet v0.12.0 with RPC 0.10.2. Set `STARKNET_DEVNET` to select its release binary and `SCARB` to select the repository-pinned Scarb executable.

Pass `--perseverance-node /path/to/starknet-node` to boot the supplied node in standalone devnet mode. The runner checks the `MADARA_DEVNET` handshake, genesis and head blocks, pending and historical account nonces, and STRK classes and balances over RPC 0.9.0 and 0.10.2. It compares STRK contract calls with reads from the derived balance storage slots. The runner creates fresh storage and checks only the process it started.

Add `--perseverance-signed` to submit a V3 Invoke that transfers 37 FRI from the disposable devnet account over RPC 0.10.2. The runner sets a two-second block interval and uses the locked test oracle via stdin. It checks the accepted status and receipt, archived block, fee, nonce, STRK Transfer event and storage balances over both RPC releases. The live test exercises the standalone Stark ECDSA account. Perseverance PQ accounts use a separate admission path.

Add `--perseverance-counter` to use the SDK's opt-in Stark signer and the Scarb artifacts on that node. The runner uses BLAKE2s V2 for the CASM hash, declares the Sierra class over RPC 0.10.2 and deploys through the genesis UDC's `deployContract` entry point. It verifies the deployed class, increment event and state after a reverted write. The counter flow can run alongside `--perseverance-signed` and the stock `--counter` test.

Use `--maps` on Starknet Devnet and `--perseverance-maps` on the compatible
Perseverance node. The runner deploys the same fixture to each selected chain,
encodes six writes from the Sierra ABI, derives the raw storage slots, and
checks both `starknet_getStorageAt` and the contract getters. The text cases
cover an exact 31-byte word and a full word followed by pending bytes.

```sh
python3 -B packages/transport/starknet-rpc/test-live.py --maps \
  --perseverance-node /path/to/starknet-node --perseverance-maps
```

Build the TypeScript package and pass `--compat` to exercise the
`jezero` constructors against stock Starknet Devnet. The fixture
uses the [shared ERC-20 assertions](../../../bindings/ts/test/live-erc20.mjs)
to send a transfer through Starknet.js and verify the balance delta, receipt
and nonce. Both strict Blakenet suites run the same assertions.

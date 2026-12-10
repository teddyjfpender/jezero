# Starknet-family SDK

`Network(profile)` exposes the profile's provider, connected account, typed identifiers and transaction codecs. The strict Blakenet provider works with PSTC witness reads and PVID transaction envelopes. For Starknet or the Starknet-compatible Perseverance devnet, select a Starknet profile. The provider exposes the standard Starknet RPC.

```zig
const Net = sz.Network(sz.profiles.starknet_devnet);
var provider = try Net.Provider.open(allocator, http.transport());
defer provider.deinit();
const alice: Net.ConnectedAccount = .{
    .address = address,
    .provider = &provider,
    .encoding = .cairo_1,
    .signer = signer,
};
const erc20: Net.Erc20 = .{ .address = token };
const sent = try erc20.transfer(alice, recipient, sz.U256.fromInt(amount), .{ .resource_bounds = bounds });
var receipt = try provider.waitForTransaction(io, sent.transaction_hash, .{});
defer receipt.deinit();
```

Choose the connected Starknet account's Cairo 0 or Cairo 1 calldata layout to match its deployed account class. The signer callback receives a branded SNIP-8 digest and returns a signature allocated with the allocator given to it. The provider can also submit an offline signed envelope directly.

`Network(profiles.perseverance_devnet).SlhRelay` prepares and executes the two relay forms for the pinned SLH-DSA account. Supply an SLH witness signer and a connected relayer. The SDK constructs the signed approval message and Cairo calldata, checks balances and simulation, and submits each stage in order. Keep `SlhRelay.Progress` to recover the expiry and transaction hashes after a partial failure. See the [mixed Perseverance fixture](../../devnets/perseverance/README.md).

`Net.ConnectedAccount.LocalStark` adapts an explicitly supplied `StarknetKey` to the signer callback. Keep the key and adapter alive while the connected account uses them and call `key.deinit()` when finished.

Use `account.declare` with a `ParsedSierra` class and the compiled class hash for the network. Use `account.deploy` with an explicit UDC to deploy a declared contract, or `account.deployAccount` after funding the derived account address. `Net.Erc20` also provides typed balance reads and Transfer decoding from receipts.

`sz.SlotMap(source_profile, target_profile).derive(allocator, row, destination)`
checks one named Perseverance `slot-map/v2` row by recomputing the Starknet slot.
Pass the destination contract, member name, translated keys and cell offset from
the target contract layout. The returned pair carries both profiles and exposes
the target base and the actual offset cell.

Use `SlotMap.migrateErc20` to translate a pinned upstream ERC20 scan input and its named JSONL rows. Supply the source contract and block, the SHA-256 of both inputs, the native target contract and an explicit address map. It verifies each old slot and value, derives the native cells, and rejects duplicate or colliding slots and addresses. The returned batch owns the cells and carries the input pins along with the source class hash and recorded RPC log digest. The [Eliza fixture](../../vectors/slot-map/SOURCE.md) shows the same procedure for both Blakenet suites.

For strict Blakenet, `try account.optionsAt(checkpoint, bounds, tip)` verifies
the deployed sender's nonce and produces options for `execute`, `declare`, or
`deploy` with the head pinned. Pass an independently authenticated checkpoint.

Open the provider with an independently supplied consensus genesis ID. Fetch a
certified head with the native and consensus genesis frames from your network
configuration. The returned checkpoint also binds the decision ID.

```zig
const certified = try provider.getCertifiedHead(.{ .native = native_genesis, .consensus = consensus_genesis });
const options = try account.optionsAt(certified.checkpoint, bounds, 0);
```

For offline verification use `Net.StateProof.verifyCertificate` with the same
pins and frames. Height zero uses an independently pinned genesis checkpoint.

Before a strict Blakenet declared call, you can check the contract's executable
and chosen selector against the pinned verifier's class image format.

```zig
const artifacts = try provider.getClassAt(head, checkpoint, contract_address, 4 * 1024 * 1024);
defer artifacts.deinit(allocator);
_ = try sz.checkExecutable(allocator, artifacts.casm, sz.selector("write_read"));
```

Run this optional check on local compiler-exact CASM or on authenticated bytes
from the provider. It reports typed errors such as `CasmTextBound` and
`UnsupportedHintOperand` before you submit the call. Declaration admission
uses `checkClass`. The validator still checks call execution and the proof.

Build and run package tests with `zig build test` from this directory using Zig 0.17.1. The workspace conformance tests run with `scripts/check` at the repository root. See [CONTRACT.md](CONTRACT.md) for the API boundary.

# Jezero

A pre-release client SDK for strict Blakenet and Starknet-compatible networks.
Select BLAKE2s or BLAKE3 and pin the genesis for Blakenet, or select a
Starknet profile and verify its chain ID and RPC version at connection time.

## Get started

Use Zig 0.17.1 and Scarb 2.19.0. TypeScript users can run
`npm ci --prefix bindings/ts --ignore-scripts`, then `scripts/check`
to build and test the workspace. See the [TypeScript quickstart](bindings/ts/README.md)
or [C ABI](abi/README.md).

If you are coming from Starknet.js, import from [`jezero`](bindings/ts/README.md#starknetjs-compatibility).
Set the provider's `blakenet` option to use a strict BLAKE2s or BLAKE3 endpoint.
The lower-level binding is available from `jezero/blakenet`.

```zig
const jezero = @import("jezero");

const Net = jezero.Network(jezero.profiles.blakenet(.blake3, trusted_genesis));
var http = try jezero.Http.init(io, allocator, wallet_url);
defer http.deinit();
var provider = try Net.Provider.open(allocator, http.transport(), trusted_authority);
defer provider.deinit();

const head = try provider.getHead();
const slot = Net.slot("ERC20_balances", &.{owner.felt()});
const checked = try provider.getVerifiedStorage(head, trusted_checkpoint, strk_address, &.{slot});
defer checked.deinit(allocator);
```

Here `owner` is a `Net.Address` and `strk_address` is a `Net.ContractAddress`.
Authenticate the checkpoint before trusting proven values and nonces. See the
[Zig workflow](examples/blakenet.zig) for signed submissions and receipts.

## Current coverage

- Zig and TypeScript expose both strict Blakenet suites, PVID identifiers,
  hedged P-256 and verified external Falcon-512 signers, storage and nonce proofs,
  Sierra ABI calldata and receipt events. TypeScript uses the Zig ABI
  through WASM, Bun FFI or Node FFI.
- Both SDKs ran the transfer and counter lifecycle on both strict suites
  with scratch validators that pin the rebuilt OxCairo executable. The
  stock binaries passed live genesis reads and proof checks. The
  [runtime receipt](devnets/blakenet/README.md) records the exact boundary.
- The Zig Starknet provider qualified reads, calls, receipt and event
  queries, fee estimation, simulation, V3 account deployment, declaration,
  UDC deployment, and a counter write and revert on stock Starknet Devnet
  v0.12.0. A Perseverance Starknet node accepted a V3 STRK transfer over RPC
  0.10.2 using a Zig SDK transaction and an independent Rust signer. Both
  RPC versions confirmed the receipt, nonce, event, and balance changes.
- The mixed Perseverance PQ devnet accepted a Zig SDK transaction signed by
  an external Falcon-512 SHAKE signer. Jezero also drove the two-part
  SLH-DSA account Invoke and three-part outside execution flows using an
  external witness signer. [Mixed devnet fixture](devnets/perseverance/README.md)
- The standalone P-384 signer uses SHA-384 and is available in Zig and in
  the TypeScript bindings. Its signatures use IEEE P1363 and its public keys
  use SEC1. [P-384 signing](bindings/ts/README.md)
- The Zig SLH-DSA package supports FIPS 205 SHA2 and SHAKE, plus six opt-in
  BLAKE3 variants for local signing and verification. The pinned strict
  validators use SHA2-128s for experimental scheme 3 on both PVID suites.
  [SLH-DSA variants](packages/crypto/slh-dsa/README.md)
- The experimental SHRINCS Golf account directly verifies the promoted
  2,758-byte signature in Cairo. It has SHA-256 and opt-in BLAKE2s-256 builds
  with independent vectors and a stock Devnet replay fixture. [SHRINCS Golf account](contracts/shrincs_golf/README.md)
- The signature benchmark adapter exposes pinned upstream Cairo account
  configurations and replays validation gas and raw Cairo steps.
  [Cairo signature benchmarks](bench/signature-benchmarks/README.md)
- Strict wallet RPC read-only calls and fee estimation depend on upstream.
  The conformance matrix records remaining release work, including the
  stock strict write gate, additional signers, upgrade, and the wider
  profile and contract matrix. [Conformance](docs/conformance.md)

See the [contributor guide](CONTRIBUTING.md) for workspace organization and checks,
[crypto benchmarks](bench/README.md) for measurements, and [SPEC.md](SPEC.md)
for the SDK contract. [Protocol sources](docs/blakenet-facts.md)

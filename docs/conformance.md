# SDK conformance

This matrix records the highest verification level reached for each operation.

- **Live** uses the unmodified named devnet binary. **Read** covers the tested
  profile and read operations supported by the corresponding harness.
- **Scratch** uses strict validators with the rebuilt OxCairo executable
  hash explicitly pinned in a temporary node source copy. The six Cairo
  program pins are the stock values. See the [runtime receipt](../devnets/blakenet/README.md).
- **Vector** checks independent compatibility fixtures. **Wire-only**
  covers record construction and local inspection. **Unverified** needs a
  live qualification run. **RPC unavailable** describes the inspected
  native wallet RPC surface.

| Operation | Starknet Devnet 0.12.0 | Perseverance Starknet node | Blakenet BLAKE2s | Blakenet BLAKE3 |
| --- | --- | --- | --- | --- |
| Address and storage derivation | vector | vector | vector | vector |
| Identify network and read latest block | live | live | live | live |
| Read nonce and storage | live | live on RPC 0.9.0 and 0.10.2 | live | live |
| Sign and submit Invoke | live external and local Stark signers | live V3 Stark signer on RPC 0.10.2 | scratch P-256 and external Falcon | scratch P-256 and external Falcon |
| Declare Sierra and retrieve class | live Declare and class read | unverified | scratch with exact CASM | scratch with exact CASM |
| Deploy a contract through its factory | live OZ UDC | unverified | scratch | scratch |
| Invoke a declared storage contract and observe rollback | live counter, event, call and storage | unverified | scratch | scratch |
| Read-only call and fee estimation | live | read-only live | RPC unavailable | RPC unavailable |
| Read transaction receipts | live | live on RPC 0.9.0 and 0.10.2 | scratch | scratch |
| Find and decode events | live RPC / vector decoding | live filtered STRK Transfer | scratch receipt filtering | scratch receipt filtering |
| Upgrade a declared contract | unverified | unverified | wire-only | wire-only |
| Deploy an account | live V3 with funded account | unverified | wire-only | wire-only |
| Re-derive ERC20 storage cells from slot-map/v2 | vector source slot | unverified | vector target cell | vector target cell |
| TypeScript planner, signer and provider | unverified | unverified | scratch WASM | scratch WASM |

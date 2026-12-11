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
| Authenticate a decided checkpoint with the pinned Ed25519 quorum | unverified | unverified | scratch Zig and WASM, offline Bun and Node FFI | scratch Zig and WASM, offline Bun and Node FFI |
| Submit using a nonce proven at the pinned parent | unverified | unverified | scratch Zig and WASM | scratch Zig and WASM |
| Sign and submit Invoke | live external and local Stark signers | live V3 Stark signer on RPC 0.10.2 | scratch P-256 and external Falcon | scratch P-256 and external Falcon |
| Falcon account Invoke | unverified | live external Falcon SHAKE on mixed dev profile | scratch external Falcon BLAKE2s hint | scratch external Falcon BLAKE2s hint |
| SLH-DSA relay and account Invoke | unverified | live SDK two-part Invoke and three-part outside forms on mixed dev profile | SHA2-128s experimental scheme, SDK inclusion unverified | SHA2-128s experimental scheme, SDK inclusion unverified |
| SHRINCS Golf account validation and deployment | Cairo reference validation, live Declare, DeployAccount exceeded validation steps | unverified | native account scheme pending | native account scheme pending |
| Declare Sierra and retrieve class | live Declare and class read | live Declare with BLAKE2s V2 compiled hash | scratch with exact CASM | scratch with exact CASM |
| Authenticate Sierra and CASM starting from a contract address | unverified | unverified | scratch with class and storage witnesses | scratch with class and storage witnesses |
| Deploy a contract through its factory | live OZ UDC | live genesis UDC | scratch | scratch |
| Invoke a declared storage contract and observe rollback | live counter, event, call and storage | live counter, event, call and storage | scratch | scratch |
| Write single, nested and ByteArray maps and verify SDK-derived slots | live six slots and typed getters | live six slots and typed getters | unverified | unverified |
| Invoke a map with a dynamically derived PVID slot | unverified | unverified | scratch invoke rejected by CASM size and hint limits | scratch invoke rejected by CASM size limit |
| Read-only call and fee estimation | live | read-only live | RPC unavailable | RPC unavailable |
| Read transaction receipts | live | live on RPC 0.9.0 and 0.10.2 | scratch | scratch |
| Find and decode events | live RPC / vector decoding | live filtered STRK Transfer | scratch receipt filtering | scratch receipt filtering |
| Upgrade a declared contract | unverified | unverified | scratch four-word refusal with successful two-word control | scratch four-word refusal with successful two-word control |
| Deploy an account | live V3 with funded account | unverified | scratch P-256 lifecycle via Zig, Node WASM, Bun and Node FFI | scratch P-256 lifecycle via Zig, Node WASM, Bun and Node FFI |
| Re-derive a pinned ERC20 snapshot from slot-map/v2 | vector Eliza source cells | unverified | vector 64 target cells | vector 64 target cells |
| TypeScript planner, signer and provider | unverified | unverified | scratch WASM | scratch WASM |
| Shared TypeScript ERC-20 transfer, balance, nonce and receipt | live on `jezero` and Starknet.js 10.8.0 | unverified | scratch, proof-backed balance and nonce | scratch, proof-backed balance and nonce |

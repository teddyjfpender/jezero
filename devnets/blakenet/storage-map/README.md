# Dynamic PVID storage on strict Blakenet

Both pinned strict validators admitted the declaration and deployment of a
two-word `set(key, value)` contract. Each rejected calls with keys 23 and 47
at the declared-call image gate. After each failure the head stayed at height
2, the sender nonce stayed at 2, and authenticated state proofs showed both
distinct PVID role-4 cells absent.

| Fixture | CASM bytes | CASM words | RPC `-32000` reason |
| --- | ---: | ---: | --- |
| Canonical BLAKE2s | 139,106 | 6,059 | `CASM text bound` |
| Canonical BLAKE3 | 205,354 | 9,255 | `CASM text bound` |
| Compact BLAKE2s with a `u32` key | 19,664 | 706 | `invalid hex` |

The native image parser caps CASM at 65,536 bytes, and its public image caps
bytecode at 1,024 words. The compact contract computes the same PVID hash for
its supported key domain and clears both size limits. Its first hint at PC 10
compares two registers using `TestLessThanOrEqual`. The image parser expects
an immediate left operand for that hint. It also has no entries for the
contract's `TestLessThan`, `LinearSplit`, or `DivMod` hints.
[Pinned native image parser](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/domains/execution/pq-snos/src/casm_dispatch/image.rs#L67-L130)

The pinned Ordered-policy storage fixtures choose between fixed addresses.
This probe passes a logical key and derives the role-4 address inside the
contract. The canonical fixture imports the pinned Cairo `pq_storage::slot`.
[Ordered storage fixture](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/protocol/cairo/pq-os/storage_read_fixture/src/lib.cairo)
· [Native role-4 storage](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/protocol/cairo/pq-storage/src/lib.cairo#L91-L117)

## Reproduce

Use the source, node, operator CLI, and OxCairo environment described in the
[Blakenet harness](../README.md). Build the TypeScript WASM binding and set
`PERSEVERANCE_CASM_EXPORTER` to the pinned checkout's `export_declared_casm`
example. Set `SCARB` to the Scarb 2.19.0 executable if needed.

```sh
scripts/check-bindings
python3 -B devnets/blakenet/storage-map/probe.py
python3 -B devnets/blakenet/storage-map/probe.py --compact
```

The probe builds the Cairo sources, runs their independent role-4 vector
assertions, and exports CASM. Before sending the probe transactions it checks
that TypeScript preflight reports `CasmTextBound` for both canonical images
and `UnsupportedHintOperand` for the compact BLAKE2s image. It then checks
both validator rejections and authenticates the unchanged storage. Generated
artifacts, keys, and chain databases use temporary directories. The slot
constants were produced by the pinned wallet's Python
`storage_slot(suite, b"KeyedMap.values", [key])` for keys 23 and 47.
[Independent wallet derivation](https://github.com/starknet-innovation/perseverance/blob/5343a76c2c725b664b13525823ddb5e19190141b/apps/wallet/perseverance/sdk.py#L84-L85)

The [isolated Cairo audit](replay/README.md) binds the compact BLAKE2s CASM
and recomputes its runtime slot and storage value. It records the checks a
future strict replay path would need to join to a live transaction.

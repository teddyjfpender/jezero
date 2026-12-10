# ERC20 slot-map fixture

The named Starknet row uses data from the Eliza balance write at block 912413
and the `slot-map/v2` grammar in `starknet-innovation/perseverance`
commit `38d5983fc948adcd0ad3dfdfd580a8e41a4fd48b`
(`tools/slot-map/tests/integration/grammar.rs`). The target uses the holder and
balance constants computed by `apps/wallet/perseverance/migration/native_layout.py`
at Perseverance commit `d40dd957b818bb445fbfb4ab20514ee07d0539ef`
(`tests/execution/fixtures/blakenet-oz-erc20/src/slots.cairo`). For the fixture,
the destination layout maps Eliza's source account key to the upstream sample
holder. The fixture contains factual inputs and independently derived hashes.
The upstream source is Apache-2.0.

Read the source constants with `git show 38d5983:tools/slot-map/tests/integration/grammar.rs`.
From a detached checkout of `d40dd95`, run
`uv run --no-project --with blake3==1.0.8 python apps/wallet/perseverance/migration/native_layout.py --cairo`
to regenerate both target slots. Tests read the frozen fixture offline.

## Eliza scan at block 19,276,976

`eliza-scan-input.json` is the byte-for-byte `apps/wallet/perseverance/migration/data/eliza-scan-input.json` from Perseverance commit `d40dd957b818bb445fbfb4ab20514ee07d0539ef` (Apache-2.0). Its SHA-256 is `117a0239e626ef2c076fcefdb217a7c878122636d15e1c4785f2bf323dde4361`. The scan pins its own upstream RPC log digest and covers all 58 stored readings in this artifact. Its historical coverage scope is the deployment block and blocks with token events. [Pinned scan input](https://github.com/starknet-innovation/perseverance/blob/d40dd957b818bb445fbfb4ab20514ee07d0539ef/apps/wallet/perseverance/migration/data/eliza-scan-input.json)

`eliza-rows.jsonl` is a local projection of those readings to the named path grammar from the slot-map contract at commit `38d5983fc948adcd0ad3dfdfd580a8e41a4fd48b`. The generator enumerates holders and allowance keys using the pinned upstream scan reader. The projection's SHA-256 is `56fe8793c41ad6cc53d60b27640d2f614947326d04f1c79155640760f5e6ab66`. [Pinned slot-map contract](https://github.com/starknet-innovation/perseverance/blob/38d5983fc948adcd0ad3dfdfd580a8e41a4fd48b/tools/slot-map/CONTRACT.md)

`eliza-expected.json` records the address map and the 64 target cells for each suite from the pinned upstream Python translator. Its BLAKE2s result also matches the `native_cells()` array in the upstream Cairo fixture. The target and account addresses use the upstream illustrative address mapping for an off-chain comparison. [Pinned translator](https://github.com/starknet-innovation/perseverance/blob/d40dd957b818bb445fbfb4ab20514ee07d0539ef/apps/wallet/perseverance/migration/translate.py) [Pinned Cairo fixture](https://github.com/starknet-innovation/perseverance/blob/d40dd957b818bb445fbfb4ab20514ee07d0539ef/tests/execution/fixtures/blakenet-oz-erc20/src/migration_data.cairo)

Regenerate from a checkout of the pinned translator commit.

```sh
uv run --no-project --with starknet-crypto-py==0.3.1 --with pycryptodome==4.7.0 \
  --with poseidon-py==0.2.0 --with blake3==1.0.8 \
  python vectors/slot-map/generate-eliza.py --upstream /path/to/pinned-perseverance
```

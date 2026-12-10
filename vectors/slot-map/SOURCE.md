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

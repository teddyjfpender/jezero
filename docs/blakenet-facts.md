# Where the Perseverance and Blakenet rules come from

Recorded on 2026-12-10 from the Perseverance monorepo at commit `5343a76c2c725b664b13525823ddb5e19190141b`. Paths are
relative to that repository. Re-check each entry against its source before implementing it. If
the source has moved on, update this file and the SPEC in the same commit.

## Families

- **Starknet-compatible:** `pv devnet up`, `starknet-node --devnet`. SNIP-8 V3, Stark ECDSA,
  Poseidon/Pedersen, `starknet_*` RPC.
- **Strict Blakenet:** `perseverance-node-blake2s` / `perseverance-node-blake3`, provisioned with
  `pv native-init`. PVID framing, P-256/Falcon/SLH accounts, `perseverance_*` wallet RPC with
  binary records.
- `pv devnet up` has no suite option (`docs/operator/devnet.md:4-11`).

## PVID identifiers

- **Preimage:** `"PVID"` ‖ u16 BE 1 ‖ 14-byte PSTC descriptor ‖ role byte ‖ body, hashed once with
  unkeyed BLAKE2s-256 or BLAKE3-256.
  - Integers are fixed-width big-endian; a felt is 32 bytes BE.
  - A blob is a u64 length plus bytes; a word list is a u64 count plus 32-byte felts.
  - Sources: `protocol/commitments/perseverance-identifiers/README.md:7`, `src/lib.rs:42-63`.
- **PSTC descriptor:** `"PSTC"` ‖ u16 1 ‖ u16 algorithm (1 BLAKE3, 2 BLAKE2s) ‖ u16 width 32 ‖
  `01 00 00 01` (`protocol/commitments/state-commitment/src/types.rs:94-140`).
- **Roles** (`perseverance-identifiers/README.md:11-20`, `src/lib.rs:96-160`,
  `src/transaction.rs:73-114`):
  1. Sierra source ID (blob of exact Sierra JSON bytes)
  2. Compiled ID (blob of exact CASM bytes)
  3. Contract address: deployer ‖ source ID ‖ salt ‖ constructor words; low 250 bits
  4. Storage base slot: member-name blob ‖ key words; low 250 bits
  5. Invoke digest: envelope ‖ account-deployment words ‖ calldata words
  6. Declare digest: envelope ‖ account-deployment words ‖ source ID ‖ compiled ID
  7. Deploy-account digest: envelope ‖ source ID ‖ salt ‖ constructor words
  8. VM class handle (source ID); low 250 bits
  9. VM compiled-class handle (compiled ID); low 250 bits
  10. Class-index trie key (the role-8 handle as 32 bytes)
- **VM call targets and witness owners:** the inherited Patricia-key range extends to 251 bits.
  The preallocated STRK address begins with byte `04` in the devnet preset. The PVID sender
  codec remains limited to 250 bits.
- **Truncation:** `byte[0] &= 3` (`src/lib.rs:106-110`).
- **Envelope:** genesis ID (48 bytes, SHA3-384) ‖ sender ‖ nonce ‖ 3 × (u64 max amount ‖ u128 max
  price), in the order L1 gas, L1 data gas, L2 gas ‖ u64 tip ‖ paymaster words
  (`src/transaction.rs:79-87`).
- **Selectors** stay `sn_keccak` (`apps/wallet/perseverance/README.md:24`).
- **Vectors:**
  - `perseverance-identifiers/tests/vectors.json`
  - `protocol/cairo/pq-storage/src/identifier_vectors.cairo`
  - `protocol/commitments/vectors/perseverance/{blake2s,blake3}-p256-invoke.hex`
  - `blakenet-declare-vectors.json`, `falcon-native-vectors.json`, `outputs.json`
  - Generator: `apps/wallet/perseverance/tests/generate_vectors.py`.

## Transactions and signatures (Blakenet)

- **Kinds:** Invoke, Declare and DeployAccount only. Paymaster and account deployment must be empty.
  The account requires `tx.version == 3` (`protocol/cairo/pq-account/src/lib.cairo:61`).
- **Records:**
  - Signed record: frame ‖ blob(signature).
  - Declare record: `"PVDC"` ‖ u16 1 ‖ u32 length ‖ signed role-6 frame ‖ u32 Sierra length ‖ Sierra.
  - Block bundle: `"PVBL"` ‖ …
  - Sources: `apps/wallet/perseverance/sdk.py:121-162`.
- **Signature tag:** `"PVS1"` ‖ u16 scheme.
  - **1, P-256** (`p256_wallet.py:11-47`): deterministic, prehashed, r ‖ s, low s. The VM span is
    7 felts. The constructor is `[x_lo, x_hi, y_lo, y_hi]`.
  - **2, Falcon-512** (`falcon_wallet.py:11-77`, `protocol/cairo/pq-falcon-account/README.md:9-20`):
    - 60 felts: 29 s1 words, 2 salt words and 29 hint words.
    - Hash-to-point is BLAKE2s(salt ‖ digest LE ‖ u32 LE counter); norm bound 34,034,726.
    - Public key: 29 base-q packed felts.
  - **3, SLH-DSA-SHA2-128s** (`slh_wallet.py:8-43`, `protocol/cairo/pq-slh-account/README.md`):
    - Pure, empty context; 7,856 raw signature bytes; 491 u128 limbs in the V1 account verifier.
    - Both strict PVID suites use the same SHA2-128s verifier. Scheme 3 needs the `slh-genesis`
      feature. The upstream diagnostic transfers used a 3-billion gas cap. The stock 100-million
      gas cap rejected validation.
    - Jezero also implements [PQC Suite B SLH-DSA-BLAKE3](../vectors/slh-dsa/blake3/SOURCE.md)
      for local use. The strict protocol has no account scheme for this variant.

## Strict admission

- **Forbidden operations:** libfuncs `pedersen` and `hades_permutation`; builtins `pedersen` and
  `poseidon`; Sierra V1 classes only
  (`domains/execution/pq-blockifier/src/native_classes/strict.rs:30-53`).
- **Rejected syscalls:** `get_block_hash_syscall` and `meta_tx_v0_syscall`.
- **Compiler and Sierra version:** cairo-lang 2.19.5 accepts Sierra ≤ 1.9.4, so use Scarb 2.19.0.
- **Compiled ID** = hash of the node compiler's exact CASM serialisation (`native_classes.rs:80-89`).
- **Limits:** candidate max_txs 16, payload 8 MiB, class 4 MiB, bytecode 1,048,576
  (`docs/operator/native-init.md:47`). Strict declaration budgets apply; see the blakenet-oz-erc20
  README on branch `research/758-blake-migration`.
- **Deploy:** `PVID_UDC`; a direct deploy is prefixed `'PVID_DEPLOY_V1'`; an upgrade is prefixed
  `'PVID_REPLACE_V1'`.
- **Fees:** STRK at `native_fee_token_address` (`configs/node/presets/devnet.yaml:11`).

## RPC and devnets

- **Perseverance dev node:** `starknet_*` 0.9.0 and 0.10.2 at `/rpc/v0_9` and `/rpc/v0_10`, plus
  `devnet_*` on loopback (`apps/node/perseverance/src/validator/rpc.rs:26-28`).
- **starknet-node:** 0.7.1, 0.8.1, 0.9.0, 0.10.0 and 0.10.2 on 9944, admin on 9943
  (`apps/node/starknet/README.md`).
- **Blakenet wallet RPC:** `perseverance_getHead`, `submitTransaction`, `enqueueTransaction`,
  `getTransactionStatus`, `getReceipt`, `getBlockData`, `getCertificate`, `getReplayData`,
  `getClassData` and `getStateProof` (`apps/node/perseverance/NATIVE_EXECUTION.md:76-99`).
- **`pv devnet up`:**
  - Flags: `--json`, `--account-scheme ecdsa=2,falcon-512-shake=3,slh-dsa=1`, `--pq-only`, `--seed`,
    `--base-port`, `--startup-timeout` (default 180 s).
  - Chain ID `MADARA_DEVNET`. Keys under `<run>/config/net/accounts/`; manifest at
    `config/net/network.json`.
  - Ready in about 2–9 s with one validator.
  - Sources: `docs/operator/devnet.md`, `dev-profile.md`, `dev-pq-accounts.md`.
- **Starknet-compatible PQ account classes:** OZ AccountUpgradeable 0.13.0; cairo-pq-verifiers
  `bece5c0` (Falcon/EcdsaStark); SlhDsaPlainAccount `77781f4` (`docs/operator/dev-pq-accounts.md:24-33`).

## Network dependencies

- `pv native-init --suite` provisions strict genesis, after which the validator starts
  through `native-execution`. Admission and execution require the release-pinned
  OxCairo runtime. `getHead` and the genesis storage witness were exercised on
  fresh validators without the runtime.
- The strict wallet RPC has no direct equivalent of `starknet_call`, fee estimation,
  or event-filter queries in the inspected revision. Published events are available in
  receipts. Storage values and account nonces are present in storage witnesses.
- Direct nonce RPC is absent. An account owner nonce is available in the
  authenticated contract leaf of a PSTC storage proof. This SDK exercises the
  lookup on both suites at genesis.
- Falcon DeployAccount admission on strict Blakenet.
- Whether starknet-node's devnet still accepts V1 and V2 transactions.

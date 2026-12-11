# Jezero specification

Status **draft 2, 2026-12-10**. The initial Zig implementation covers strict Blakenet.
The [README](README.md) records current coverage. Every "must" remains a release
acceptance condition and open choices govern the work that depends on them.

## 1. What this is

Jezero is a client SDK for Starknet-family networks with a **Zig core**. It does for
Starknet what [Voltaire](https://voltaire.tevm.sh/introduction) does for Ethereum and what
[Kundera](https://github.com/enitrat/kundera) started in TypeScript. It provides:

- fast, standalone, well-scoped cryptography packages;
- typed primitives;
- identifier derivation, transaction building and signing, and RPC transport;
- a C ABI;
- bindings that expose all of it as small public APIs.

Its defining feature is that **the network is configuration**. The same program talks to Starknet,
to the Starknet-compatible Perseverance devnet with post-quantum accounts, or to a strict
Blakenet, by choosing a **profile**. Every value derived under a profile carries that profile in its
type, so a Blakenet address can never be sent to Starknet by mistake.

The final hash for Blakenet is not agreed. The SDK is therefore **hash-neutral**: the hash suite is
a parameter, and a new suite is a registered module, not a fork.

The TypeScript product targets import-level compatibility with Starknet.js. Applications use
its `RpcProvider`, `Account`, `Contract` and ABI shapes, and select strict Blakenet with an explicit
provider configuration. The `jezero` package root delegates standard Starknet behavior to the
pinned Starknet.js release. The strict path adapts Jezero's transport, nonce proofs, signing and
full-width identifiers. Use `jezero/blakenet` for direct access to the lower-level Blakenet API.
Shared application workflows use the same ABI, calls, and result types after provider selection.
Calldata serialization depends on Cairo ABI types and argument values. Identical inputs produce
identical calldata across backends. Run the same application assertions on each configured backend.
Keep protocol assertions such as proof authentication and signature framing in backend-specific
tests. A missing common workflow remains a compatibility gap.

### Non-goals

- Not a node, sequencer, prover or devnet. It talks to them.
- Not a Cairo compiler. Declaring classes uses artifacts compiled by Scarb (§9).
- Not a wallet UI. It provides the signer interfaces a wallet would use.
- No Rust in the core. Rust and Python implementations elsewhere are test oracles only (§8.2).

## 2. The three network families

These are the facts the profiles encode. They come from the Perseverance monorepo at `5343a76c2`,
where cited in `docs/blakenet-facts.md`.

| | **Starknet** (mainnet, Sepolia, starknet-devnet) | **Perseverance devnet** (`pv devnet up`, `starknet-node --devnet`) | **Strict Blakenet** (`perseverance-node-blake2s` / `-blake3`) |
|---|---|---|---|
| Contract address | Pedersen chain (prefix, deployer, salt, class hash, H(calldata)) | same as Starknet | PVID role 3, low 250 bits |
| Storage slot | `sn_keccak(name)`, then a Pedersen key chain mod 2^251−256 | same as Starknet | PVID role 4 (member name, key words), low 250 bits; old layout only for unported classes |
| Class hash | Poseidon (Sierra class hash) | same as Starknet | role 1 source ID (Sierra bytes), role 8 VM handle |
| Compiled class hash | Poseidon (V1); BLAKE2s (V2) since 0.14 | V2, BLAKE2s | role 2 compiled ID over the node compiler's exact CASM bytes, role 9 handle |
| Selectors | `sn_keccak` | same | same: unchanged |
| Transaction hash | SNIP-8 V3, Poseidon | SNIP-8 V3 | PVID roles 5 (invoke), 6 (declare), 7 (deploy account), in a framed envelope |
| Replay domain | chain ID felt | `MADARA_DEVNET` | 48-byte SHA3-384 genesis ID inside every frame; no chain ID |
| Signatures | Stark-curve ECDSA (RFC 6979) | Stark ECDSA, Falcon-512 (SHAKE), SLH-DSA (relayed via Poseidon envelope) | `PVS1` tag + scheme: 1 P-256 ECDSA (low s), 2 Falcon-512 (BLAKE2s hash-to-point, hint format), 3 SLH-DSA-SHA2-128s (experimental) |
| Trie commitments | Pedersen (storage, contracts), Poseidon (classes, global) | same | suite hash |
| Wire format | JSON-RPC `starknet_*` 0.7.1 to 0.10.2 | `starknet_*` 0.9.0, 0.10.2, plus `devnet_*` (loopback) | `perseverance_*` wallet RPC carrying binary records (`PVID`, `PVS1`, `PVDC`) |
| Fees | STRK (Fri) or ETH, V3 resource bounds | STRK | STRK token, balance slot is role 4 `ERC20_balances[owner]`; bounds signed L1, L1 data, L2 |
| Deploy | UDC | UDC `0x02ceed…2125` | `PVID_UDC`; direct deploy prefixed `'PVID_DEPLOY_V1'`; upgrades prefixed `'PVID_REPLACE_V1'` |
| Class admission | any valid Sierra | any valid Sierra | strict: no `pedersen` / `hades_permutation` libfuncs, no Pedersen/Poseidon builtins; Sierra ≤ 1.9.4 (Scarb 2.19.0); size and call limits |

The strict BLAKE suites retain Cairo's `felt252` field for VM arithmetic, calldata, return values,
storage cells and account nonces. Changing the commitment and identifier hashing does not change
that field. PVID source IDs, compiled IDs, transaction IDs and state roots keep 256 bits. A
contract ABI that receives a full digest must use its declared multi-felt encoding, such as Cairo
`u256` in low-limb then high-limb order, or the specific ordering of a native protocol envelope.
Roles 3, 4, 8 and 9 explicitly derive 250-bit addresses, slots or VM handles. The call target
and proof owner types also support the inherited 251-bit Patricia-key range. Selectors remain
`sn_keccak`.

## 3. Profiles: the main configuration switch

### 3.1 What a profile is

A profile is a value made of independent **rule sets**. Each rule set is chosen separately, so new
networks are compositions, not new code paths.

| Rule set | Choices today | Decides |
|---|---|---|
| `identifiers` | `starknet`, `pvid` | addresses, slots, class IDs, compiled IDs, VM handles |
| `suite` (for `pvid`) | `blake2s`, `blake3`; registry open | the PVID hash and the 14-byte PSTC descriptor (algorithm 2 or 1) |
| `tx_hash` | `snip8_v3`, `pvid_frame` | transaction digests and their framing |
| `replay` | `chain_id(felt)`, `genesis_id([48]u8)` | the replay domain inside every digest |
| `signers` | a set of `stark_ecdsa`, `p256`, `falcon512_shake`, `falcon512_blake2s_hint`, `slh_dsa(params)`, `xmss(params)` | which account schemes the network accepts and how signatures are encoded into felts |
| `transport` | `starknet_rpc(versions)`, `perseverance_wallet_rpc`, plus optional `devnet_rpc` | the client the SDK opens |
| `admission` | `open`, `strict_blakenet(limits)` | the pre-flight checks run on classes before declaring |
| `deploy` | `udc(address)`, `pvid_udc` | how contracts are deployed and upgraded |
| `fees` | `fee_token(address, unit)` | the token and the resource-bound order that is signed |

### 3.2 Built-in profiles

| Name | Composition |
|---|---|
| `starknet_mainnet`, `starknet_sepolia` | starknet identifiers, `snip8_v3`, chain ID, Stark ECDSA, `starknet_rpc(0.8, 0.9, 0.10)` |
| `starknet_devnet` | as Sepolia, chain ID `SN_SEPOLIA` or as configured, plus `devnet_rpc` |
| `perseverance_devnet` | starknet identifiers, `snip8_v3`, `MADARA_DEVNET`, signers {Stark ECDSA, Falcon-512 SHAKE, SLH-DSA relayed}, `starknet_rpc(0.9, 0.10.2)` + `devnet_rpc`, compiled class hash V2 |
| `blakenet(.blake2s, genesis_id)`, `blakenet(.blake3, genesis_id)` | `pvid` with that suite, `pvid_frame`, genesis ID, signers {P-256, Falcon-512 hint; SLH-DSA only with an explicit experimental flag}, wallet RPC, strict admission, `pvid_udc` |

### 3.3 How it is used

Profiles exist at **compile time**, for zero-cost code with the profile in the type, and at
**run time**, for tools that switch networks while running. Both are the same data.

```zig
const sz = @import("jezero");

// Compile time: the profile is part of the type.
const Net = sz.Network(sz.profiles.blakenet(.blake3, genesis_id));
const owner: Net.Address = Net.addressOf(.{ .deployer = .zero, .source = token_source, .salt = salt, .constructor = &.{} });
const slot: Net.StorageSlot = Net.slot("ERC20_balances", &.{owner.felt()});
// Net.Address and sz.Network(sz.profiles.starknet_mainnet).Address are different types:
// passing one where the other is expected does not compile.

// Run time: one client, profile from a config file or flag.
var client = try sz.Client.open(allocator, try sz.Profile.load("networks/my-blakenet.zon"));
```

Profile files are ZON, Zig's object notation, validated against the rule-set schema. JSON is
accepted by the bindings. A profile file may name a built-in and override single fields, such as an
RPC URL, a genesis ID or a fee token. It may not mix incompatible rule sets: `pvid` identifiers with
`snip8_v3` hashing is a load error.

In the TypeScript binding the same thing is a branded type, so `Address<'blakenet-blake3'>` is not
assignable to `Address<'starknet-mainnet'>`.

### 3.4 Profile rules

- **One profile per value.** Every derived value (address, slot, class ID, digest, signed record)
  carries its profile. Converting between profiles is an explicit, named operation. An example is
  the migration helper in §6.9, which returns both values and the evidence that links them.
- **No silent defaults.** A client opened without a profile is an error, never "mainnet".
- **Live check.** `Client.open` checks the profile against the node: the chain ID, or the PVID
  descriptor and genesis ID from `perseverance_getHead`. It refuses a mismatch.
- **Hash neutrality.** Adding a suite means one package implementing the hash, one registry entry
  (name, PSTC algorithm number) and vectors. No other package changes.

## 4. Repository organisation

```
jezero/
├── SPEC.md                 this document
├── AGENTS.md               rules for anyone (human or agent) changing the code
├── build.zig, build.zig.zon   the workspace build: every package, every feature flag
├── packages/
│   ├── crypto/             standalone cryptography; each package has no dependency outside
│   │   │                   crypto/ and the Zig standard library
│   │   ├── blake/          BLAKE2s-256, BLAKE2b, BLAKE3 (hash, keyed, XOF)
│   │   ├── keccak/         Keccak-f[1600], Keccak-256, sn_keccak, SHA3-256/384/512, SHAKE128/256
│   │   ├── sha2/           SHA-224/256/384/512 with CPU-selected backends
│   │   ├── field/          felt252 (Stark prime) and P-256 fields, Montgomery arithmetic
│   │   ├── starknet-hash/  Pedersen, Poseidon (Hades), Poseidon many/sponge
│   │   ├── stark-ecdsa/    Stark curve ECDSA, RFC 6979 nonces, public key recovery
│   │   ├── p256/           P-256 ECDSA (deterministic, low s, SEC1 keys)
│   │   ├── falcon/         Falcon-512/1024; hash-to-point variants (SHAKE256, BLAKE2s);
│   │   │                   encodings (standard compressed, Perseverance hint format)
│   │   ├── slh-dsa/        SLH-DSA (FIPS 205 and experimental BLAKE3), SPHINCS+ round 3, reduced variants (§5.3)
│   │   └── xmss/           XMSS and XMSS^MT (RFC 8391, NIST SP 800-208), with state handling (§5.4)
│   ├── core/
│   │   ├── primitives/     Felt, U256, ByteArray, ContractAddress, ClassHash and the rest,
│   │   │                   profile-branded; Cairo serde (calldata encoding)
│   │   ├── abi/            Sierra ABI parsing, selectors, events, typed call encoding
│   │   ├── identifiers/    the identifier rule sets: starknet (Pedersen/Poseidon derivations) and
│   │   │                   pvid (roles 1 to 10, PSTC descriptors, suite registry)
│   │   ├── transactions/   V3 invoke, declare, deploy account; SNIP-8 hashing; PVID frames,
│   │   │                   PVS1 signed records, PVDC declare records
│   │   ├── accounts/       the Signer interface, account classes per scheme, address derivation,
│   │   │                   signature-to-felt encodings
│   │   ├── profiles/       rule sets, built-in profiles, ZON loading and validation
│   │   └── admission/      strict Blakenet pre-flight: forbidden libfuncs and builtins, Sierra
│   │                       version, size and call limits
│   ├── transport/
│   │   ├── jsonrpc/        HTTP JSON-RPC, batching, retries, typed errors
│   │   ├── starknet-rpc/   starknet_* 0.8 to 0.10.2, devnet_*
│   │   └── wallet-rpc/     perseverance_* (getHead, submitTransaction, getReceipt, getStateProof, ...)
│   └── sdk/                the umbrella module: Network(profile), Client, Account, Contract
├── abi/                    the C ABI (include/starknet_zig.h) built from packages/sdk
├── bindings/
│   ├── ts/                 TypeScript: WASM and Node/Bun native; branded types; Effect layer later
│   └── ...                 more languages in the fastslhdsa manner, each building from source
├── contracts/              a Scarb workspace of Cairo test contracts (§9)
├── vectors/                every external test vector, each with its source and licence (§8.1)
├── devnets/                harness scripts and pinned versions for every devnet the tests use (§8.4)
├── bench/                  one harness, per-package benchmarks, results by machine (§7)
├── docs/                   design notes, blakenet-facts.md, per-package guides
└── scripts/
    ├── check               the gate for every commit (§10)
    └── deps-check          enforces the dependency direction below
```

### 4.1 Dependency direction

`crypto` ← `core` ← `transport` ← `sdk` ← `abi` ← `bindings`.

- A package depends only on packages to its left, or on siblings named in its manifest.
- Crypto packages depend on nothing outside `packages/crypto` and the Zig standard library.
- `scripts/deps-check` fails on any other edge.

### 4.2 Each package is a product

Every package directory has:
- `build.zig` and `build.zig.zon`, so it builds and can be fetched alone with
  `zig fetch --save git+…#subdir`-style paths, or as a split release;
- `README.md`, with its API, examples and platforms;
- `CONTRACT.md`, with the invariants it owns, its failure modes and what it promises across versions;
- `tests/`, `vectors/` (or references into the root `vectors/`) and a `bench/` entry.

### 4.3 Feature flags

Everything optional is a build option, so a consumer includes only what they use. Removing an
integration means turning off one flag, and `scripts/check` builds the minimal and full sets.

```
zig build -Dprofiles=starknet,blakenet          # which profile families are compiled in
          -Dsigners=stark_ecdsa,p256,falcon     # which signature packages are linked
          -Dslh-variants=fips205,sphincs_r3     # which SLH families
          -Dxmss=false
          -Dtransport=starknet_rpc,wallet_rpc
          -Dbackend=auto|portable|<named>       # CPU backends (§7)
```

## 5. Cryptography packages

### 5.1 Shared standards for every crypto package

- **Zero allocation.** Callers pass every buffer. Sizes are comptime constants. Large caches are
  caller-owned structs.
- **Standard library only.** No C in the library. Bindings may add glue.
- **Correctness first.**
  - Output is byte-identical to the governing standard, proven by official vectors (KATs, ACVP
    where NIST publishes them).
  - Every fast path is checked against the portable path in tests.
  - Every runtime CPU selection is itself tested, so there is never a silent fallback.
- **Hardened by default where faults matter** (signing). The fast unhardened path is an explicit
  opt-in under a name that says so. This is the fastslhdsa convention.
- **Constant time** for every secret-dependent operation. A `ct-check` test (dudect-style timing,
  plus Valgrind `--track-origins` secret marking on Linux) runs in `scripts/check` for the signing
  packages.
- **Style.**
  - TigerStyle: assertions on arguments, results and invariants.
  - Bounded loops with bounds from the standard's parameters.
  - Named constants; functions of about 70 lines or fewer.
- **One public API shape per family**, so the bindings are generated, not written by hand:
  - hashes: `init/update/final`, a one-shot, and `xof` where defined;
  - signatures: `keyGen/sign/verify`, deterministic and hedged where defined;
  - errors: typed errors only.

### 5.2 Hashes

| Package | Must provide | Must match |
|---|---|---|
| `blake` | BLAKE2s-256 (and the 8×u32 word interface Cairo uses), BLAKE2b, BLAKE3 (hash, keyed, derive-key, XOF), many-input batch APIs | RFC 7693 vectors, the official BLAKE3 test vectors, Perseverance PVID vectors |
| `keccak` | Keccak-256, `sn_keccak` (250-bit), SHA3-*, SHAKE128/256 incremental XOF | FIPS 202 / ACVP, Starknet selector vectors |
| `sha2` | SHA-2 family with backends from fastslhdsa (SHA-NI, AVX2, AVX-512, Armv8 SHA2/SHA512, portable) | FIPS 180-4 / ACVP |
| `starknet-hash` | Pedersen (precomputed tables), Poseidon/Hades (Starknet parameters), `poseidon_hash_many`, sponge | starknet-crypto and Cairo corelib vectors |

### 5.3 SLH-DSA and SPHINCS+, built on fastslhdsa

[fastslhdsa](https://github.com/gakonst/fastslhdsa) (Apache-2.0 or MIT, Zig, zero dependencies,
zero allocation, all 12 FIPS 205 sets, hardened signing, CPU-selected SHA backends, formal checks in
Lean) is the base of `packages/crypto/slh-dsa` and of the `sha2` and `keccak` backends.

- **How it is used.**
  - It is a pinned `build.zig.zon` dependency, by URL and content hash, wrapped by a thin
    adapter that maps it onto the family API (§5.1) and the feature flags.
  - Removing it means turning off `-Dsigners=slh_dsa`; nothing else depends on it directly.
  - Its licence notice is kept in `THIRD_PARTY_NOTICES.md`.
- **How it is improved.** Improvements are measured with its own harness (`bench/run`, interleaved
  rounds, machine named). They are offered upstream first. Opening issues or PRs on gakonst/fastslhdsa
  needs the owner's yes. If they are not taken, a fork pinned the same way carries them, and the
  adapter does not change.
  The opt-in BLAKE3 experiment instead applies three source edits to a build-cache copy of the
  pinned dependency. This keeps the standard adapter on the approved source pin by default and
  makes the experimental transcript auditable without maintaining another copy of the SLH engine.
- **Variants, as a registry.** Each variant is a named entry with its parameters, security level,
  signature and key sizes, signature limit (if any) and its own reference vectors. It cannot be
  enabled until those vectors pass.

  | Variant | Status |
  |---|---|
  | SLH-DSA FIPS 205: SHA2 and SHAKE, 128/192/256, s and f; pure and HashSLH-DSA | baseline, from fastslhdsa |
  | PQC Suite B SLH-DSA-BLAKE3, 128/192/256, s and f; pure | opt-in Zig signing and verification with independent vectors and hardened fault checks, pending cryptographic and network qualification |
  | SPHINCS+ round 3 (simple and robust) | compatibility with older keys |
  | Strict Perseverance `PVS1` scheme 3 (SLH-DSA-SHA2-128s, pure, empty context, 32-byte digest; V1 verifier uses 491 u128 limbs) | experimental on both strict suites with `slh-genesis`; current stock validation gas cap remains a gate |
  | Starknet-compatible Perseverance SLH-DSA-SHA2-128s cut relay | verified two-part Invoke and three-part outside execution |
  | SPHINCS+C (compressed), SPHINCS-α, limited-signature parameter sets ("smaller SPHINCS") | opt-in, research; **open**: which one Blakenet should adopt |

  The [PQC Suite B vectors](vectors/slh-dsa/blake3/SOURCE.md) pin BLAKE3 as the internal XOF for
  `F`, `H`, `T_l`, `PRF`, `PRF_msg` and `H_msg`. The parameter labels refer to the inherited SLH-DSA
  sets. FIPS 205 approval applies to the SHA2 and SHAKE constructions. BLAKE3 uses raw experimental
  keys and signatures and has no assigned Perseverance account scheme. The chain's PVID suite and
  the account signature algorithm are independent selections.

The [experimental SHRINCS Golf account](contracts/shrincs_golf/README.md) directly
implements the promoted stateless 2,758-byte verifier in Cairo. It retains the
byte-level signature format and binds account validation to the transaction
hash. The SHA-256 build and the opt-in `blake2s` build instantiate the same
abstract oracle over the complete 64-byte frame. The BLAKE2s-256 variant uses
its own keys and signatures. The build feature selects the signature oracle
independently of the transaction or storage profile. Both builds use frozen
reference vectors and the same contract ABI. The pinned contest proof covers
the abstract classical model. Strict Blakenet requires a native account scheme
and a matching replay path.

### 5.4 XMSS

`packages/crypto/xmss` provides XMSS and XMSS^MT (RFC 8391; the parameter sets approved in NIST
SP 800-208), over SHA-2 and SHAKE, sharing WOTS+ and hash-tree code with `slh-dsa` where the
constructions coincide.

XMSS is **stateful**: signing twice with the same one-time key breaks security. So:
- The signing API takes a caller-provided `State` and returns the next state. It never signs from
  an index it has not durably reserved.
- `xmss.Reservation` is the documented pattern: write state + N before using N indices, and lose
  them on a crash rather than reuse them.
- Every signature reports the remaining count. Exhaustion is a typed error, not a wrap.
- Verification is stateless and has no restrictions.
- Which Starknet-family network accepts XMSS accounts is **open**. Until one does, the package
  ships with vectors, a Cairo verifier test contract (§9) and no built-in profile enabling it.

### 5.5 Other signatures

| Package | Must provide |
|---|---|
| `stark-ecdsa` | sign (RFC 6979 nonce), verify, public key from private key, recovery; matches starknet-crypto |
| `p256` | deterministic ECDSA over a 32-byte prehash, low-s normalisation, SEC1 uncompressed keys, the PVS1 scheme-1 encoding and the 7-felt VM span (`'PVID_P256_V1'`, digest hi, digest lo, r, s); constructor limbs `[x_lo, x_hi, y_lo, y_hi]` |
| `p384` | standalone NIST P-384 ECDSA with SHA-384, hedged signing by default, SEC1 keys and IEEE P1363 signatures. Its 192-bit classical security level is specified by [NIST SP 800-186](https://csrc.nist.gov/pubs/sp/800/186/final). Account activation requires a deployed verifier and a protocol-defined encoding. |
| `falcon` | Falcon-512 (and 1024) sign and verify; hash-to-point over SHAKE256 (Starknet PQ accounts) and BLAKE2s(salt ‖ digest LE ‖ u32 LE counter) (Blakenet); the Perseverance hint format: 60 felts of 29 packed s1 words, 2 salt words and 29 hint words, norm bound 34,034,726; public key as 29 base-q packed felts |

## 6. Core and SDK capabilities

1. **Primitives.** Felt and every Starknet scalar, validated on construction, profile-branded
   where profile-dependent; Cairo serde for calldata, including `ByteArray`, `u256`, spans, enums
   and options.
2. **ABI.** Parse Sierra ABIs; typed calls and event decoding; `sn_keccak` selectors, the same on
   every profile.
3. **Identifiers.** For `starknet`: the address chain, storage keys (`sn_keccak` base, Pedersen
   chain, ByteArray Poseidon chunks), class hash and compiled class hash V1/V2. For `pvid`: roles 1
   to 10 exactly as the Perseverance vectors define them:
   - preimage `"PVID"` ‖ u16 1 ‖ PSTC descriptor ‖ role ‖ body, hashed once;
   - fixed-width big-endian integers; blobs and word lists u64-length-prefixed;
   - low-250-bit truncation (`byte[0] &= 3`) for roles 3, 4, 8 and 9.
4. **Transactions.**
   - V3 invoke, declare and deploy account; multicall calldata.
   - SNIP-8 hashing.
   - PVID envelopes: genesis ID ‖ sender ‖ nonce ‖ three resource bounds ‖ tip ‖ paymaster.
   - Signed records (`PVS1`), declare records (`PVDC`).
   - Reject anything the profile forbids before signing: paymaster and account deployment
     data on Blakenet.
   - PVID-derived addresses and transaction senders are limited to 250 bits. Account call
     targets and contract witness owners use the VM's 251-bit Patricia-key range, which
     includes the preallocated STRK address. Conversion from a derived address is explicit.
5. **Accounts.** A `Signer` interface (in-memory key, external signer callback, hardware later). The
   account class per scheme and profile; address derivation; signature encoding per scheme.
6. **Contracts.** Declare from Scarb artifacts in the canonical form; deploy via UDC or
   `PVID_UDC`; invoke; call; upgrades with `'PVID_REPLACE_V1'` on Blakenet.
7. **Admission pre-flight.** Under `strict_blakenet`, refuse locally, with the reason, a class the
   node would refuse: forbidden libfuncs and builtins, Sierra version, size, words and call limits.
   The compiled ID must match the node compiler's exact CASM bytes. The SDK either takes the
   node's exported CASM as input or reproduces it, and it never guesses.
8. **Transport.**
   - Typed JSON-RPC clients for `starknet_*` (versions per profile) and `devnet_*`.
   - The Perseverance wallet RPC (`perseverance_getHead`, `submitTransaction`,
     `getTransactionStatus`, `getReceipt`, `getStateProof`, ...).
   - Receipts and status polling with bounded waits.
9. **Migration helpers.** Given a Starknet storage layout and a slot-preimage map (the Perseverance
   slot-map format, hash-neutral), produce the Blakenet slot for every Starknet slot, and the
   reverse. Each pair comes with its derivation, so it can be re-checked under a new suite.

## 7. Performance

- **Benchmark entry points.** [bench/README.md](bench/README.md) maps the
  `bench/run` suites and the focused signature and Cairo runners to their
  receipts. Paired wall-time results use interleaved rounds with median and
  minimum per call. Record CPU, compiler flags, parameters and raw samples.
  Report Cairo resource estimates and node validation gas independently.
- **Baselines first.** Before any optimisation, each package records its speed against the best
  reference implementation:
  - BLAKE3 against the official C and Rust;
  - BLAKE2s against libb2 and RustCrypto;
  - Keccak/SHA-3 against XKCP;
  - Pedersen/Poseidon against starknet-crypto (Rust);
  - SLH-DSA against fastslhdsa itself;
  - Falcon against the reference and PQClean;
  - XMSS against the RFC 8391 reference.

  Targets are set from those numbers. The aim is **at least parity with the fastest reference
  on the same machine**, for single calls and batches.
- **Backends.** SIMD and hardware backends are chosen at comptime or by a tested runtime CPU check.
  Every backend is cross-checked against the portable path on every commit.
- **Performance commits** carry before/after numbers, interleaved, with the machine named.
  `scripts/check --bench` fails when the median paired Jezero-to-reference ratio
  worsens by more than 3% against a matching host, toolchain and workload. Each
  receipt retains the absolute timings. The reference helps account for shared
  timing drift between runs on the same machine.

## 8. Testing

### 8.1 Vectors

`vectors/` holds every external vector, each set with a `SOURCE.md`: its origin URL or repository
and commit, its licence, and the command that regenerates it.

| Vector set | Source |
|---|---|
| Hashes and signatures | NIST ACVP and KATs (SHA-2, SHA-3/SHAKE, SLH-DSA, XMSS); RFC 7693; the BLAKE3 test vectors |
| Starknet | starknet-crypto and Cairo corelib |
| Perseverance | `protocol/commitments/perseverance-identifiers/tests/vectors.json` (10 roles × 2 suites, `signed_invoke`, `replace`); `protocol/commitments/vectors/perseverance/*` (P-256 invokes, declare, Falcon); `tests/support/dev-signers/tests/vectors/**`; the Cairo `identifier_vectors.cairo` |

Vectors are copied with provenance, never fetched at test time.

### 8.2 Differential tests

Run against independent implementations, as oracles only:
- starknet-crypto (Rust) for Pedersen, Poseidon and Stark ECDSA;
- the Perseverance Python SDK (`apps/wallet/perseverance/sdk.py` and the wallets) for PVID frames
  and records;
- `perseverance-identifiers` (Rust) for the roles.

The normal gate consumes frozen vectors. The explicit `scripts/check --oracles` gate regenerates
the pinned Starknet Rust fixture and compares the Perseverance Cairo counter artifacts with the
configured CASM exporter. Missing tools fail that requested scope.

### 8.3 Property and fuzz tests

Every encoder has a decoder, and round trips are fuzzed. Every parser is fuzzed: ABI, Sierra, RPC
responses, binary records. Corpus seeds are committed.

### 8.4 Live devnets

Each devnet is started by `devnets/<name>/up` into a fresh temporary directory, used by the
integration tests, and stopped by stopping **only the processes it started**, then removing its
directory. Versions and binaries are pinned in `devnets/<name>/PIN`. A missing binary skips that
devnet with the reason; CI requires all of them.

| Devnet | How | Profiles tested |
|---|---|---|
| **Perseverance devnet** | `pv devnet up --json --account-scheme ecdsa=2,falcon-512-shake=3,slh-dsa=1` from the pinned release (v0.1.0 bundle via `install.sh`, or `--node-bin` for a local build); keys from `<run>/config/net/accounts/*`, manifest `config/net/network.json` | `perseverance_devnet`: Stark ECDSA, Falcon and SLH accounts, declare (compiled class hash V2), UDC deploy, invoke, `devnet_*` |
| **starknet-node devnet** | `starknet-node --devnet --no-l1-sync --devnet-contracts 16` (RPC 0.7.1 to 0.10.2 on 9944) | `starknet_devnet` against Perseverance's Starknet-compatible node |
| **starknet-devnet** (Software Mansion, v0.12.0 pinned) | its release binary | `starknet_devnet` against the reference third-party devnet, so we never test only against ourselves |
| **Blakenet (BLAKE2s and BLAKE3)** | `pv native-init --suite blake2s\|blake3 …`, then `native-execution … validator --wallet-rpc 127.0.0.1:<port> --fresh-start-height 1` | `blakenet(.blake2s, genesis_id)`, `blakenet(.blake3, genesis_id)`: P-256 and Falcon accounts, declare under strict admission, `PVID_UDC` deploy, invoke, upgrade, receipts, state proofs |

Known gaps from the Perseverance side, each tracked as an upstream request rather than worked
around:
- **No turnkey Blakenet devnet.** `pv devnet up` cannot choose a suite. The harness drives
  `native-init` plus the validator directly.
- **`pv devnet down` / `reset` are not yet recommended.** Their stop/remove fixes are under review.
  The harness stops its own processes itself.
- **No direct nonce RPC on Blakenet.** The client reads the nonce from an authenticated
  contract leaf in a PSTC storage witness. Supply a trusted state root when verifying it.

### 8.5 Conformance matrix

`docs/conformance.md` is generated by `scripts/check`. It has one row per operation (derive
address, derive slot, sign, declare, deploy, invoke, call, upgrade, read events) and one column
per profile and devnet. Each cell is pass, fail or not-applicable, with the test name. A release
needs every applicable cell passing.

## 9. Cairo test contracts

`contracts/` is a Scarb workspace.
- **Pinned Scarb 2.19.0**, Sierra 1.9.0. Blakenet accepts Sierra ≤ 1.9.4; Scarb 2.22 emits 1.10.0
  and is refused.
- **Two features per contract** where the storage layout differs: `starknet` (the ordinary `Map`
  layout) and `blakenet` (native slots via `pq_storage::slot` / `native_map!`, with `blake2s` and
  `blake3`).
- **Artifacts committed in the canonical form** (`jq -c 'del(.sierra_program_debug_info) | .abi |= tojson'`,
  trailing newline included) with their SHA-256. `scripts/check` rebuilds them and fails on any
  difference.

| Contract | Purpose |
|---|---|
| `counter`, `storage_maps` (single, nested, `ByteArray` keys) | slot derivation on every profile, read back through `getStorageAt` or state proofs |
| `erc20` (OpenZeppelin v3.0.0, and its Blakenet port) | the end-to-end token flow; the port's slot constants against the SDK's derivations |
| `accounts`: Stark ECDSA, P-256, Falcon-512 (SHAKE and BLAKE2s hint), SLH-DSA, XMSS (verifier only until a network accepts it) | every signer, end to end, on the profiles that accept it |
| `events` | event encoding and decoding |
| `factory` (UDC and `PVID_UDC`, empty constructor, fee-token-only effects) | deploy paths, including the strict factory rule |
| `upgradeable` | class replacement, `'PVID_REPLACE_V1'` |
| `admission_probes` (Pedersen, Poseidon, oversized, too many words) | the strict pre-flight refuses exactly what the node refuses: each probe is declared on a live Blakenet and the two answers must agree |

## 10. Engineering rules

- **`scripts/check` is the gate for every commit.** It checks Zig formatting and syntax,
  package dependencies, the generated conformance matrix, Cairo contracts and fixtures,
  Zig tests in Debug, ReleaseSafe and ReleaseFast with the optional signature packages,
  and the C, WASM and TypeScript bindings.
- **Explicit scopes.** `--cross` adds x86_64, aarch64 and WASI compilation.
  `--bench` adds the matched-host benchmark gate, `--oracles` adds fixture regeneration,
  and `--live` adds strict Blakenet transaction workflows.
- **Staged source.** The optional pre-commit hook runs `scripts/check-source --staged`
  against a temporary export of the Git index. See the [contributor guide](CONTRIBUTING.md)
  for the mapped Engineering Practices controls and remaining qualification work.
- **Each package's `CONTRACT.md`** names its invariants, the failures it reports and its
  compatibility promise. A change to a public API changes the contract in the same commit.
- **Thin slices.** Every change is a vertical slice with a test that fails first.
- **Commits.** `type(scope): summary`, then why, the commands run, and measurements for
  performance.
- **Zig is pinned** in `build.zig.zon` (`minimum_zig_version`) and in `.zigversion`.
- **Releases.** Each package is versioned and released on its own (`<package>-v<semver>` tags);
  the SDK release pins package versions.
- **Public by default?** Open. Until decided, no internal links, host names or security findings
  in the repository.

## 11. Milestones

| | Delivers | Done when |
|---|---|---|
| M0 | Workspace, `scripts/check`, `deps-check`, one empty package per layer, CI on our own runners | `scripts/check` passes on Linux and macOS |
| M1 | `blake`, `keccak`, `sha2` | official vectors pass; benchmark baselines recorded |
| M2 | `field`, `starknet-hash`, `primitives`, `identifiers.starknet` | starknet-crypto differential tests pass; slot and address vectors pass |
| M3 | `identifiers.pvid`, `profiles` (all built-ins), compile-time branding | all Perseverance PVID vectors pass on both suites; the cross-profile misuse test fails to compile |
| M4 | `stark-ecdsa`, `p256`, `transactions`, `accounts` | SNIP-8 and PVID digests match the vectors; a signed P-256 invoke matches `blake2s-p256-invoke.hex` byte for byte |
| M5 | `jsonrpc`, `starknet-rpc`, `wallet-rpc`, `sdk`; `devnets/*`; `contracts/` | counter, storage maps and ERC20 run end to end on all four devnets |
| M6 | `falcon`, `slh-dsa` (fastslhdsa adapter), `xmss` | KATs pass; Falcon and SLH accounts transact on the Perseverance devnet; Falcon on Blakenet |
| M7 | C ABI and TypeScript bindings (WASM and native), branded types | the TS test suite runs the M5 flows through the binding |
| M8 | Performance pass across packages | every tracked benchmark at or above its reference, or the gap explained |
| M9 | Migration helpers on the slot-map format | a Starknet ERC20's state re-derived under both suites and checked on a live Blakenet |

### Initial implementation boundary

The [conformance matrix](docs/conformance.md) records which flows run on stock
devnets and which require temporary strict validators. Stock strict writes
need the audit executable pinned by the release. The scratch validators
use the matching source and program images with the rebuilt executable pin.

The [Cairo signature benchmark adapter](bench/signature-benchmarks/README.md)
replays pinned upstream account validation samples and exposes their exact
class identities, counters and scheme metadata. Replay measurements retain
their archived transaction and toolchain context.

The TypeScript package root `jezero` uses Starknet.js 10.8.0 for
ordinary Starknet and supports configured strict Blakenet reads, ABI population,
Invoke and receipt polling. The same application-level ERC-20 test checks transfer,
balance, nonce and receipt on each configured backend. For the pinned native
fee-token class, strict ERC-20 balance calls verify the owner class and both
storage limbs against one checkpoint. General read-only execution, deployment
parity and dynamic maps remain open.
The lower-level `jezero/blakenet` binding targets strict Blakenet and the Zig SDK provides both
provider families. Falcon-512 signing comes from
an external signer and the client checks the returned signature. `-Dslh-dsa=true`
enables FIPS 205 workspace tests. `-Dslh-blake3=true` enables the experimental
BLAKE3 workspace tests and `scripts/check` runs both.
The initial XMSS package implements XMSS-SHA2_10_256 with durable index
reservation. `-Dxmss=true` enables its workspace tests. Local Falcon signing,
additional SLH and XMSS families, the full feature-flag matrix and reference
benchmarks remain release work.

The migration SDK reads independently recomputable named `slot-map/v2` rows
and takes the target contract layout and key translations from the caller.
The upstream ERC20 port exceeds the strict verifier's class size, factory and
call limits. M9 still requires the live migrated-state check.

## 12. Open questions

1. **Zig pin resolved.** The workspace uses Zig 0.17.1 to match the intended fastslhdsa integration.
2. **Which reduced SPHINCS variant** Blakenet accounts should use, if any (§5.3); and whether any
   network should accept XMSS accounts (§5.4).
3. **Hosting and visibility** of this repository (public or private, which organisation) and its
   licence (recommendation: Apache-2.0 OR MIT, matching fastslhdsa).
4. **Relationship to Kundera.** Recommendation: Kundera's TypeScript and Effect layers become the
   `bindings/ts` design, built over this core.
5. **Upstream requests to Perseverance:** a turnkey Blakenet devnet (`pv devnet up --suite`), a
   direct nonce read in the wallet RPC, and published vectors for every PVID role transaction type.
6. **CASM reproduction.** The SDK currently takes the node compiler's exported CASM. The local
   counter fixtures reproduce those bytes with the pinned `export_declared_casm` program.
   Embedding equivalent compilation remains open (§6.7).

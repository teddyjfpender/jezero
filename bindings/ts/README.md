# Jezero TypeScript SDK

Build the WebAssembly codec with `zig build wasm -Doptimize=ReleaseSafe`.
From the repository root run `npm ci --prefix bindings/ts --ignore-scripts`
and `npm run build --prefix bindings/ts`. The ESM package entry is
`bindings/ts/dist/index.js`.

```ts
import { Account, CairoAbi, Contract, Network, P256Signer, Provider, loadWasm, profile } from "jezero";

const codec = await loadWasm(wasmBytes);
const network = new Network(codec, profile("blake2s", trustedGenesis));
const provider = await Provider.open(network, walletRpcUrl, { authority: trustedAuthority });
const owner = network.address(accountHex);
const signer = new P256Signer(codec, network, secretBytes);
const account = new Account(provider, owner, signer);
const counter = new Contract(network.address(counterHex), new CairoAbi(codec, counterSierra));

try {
  const { checkpoint } = await provider.getCertifiedHead({ native: nativeGenesis, consensus: consensusGenesis });
  const submission = await counter.invoke(account, "write_read", { value: 17n, revert_after: 0n }, { checkpoint, bounds });
  const included = await provider.waitForTransaction(submission.id);
  console.log(included.receipt);
} finally {
  signer.destroy();
}
```

Use independently supplied genesis and authority pins. `getCertifiedHead`
verifies the block package with the pinned static Ed25519 authority using
`frames/genesis.bin` and `frames/consensus-genesis.bin`. It returns a checkpoint
for a decided block with a certificate. For offline verification use
`network.verifyCertificate`. Use an independently pinned genesis checkpoint
before the first decision. Resource bounds are explicit.
Checkpoint-backed account operations verify the sender nonce and pin the
submission to that head. If the parent changes, the operation throws
`HeadChangedError` before broadcasting. Supply a fresh authenticated checkpoint
to retry, or supply an explicit nonce when sequencing transactions yourself.
`deployAccount` takes an explicit nonce for the counterfactual sender.
`Provider` exposes head, status, receipts, classes, certificate bytes, and
verified storage or nonce reads. `Account` exposes execute, declare,
deploy, deploy-account and upgrade. `CairoAbi` encodes named or ordered
arguments directly from Sierra and decodes return words and typed events.
Use `Provider.getEvents` to scan a bounded historical range through receipts.

Use `provider.getClassAt(head, trustedCheckpoint, contractAddress)` to verify the
contract's Sierra and CASM against the same independently authenticated state
root. The result includes the native source and compiled IDs. Use
`provider.getVerifiedClass(head, trustedCheckpoint, sourceId)` when you already
have the source ID.

Before submitting a strict declared call, optionally check authenticated or
compiler-exact CASM with `network.checkExecutable(casm, "write_read")`.
It returns the selected offset, bytecode word count and syscall hint flag.
Rejected images throw `ExecutableAdmissionError` with the typed `reason`, such
as `CasmTextBound` or `UnsupportedHintOperand`. The check covers the image and
entrypoint. The validator still checks execution and the proof.

Use `new FalconExternalSigner(codec, network, publicKey, signDigest)` when a
remote signer controls the Falcon-512 key. Pass its standard 897-byte public key
or the 928-byte packed account key. Return a PVS1 scheme 2 envelope from
`signDigest(id)`. The SDK verifies the result against the full transaction digest
and key before `Account` submits it.

The same `Network`, `Provider` and `Account` types support the native C ABI.
Run `zig build abi`, then call `loadNative(path)` from the `jezero/bun`
or `jezero/node` entry. The Node native entry uses Node 26.1 or newer
with [`--experimental-ffi`](https://nodejs.org/download/release/v26.1.0/docs/api/ffi.html).
The WebAssembly entry uses standard WebAssembly and Fetch APIs.

`P384Signer` exposes standalone P-384 ECDSA with SHA-384 through each codec.
Call `sign(message)` to hash and sign bytes, or `signDigest(digest)` for an
existing 48-byte SHA-384 digest. `verifyP384` and `verifyP384Digest` accept SEC1
public keys and 96-byte signatures encoded as big-endian `r || s`. Call
`destroy()` when the key is no longer used. Deployed account schemes are listed
in the [profile specification](../../SPEC.md#32-built-in-profiles).

See [the conformance harness](../../devnets/blakenet/README.md) for live
coverage and the strict validator's supported dispatch policy.

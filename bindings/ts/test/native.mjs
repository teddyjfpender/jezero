import assert from "node:assert/strict";
import { ExecutableAdmissionError, FalconExternalSigner, Network, P256Signer, P384Signer, fromHex, loadWasm, profile, verifyP384Digest } from "../dist/index.js";
import { readFile } from "node:fs/promises";
const { loadNative } = await import(process.versions.bun ? "../native.mjs" : "../native-node.mjs");

const root = new URL("../../../", import.meta.url);
const ext = process.platform === "darwin" ? "dylib" : "so";
const native = loadNative(new URL(`zig-out/lib/libstarknet_zig.${ext}`, root).pathname);
const wasm = await loadWasm(await readFile(new URL("zig-out/bin/starknet_zig.wasm", root)));
const config = profile("blake3", `0x${"01".repeat(48)}`);
const a = new Network(native.codec, config);
const b = new Network(wasm, config);
try {
  const casm = await readFile(new URL("contracts/artifacts/counter-blake3.casm", root));
  assert.deepEqual(a.checkExecutable(casm, "write_read"), b.checkExecutable(casm, "write_read"));
  assert.throws(() => a.checkExecutable(casm, "absent"),
    error => error instanceof ExecutableAdmissionError && error.reason === "MissingEntrypoint");
  for (const suite of ["blake2s", "blake3"]) {
    const row = JSON.parse(await readFile(new URL(`vectors/perseverance/certificates/certificate-${suite}.json`, root), "utf8"));
    const network = new Network(native.codec, profile(suite, `0x${row.genesis}`));
    const checkpoint = network.verifyCertificate(`0x${row.authority}`,
      { native: fromHex(row.native_genesis), consensus: fromHex(row.consensus_genesis) },
      fromHex(row.package), fromHex(row.certificate));
    assert.equal(checkpoint.height, BigInt(row.height));
    assert.equal(checkpoint.decision, `0x${row.decision}`);
    assert.equal(checkpoint.root, `0x${row.root}`);
  }
  assert.equal(a.slot("ERC20_balances", [1n]).hex, b.slot("ERC20_balances", [1n]).hex);
  const secret = new Uint8Array(32);
  secret[31] = 1;
  const signer = new P256Signer(native.codec, a, secret);
  try {
    const bounds = { amount: 1n, price: 1n };
    const tx = { nonce: 0n, bounds: { l1Gas: bounds, l1DataGas: bounds, l2Gas: bounds } };
    const draft = a.prepareInvoke(a.address(0x1234n), [], tx);
    const signed = a.attachSignature(draft, signer.sign(draft.id));
    assert.equal(b.inspect(a.exportRecord(signed)).hex, draft.id.hex);
  } finally { signer.destroy(); }

  const fixture = JSON.parse(await readFile(new URL("vectors/perseverance/falcon-native.json", root), "utf8"));
  const row = fixture.vectors.find(vector => vector.suite === "blake3");
  const key = fromHex(fixture.public_key.map(word => word.slice(2).padStart(64, "0")).join(""));
  const signature = fromHex(`505653310002${row.signature}`);
  const falcon = new FalconExternalSigner(native.codec, a, key, () => signature);
  assert.deepEqual(await falcon.sign(a.transactionId(`0x${row.digest}`)), signature);

  const p384Secret = new Uint8Array(48);
  p384Secret[47] = 1;
  const p384 = new P384Signer(native.codec, p384Secret);
  try {
    const digest = new Uint8Array(48).fill(0x37);
    assert(verifyP384Digest(wasm, p384.publicKey(), digest, p384.signDigest(digest)));
  } finally {
    p384.destroy();
    p384Secret.fill(0);
  }
} finally { native.close(); }

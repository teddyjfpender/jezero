import assert from "node:assert/strict";
import { FalconExternalSigner, Network, P256Signer, fromHex, loadWasm, profile } from "../dist/index.js";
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
} finally { native.close(); }

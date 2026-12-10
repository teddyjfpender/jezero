import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { P384Signer, loadWasm, verifyP384, verifyP384Digest } from "../dist/index.js";

const wasm = await loadWasm(await readFile(new URL("../../../zig-out/bin/starknet_zig.wasm", import.meta.url)));
const algorithm = { name: "ECDSA", namedCurve: "P-384" };
const digestAlgorithm = { name: "ECDSA", hash: "SHA-384" };

test("P-384 signatures interoperate with Web Crypto in both directions", async () => {
  const message = new TextEncoder().encode("P-384 signing from the SDK");
  const secret = new Uint8Array(48);
  secret[47] = 1;
  const signer = new P384Signer(wasm, secret);
  try {
    const publicKey = signer.publicKey();
    const externalVerifier = await crypto.subtle.importKey("raw", publicKey, algorithm, false, ["verify"]);
    const signature = await signer.sign(message);
    assert.equal(signature.length, 96);
    assert(await crypto.subtle.verify(digestAlgorithm, externalVerifier, signature, message));

    const externalKey = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
    const externalPublic = new Uint8Array(await crypto.subtle.exportKey("raw", externalKey.publicKey));
    const externalSignature = new Uint8Array(await crypto.subtle.sign(digestAlgorithm, externalKey.privateKey, message));
    assert(await verifyP384(wasm, externalPublic, message, externalSignature));
    externalSignature[0] ^= 1;
    assert.equal(await verifyP384(wasm, externalPublic, message, externalSignature), false);

    const zeroDigest = new Uint8Array(48);
    const zeroSignature = signer.signDigest(zeroDigest);
    assert(verifyP384Digest(wasm, publicKey, zeroDigest, zeroSignature));
    assert.equal(verifyP384Digest(wasm, publicKey, zeroDigest, new Uint8Array(96)), false);
    assert.throws(() => signer.signDigest(new Uint8Array(32)), RangeError);
  } finally {
    signer.destroy();
    secret.fill(0);
  }
  assert.throws(() => signer.signDigest(new Uint8Array(48)), /destroyed/);
});

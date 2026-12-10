// Reproduce the strict declared-call image gate on a disposable local network.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Account, ExecutableAdmissionError, Network, P256Signer, Provider, RpcError, loadWasm, profile } from "../dist/index.js";

const files = new URL("../../../", import.meta.url);
const [suite, url, genesis, authority, sender, accountFile, sierraFile, casmFile, rejection, reason] = process.argv.slice(2);
const codec = await loadWasm(await readFile(new URL("zig-out/bin/starknet_zig.wasm", files)));
const net = new Network(codec, profile(suite, `0x${genesis}`));
const provider = await Provider.open(net, url, { authority: `0x${authority}`, requestTimeoutMs: 90_000 });
const secret = new Uint8Array(32);
secret[31] = 1;
const signer = new P256Signer(codec, net, secret);
try {
  const account = new Account(provider, net.address(sender), signer);
  assert.equal(net.deriveAddress(net.sourceId(await readFile(accountFile)), 0n, signer.constructorCalldata()).hex, account.address.hex);
  const options = nonce => ({ nonce, bounds: {
    l1Gas: { amount: 60_000n, price: 10_000n },
    l1DataGas: { amount: 60_000n, price: 60_000n },
    l2Gas: { amount: 100_000_000_000n, price: 10_000_000n },
  } });
  async function included(tx, height) {
    const status = await provider.waitForTransaction(tx.id);
    assert.equal(status.height, height);
    assert.equal(status.receipt.reverted, false, status.receipt.revertReason);
  }

  const [sierra, casm] = await Promise.all([readFile(sierraFile), readFile(casmFile)]);
  assert.throws(() => net.checkExecutable(casm, "set"),
    error => error instanceof ExecutableAdmissionError && error.reason === reason);
  const declaration = await account.declare(sierra, casm, options(0n));
  await included(declaration, 1n);
  const deployment = await account.deploy(declaration.source, 0n, [], options(1n), true);
  await included(deployment, 2n);
  const deployed = await provider.getHead();
  assert.equal(deployed.height, 2n);

  const pairs = [[23n, 17n], [47n, 93n]];
  const slots = pairs.map(([key]) => net.slot("KeyedMap.values", [key]));
  assert.notEqual(slots[0].hex, slots[1].hex);
  console.log(`${suite} declared ${declaration.source.hex}, deployed ${deployment.address.hex} at height 2`);
  for (const [key, value] of pairs) {
    await assert.rejects(
      account.execute([{ to: deployment.address, entrypoint: "set", calldata: [key, value] }], options(2n)),
      error => {
        assert(error instanceof RpcError);
        assert.equal(error.code, -32000);
        assert(error.message.endsWith(`strict execution-policy admission: unsupported native Invoke: ${rejection}`), error.message);
        console.log(`set key=${key} value=${value} RPC ${error.code} ${error.message}`);
        return true;
      },
    );
    const after = await provider.getHead();
    assert.deepEqual(after, deployed);
    assert.equal(await provider.getNonce(after, deployed, account.address), 2n);
    for (const slot of slots) {
      const proof = await provider.getStorageProof(after, deployment.address, [slot]);
      assert.equal(net.verifyOwnerClass(deployed, deployment.address, proof)?.hex, declaration.source.hex);
      assert.equal(net.verifyStorage(deployed, deployment.address, slot, proof).value, null);
      console.log(`authenticated role-4 slot ${slot.hex} absent`);
    }
  }
} finally {
  signer.destroy();
  secret.fill(0);
}

// The Python harness supplies a fresh, single-voter loopback chain and public test keys.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { Account, Network, P256Signer, Provider, loadWasm, profile } from "../dist/index.js";

const files = new URL("../../../", import.meta.url);
const [binding, suite, url, genesis, authority, fundedAddress, accountFile, proofFile, packageFile] = process.argv.slice(2);
const oneStrk = 10n ** 18n;
const funding = 3n * oneStrk;
const salt = 7n;
const recipient = 0x902n;
const bounds = {
  l1Gas: { amount: 60_000n, price: 10_000n },
  l1DataGas: { amount: 60_000n, price: 60_000n },
  l2Gas: { amount: 10_000_000_000n, price: 10_000_000n },
};

async function engine() {
  if (binding === "ts") {
    return { codec: await loadWasm(await readFile(new URL("zig-out/bin/starknet_zig.wasm", files))) };
  }
  const { loadNative } = await import(binding === "bun" ? "../native.mjs" : "../native-node.mjs");
  const ext = process.platform === "darwin" ? "dylib" : "so";
  return loadNative(new URL(`zig-out/lib/libstarknet_zig.${ext}`, files));
}

const runtime = await engine();
const secrets = [1, 2].map(last => {
  const secret = new Uint8Array(32);
  secret[31] = last;
  return secret;
});
let funderSigner, newSigner;
try {
  const { codec } = runtime;
  const net = new Network(codec, profile(suite, `0x${genesis}`));
  const provider = await Provider.open(net, url, { authority: `0x${authority}`, requestTimeoutMs: 90_000 });
  const token = net.address("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d");
  const source = net.sourceId(await readFile(accountFile));
  funderSigner = new P256Signer(codec, net, secrets[0]);
  newSigner = new P256Signer(codec, net, secrets[1]);
  const funder = new Account(provider, net.deriveAddress(source, 0n, funderSigner.constructorCalldata()), funderSigner);
  assert.equal(funder.address.hex, net.address(fundedAddress).hex);
  const constructor = newSigner.constructorCalldata();
  const account = new Account(provider, net.deriveAddress(source, salt, constructor), newSigner);

  async function expectAccount(head, address, nonce) {
    const slot = net.storageSlot(0n);
    const witness = await provider.getStorageProof(head, address, [slot]);
    assert.equal(net.verifyStorage(head, address, slot, witness).nonce, nonce);
    assert.equal(net.verifyOwnerClass(head, address, witness)?.hex ?? null, nonce === null ? null : source.hex);
  }

  async function expectBalance(head, beneficiary, amount) {
    const low = net.slot("ERC20_balances", [beneficiary]);
    const high = net.storageSlot(BigInt(low.hex) + 1n);
    const lowValue = await provider.getStorageAt(head, head, token, low);
    const highValue = await provider.getStorageAt(head, head, token, high);
    assert.equal(lowValue ?? 0n, amount & ((1n << 128n) - 1n));
    assert.equal(highValue ?? 0n, amount >> 128n);
  }

  function transfer(sender, beneficiary, amount, nonce) {
    return sender.execute([{ to: token, entrypoint: "transfer", calldata: [beneficiary, amount, 0n] }], { nonce, bounds });
  }

  async function confirmed(submission, kind, height) {
    const status = await provider.waitForTransaction(submission.id);
    assert.equal(status.height, height);
    assert.equal(status.receipt.kind, kind);
    assert.equal(status.receipt.reverted, false, status.receipt.revertReason);
    const receipt = await provider.getReceipt(status.height, status.index);
    assert.deepEqual(receipt?.raw, status.receipt.raw);
    const head = await provider.getHead();
    assert.equal(head.height, height);
    assert.equal(head.decision, status.decision);
    return { head, execution: receipt.raw.execution[kind] };
  }

  const genesisHead = await provider.getHead();
  assert.equal(genesisHead.height, 0n);
  await expectAccount(genesisHead, account.address, null);
  await expectBalance(genesisHead, account.address.hex, 0n);
  await expectBalance(genesisHead, recipient, 0n);

  const { head: funded } = await confirmed(await transfer(funder, account.address.hex, funding, 0n), "Invoke", 1n);
  await expectAccount(funded, account.address, null);
  await expectAccount(funded, funder.address, 1n);
  await expectBalance(funded, account.address.hex, funding);

  const deployment = await account.deployAccount(source, salt, constructor, { nonce: 0n, bounds });
  const { head: installed, execution: deploy } = await confirmed(deployment, "DeployAccount", 2n);
  assert.equal(net.address(deploy.contract_address).hex, account.address.hex);
  const afterDeploy = funding - BigInt(deploy.actual_fee.amount);
  await expectAccount(installed, account.address, 1n);
  await expectBalance(installed, account.address.hex, afterDeploy);

  const spend = await transfer(account, recipient, oneStrk, 1n);
  const { head: spent, execution: invoke } = await confirmed(spend, "Invoke", 3n);
  await expectAccount(spent, account.address, 2n);
  await expectBalance(spent, account.address.hex, afterDeploy - oneStrk - BigInt(invoke.actual_fee.amount));
  await expectBalance(spent, recipient, oneStrk);

  const slot = net.slot("ERC20_balances", [recipient]);
  await writeFile(proofFile, await provider.getStorageProof(spent, token, [slot]));
  await writeFile(packageFile, await provider.getBlockData(spent, "package"));
  console.log([spent.height, spent.decision.slice(2), token.hex.slice(2), slot.hex.slice(2)].join(" "));
} finally {
  newSigner?.destroy();
  funderSigner?.destroy();
  for (const secret of secrets) secret.fill(0);
  runtime.close?.();
}

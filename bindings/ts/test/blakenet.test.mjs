import { readFile } from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";
import { Account, CairoAbi, CodecError, Contract, FalconExternalSigner, Network, P256Signer, Provider, RpcError, fromHex, hex, loadWasm, profile } from "../dist/index.js";

const root = new URL("../../../", import.meta.url);
const wasm = await loadWasm(await readFile(new URL("zig-out/bin/starknet_zig.wasm", root)));
const source = new TextEncoder().encode('{ "fixture": "sierra" }');
const options = { nonce: 1n, bounds: {
  l1Gas: { amount: 3n, price: 5n }, l1DataGas: { amount: 7n, price: 9n }, l2Gas: { amount: 11n, price: 13n },
} };
const genesis = hex(Uint8Array.from({ length: 48 }, (_, i) => i));
const common = JSON.parse(await readFile(new URL("vectors/perseverance/identifiers.json", root), "utf8"));

test("Falcon callback accepts independent signature fixtures and rejects altered signatures and profiles", async () => {
  const fixture = JSON.parse(await readFile(new URL("vectors/perseverance/falcon-native.json", root), "utf8"));
  const publicKey = fromHex(fixture.public_key.map(word => word.slice(2).padStart(64, "0")).join(""));
  for (const row of fixture.vectors) {
    const network = new Network(wasm, profile(row.suite, genesis));
    const id = network.transactionId(hex(fromHex(row.digest, 32)));
    const signature = fromHex(`505653310002${row.signature}`);
    const signer = new FalconExternalSigner(wasm, network, publicKey, async target => {
      assert.equal(target.hex, id.hex);
      return signature;
    });
    assert.deepEqual(signer.constructorCalldata(), [29n, ...fixture.public_key.map(BigInt)]);
    assert.deepEqual(await signer.sign(id), signature);
    signature[signature.length - 1] ^= 1;
    await assert.rejects(signer.sign(id), CodecError);
    const differentGenesis = new Network(wasm, profile(row.suite, `0x${"77".repeat(48)}`));
    await assert.rejects(signer.sign(differentGenesis.transactionId(id.hex)), /profile/);
  }
});

test("class proofs authenticate exact artifacts on both suites", async () => {
  for (const suite of ["blake2s", "blake3"]) {
    const fixture = JSON.parse(await readFile(new URL(`vectors/perseverance/classes/class-${suite}.json`, root), "utf8"));
    const [sierra, casm] = await Promise.all(["json", "casm"].map(ext => readFile(new URL(`contracts/artifacts/counter-${suite}.${ext}`, root))));
    const network = new Network(wasm, profile(suite, `0x${fixture.genesis}`));
    const checkpoint = { height: BigInt(fixture.height), root: `0x${fixture.root}` };
    const id = network.sourceId(sierra);
    const witness = fromHex(fixture.class_proof);
    assert.equal(id.hex, `0x${fixture.source_id}`);
    assert.equal(network.verifyClass(checkpoint, id, witness, sierra, casm).hex, `0x${fixture.compiled_id}`);
    assert.throws(() => network.verifyClass(checkpoint, id, witness, casm, sierra), CodecError);
    assert.throws(() => network.verifyClass({ ...checkpoint, height: checkpoint.height - 1n }, id, witness, sierra, casm), CodecError);
  }
});

for (const suite of ["blake2s", "blake3"]) {
  test(`${suite} checks signed records, deployed addresses, and offline proofs`, async () => {
    const network = new Network(wasm, profile(suite, genesis));
    const id = network.sourceId(source);
    assert.equal(id.hex, `0x${common[suite].source}`);
    const salt = (1n << 251n) + (17n << 192n);
    const address = network.deriveAddress(id, salt, [7n, 0n, salt]);
    assert.equal(address.hex, `0x${common[suite].address}`);
    assert.equal(network.slot("ERC20_balances", [address.hex]).hex, `0x${common[suite].storage}`);

    const record = fromHex((await readFile(new URL(`vectors/perseverance/${suite}-p256-invoke.hex`, root), "utf8")).trim());
    const prepared = network.prepareInvoke(network.address(0x437n), [], options);
    const rebuilt = network.attachSignature(prepared, record.slice(-70));
    assert.deepEqual(network.exportRecord(rebuilt), record);
    assert.equal(network.inspect(record).hex, prepared.id.hex);

    const mismatch = new Network(wasm, profile(suite, `0x${"77".repeat(48)}`));
    assert.throws(() => mismatch.inspect(record), CodecError);
    assert.throws(() => mismatch.deriveAddress(id, salt), /profile/);

    const proof = JSON.parse(await readFile(new URL(`vectors/perseverance/pstc/${suite}.json`, root), "utf8"));
    const witnessNet = new Network(wasm, profile(suite, `0x${proof.genesis}`));
    const witness = fromHex(proof.proof);
    const checkpoint = { height: 0n, root: `0x${proof.root}` };
    const owner = witnessNet.address(`0x${proof.owner}`);
    const slot = witnessNet.storageSlot(`0x${proof.slot}`);
    const result = witnessNet.verifyStorage(checkpoint, owner, slot, witness);
    assert.equal(result.value, BigInt(`0x${proof.value}`));
    witness[witness.length - 1] ^= 1;
    assert.throws(() => witnessNet.verifyStorage(checkpoint, owner, slot, witness), CodecError);
  });
}

test("provider and account execute, declare, deploy, and read receipts", async () => {
  const net = new Network(wasm, profile("blake2s", genesis));
  const authority = `0x${"bb".repeat(48)}`;
  const parent = "11".repeat(48);
  const nodeHead = { profile: net.descriptor.slice(2), genesis_id: genesis.slice(2), height: 3, value: parent,
    authority_id: authority.slice(2), state: "44".repeat(32) };
  const sierra = new Uint8Array(await readFile(new URL("contracts/artifacts/counter-blake2s.json", root)));
  const casm = new Uint8Array(await readFile(new URL("contracts/artifacts/counter-blake2s.casm", root)));
  let included;
  let polls = 0;
  let writes = 0;
  let failed = false;
  const rpc = async (_, request) => {
    const { params, method } = JSON.parse(request.body);
    const reply = result => Response.json({ id: 1, jsonrpc: "2.0", result });
    switch (method) {
    case "perseverance_getHead": return reply(nodeHead);
    case "perseverance_submitTransaction": {
      writes++;
      assert.equal(params.parent, parent);
      const bytes = fromHex(params.transaction);
      const id = net.inspect(bytes).hex.slice(2);
      const kind = bytes[0] === 0x50 && bytes[2] === 0x44 ? "Declare" : "Invoke";
      included = { transaction_id: id, execution: { [kind]: { execution_result:
        failed ? { Reverted: { reason: "fixture revert" } } : "Succeeded", events: [] } } };
      if (failed) return Response.json({ id: 1, jsonrpc: "2.0", error: { code: -32000, message: "fixture refusal", data: { reason: "test" } } });
      return reply({ transaction_id: id, height: 4, parent });
    }
    case "perseverance_getTransactionStatus":
      assert.equal(params.transaction_id, included.transaction_id);
      if (polls++ === 0) return reply({ status: "searching", before_height: 2 });
      assert.equal(params.before_height, 2);
      return reply({ status: "included", height: 2, index: 0, value: parent, receipt: included });
    case "perseverance_getReceipt": return reply(included);
    default: throw new Error(`Unexpected RPC ${method}`);
    }
  };
  const provider = await Provider.open(net, "http://127.0.0.1:5000", { authority, fetch: rpc });
  const key = new Uint8Array(32);
  key[31] = 1;
  const signer = new P256Signer(wasm, net, key);
  try {
    assert.equal(signer.constructorCalldata().length, 4);
    const account = new Account(provider, net.address(0x437n), signer);
    const tx = await account.execute([{ to: net.address(7n), entrypoint: "increment", calldata: [9n] }], options);
    const status = await provider.waitForTransaction(tx.id, { maxPolls: 2, intervalMs: 0 });
    assert.equal(status.receipt.reverted, false);
    assert.equal((await provider.getReceipt(2n, 0)).id.hex, tx.id.hex);

    const declared = await account.declare(sierra, casm, options);
    assert.equal(declared.source.hex, net.sourceId(sierra).hex);
    assert.equal(BigInt(net.deployment(declared.source, 7n, [], true).to.hex), 0x505649445f554443n);
    const deployed = await account.deploy(declared.source, 7n, [], options, true);
    const contract = new Contract(deployed.address, new CairoAbi(wasm, sierra));
    assert.deepEqual(contract.populate("increment", { by: 17n }).calldata, [17n]);
    assert.throws(() => contract.populate("increment", { value: 17n }), CodecError);
    assert.equal(deployed.address.hex, net.deriveAddress(declared.source, 7n, [], account.address).hex);
    await account.upgrade(deployed.address, "upgrade", declared.source, options);
    failed = true;
    await assert.rejects(account.execute([], options), error => error instanceof RpcError && error.code === -32000);
    nodeHead.genesis_id = "00".repeat(48);
    await assert.rejects(account.execute([], options), /profile mismatch/);
    assert.equal(writes, 5);
  } finally { signer.destroy(); }
  assert.throws(() => signer.constructorCalldata(), /destroyed/);
});

test("typed Cairo return data and event decoding preserves full felt values", async () => {
  const net = new Network(wasm, profile("blake3", genesis));
  const artifact = await readFile(new URL("contracts/artifacts/counter-starknet.json", root));
  const abi = new CairoAbi(wasm, artifact);
  const rootEvent = "sdk_counter::Counter::Event";
  const value = 2n ** 240n;
  assert.deepEqual(abi.returns("get", [value]), [String(value)]);
  assert.deepEqual(abi.decodeEvent(rootEvent, [net.selector("Incremented")], [17n, value]),
    { Incremented: { by: "17", value: String(value) } });
  assert.throws(() => abi.decodeEvent(rootEvent, [0n], [17n, value]), CodecError);
});

test("events page through receipts and retain the position within a receipt", async () => {
  const net = new Network(wasm, profile("blake3", genesis));
  const owner = net.address(1n);
  const head = { profile: net.descriptor.slice(2), genesis_id: genesis.slice(2), height: 3,
    value: "11".repeat(48), authority_id: "22".repeat(48), state: "44".repeat(32) };
  const receipt = { transaction_id: "11".repeat(32), execution: { Invoke: {
    execution_result: "Succeeded", events: [
      { from_address: "0x1", keys: ["0x2"], data: ["0x3"] },
      { from_address: "0x1", keys: ["0x3"], data: ["0x4"] },
      { from_address: "0x1", keys: ["0x2"], data: ["0x5"] },
    ],
  } } };
  let reads = 0;
  const rpc = async (_, request) => {
    const { params, method } = JSON.parse(request.body);
    const payload = method === "perseverance_getHead" ? head : (() => {
      assert.equal(method, "perseverance_getReceipt");
      reads++;
      return params.height === 2 && params.index === 0 ? receipt : null;
    })();
    return Response.json({ id: 1, jsonrpc: "2.0", result: payload });
  };
  const provider = await Provider.open(net, "http://127.0.0.1:5000", { fetch: rpc });
  const filter = { fromBlock: 1n, toBlock: 2n, address: owner, keys: [[2n]], limit: 1, maxReceipts: 1 };
  const emptyPage = await provider.getEvents(filter);
  assert.equal(emptyPage.events.length, 0);
  const first = await provider.getEvents({ ...filter, continuation: emptyPage.continuation });
  assert.equal(first.events[0].data[0], 3n);
  const second = await provider.getEvents({ ...filter, continuation: first.continuation });
  assert.equal(second.events[0].data[0], 5n);
  const last = await provider.getEvents({ ...filter, continuation: second.continuation, maxReceipts: 2 });
  assert.equal(last.continuation, undefined);
  assert.equal(reads, 5);
});

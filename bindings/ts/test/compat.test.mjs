import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import * as upstream from "starknet";
import * as jezero from "jezero";
import { Account as UpstreamAccount, Contract as UpstreamContract, RpcProvider as UpstreamProvider, CallData as UpstreamCallData } from "starknet";
import { Account, Contract, RpcProvider, CallData, Provider, UnsupportedBlakenetOperation } from "jezero";
import { RpcProvider as CompatibilityAlias } from "jezero/compat";
import { loadWasm, Network } from "jezero/blakenet";
import { transferAbi } from "./erc20-abi.mjs";

test("standard Starknet uses upstream classes and exports from the compatibility entry point", async () => {
  for (const name of Object.keys(upstream)) {
    assert(Object.hasOwn(jezero, name), `missing Starknet.js export ${name}`);
    if (!["Account", "Contract", "Provider", "RpcProvider"].includes(name)) assert.equal(jezero[name], upstream[name], name);
  }
  const methods = [];
  const provider = new RpcProvider({
    nodeUrl: "http://localhost:5050", specVersion: "0.10.2",
    baseFetch: async (_url, init) => {
      const { id, method } = JSON.parse(init.body);
      methods.push(method);
      return Response.json({ id, jsonrpc: "2.0", result: 27 });
    },
  });
  const account = new Account({ provider, address: "0x123", signer: "0x1" });
  const artifact = JSON.parse(await readFile(new URL("../../../contracts/artifacts/counter-starknet.json", import.meta.url), "utf8"));
  const contract = new Contract({ abi: JSON.parse(artifact.abi), address: "0x789", providerOrAccount: account });
  assert(provider instanceof UpstreamProvider);
  assert(account instanceof UpstreamAccount);
  assert(contract instanceof UpstreamContract);
  assert.equal(Provider, RpcProvider);
  assert.equal(CompatibilityAlias, RpcProvider);
  assert.equal(CallData, UpstreamCallData);
  const clone = new RpcProvider(provider);
  assert.equal(clone.channel, provider.channel);
  assert.equal(await clone.getBlockNumber(), 27);
  assert.deepEqual(methods, ["starknet_blockNumber"]);
  const discovered = await RpcProvider.create({ nodeUrl: "http://localhost:5050", baseFetch: async (_url, init) => {
    const { id, method } = JSON.parse(init.body);
    assert.equal(method, "starknet_specVersion");
    return Response.json({ id, jsonrpc: "2.0", result: "0.10.2" });
  } });
  assert(discovered instanceof UpstreamProvider);
  assert.throws(() => new RpcProvider(), /nodeUrl/);
});

test("strict configuration keeps full transaction IDs and rejects unavailable calls locally", async () => {
  const codec = await loadWasm(await readFile(new URL("../../../zig-out/bin/starknet_zig.wasm", import.meta.url)));
  const genesis = "02".repeat(48);
  const authority = "03".repeat(48);
  const digest = "ff".repeat(32);
  let requests = 0;
  const profile = { suite: "blake3", genesis: `0x${genesis}` };
  const network = new Network(codec, profile);
  const provider = await RpcProvider.create({ nodeUrl: "http://localhost:5050",
    blakenet: { profile, codec, authority: `0x${authority}`,
      genesisFrames: { native: new Uint8Array(), consensus: new Uint8Array() } },
    fetch: async (_url, init) => {
      requests++;
      const { method, params } = JSON.parse(init.body);
      const reply = result => Response.json({ id: 1, jsonrpc: "2.0", result });
      if (method === "perseverance_getHead") return reply({ height: 0, profile: network.descriptor.slice(2),
        genesis_id: genesis, authority_id: authority, value: genesis, state: "10".repeat(32) });
      assert.equal(method, "perseverance_getTransactionStatus");
      assert.equal(params.transaction_id, digest);
      return reply({ status: "included", height: 1, index: 0, value: "20".repeat(48),
        receipt: { transaction_id: digest, execution: { Invoke: { execution_result: "Succeeded", events: [] } } } });
    },
  });
  assert.equal(requests, 1);
  await assert.rejects(provider.callContract({ contractAddress: "0x1", entrypoint: "get" }), UnsupportedBlakenetOperation);
  assert.equal(requests, 1);
  const receipt = await provider.waitForTransaction(`0x${digest}`);
  assert.equal(receipt.transaction_hash, `0x${digest}`);
  assert.equal(receipt.decision_id, `0x${"20".repeat(48)}`);
  assert(receipt.isSuccess());
});

test("strict contracts expose methods from Cairo interfaces and consume invocation options once", async () => {
  const codec = await loadWasm(await readFile(new URL("../../../zig-out/bin/starknet_zig.wasm", import.meta.url)));
  const provider = new RpcProvider({ nodeUrl: "http://localhost:5050", blakenet: {
    profile: { suite: "blake3", genesis: `0x${"02".repeat(48)}` }, codec, authority: `0x${"03".repeat(48)}`,
    genesisFrames: { native: new Uint8Array(), consensus: new Uint8Array() },
  }, fetch: async () => assert.fail("named method dispatch should use the attached account") });
  const account = new Account({ provider, address: "0x123", signer: "0x1" });
  const abi = [{ type: "interface", name: "example::IToken", items: [...transferAbi,
    { type: "function", name: "balance", state_mutability: "view", inputs: [], outputs: [] },
    { type: "function", name: "populate", state_mutability: "external", inputs: [], outputs: [] },
  ] }];
  const invocations = [];
  account.execute = async (call, details) => {
    invocations.push({ call, details });
    return { transaction_hash: `0x${"ff".repeat(32)}` };
  };
  try {
    const token = new Contract({ abi, address: "0x456", providerOrAccount: account });
    const expected = { contractAddress: token.address, entrypoint: "transfer", calldata: ["18", "4", "1"] };
    const amount = (1n << 128n) + 4n;
    assert.deepEqual([...token.populateTransaction.transfer(18n, amount).calldata], expected.calldata);
    assert.equal(token.populate("populate").entrypoint, "populate");
    await token.withOptions({ nonce: 9n }).transfer(18n, amount);
    await token.functions.transfer(18n, amount);
    assert.deepEqual(invocations.map(({ call, details }) => ({
      call: { ...call, calldata: [...call.calldata] }, details,
    })), [{ call: expected, details: { nonce: 9n } }, { call: expected, details: undefined }]);
    await assert.rejects(token.balance(), UnsupportedBlakenetOperation);
    await assert.rejects(token.callStatic.transfer(18n, amount), UnsupportedBlakenetOperation);
  } finally {
    account.destroy();
  }
});

test("the same ABI and arguments serialize to the same calldata on every backend", async () => {
  const codec = await loadWasm(await readFile(new URL("../../../zig-out/bin/starknet_zig.wasm", import.meta.url)));
  const nodeUrl = "http://localhost:5050";
  const providers = [new RpcProvider({ nodeUrl, specVersion: "0.10.2" })];
  for (const suite of ["blake2s", "blake3"]) {
    providers.push(new RpcProvider({ nodeUrl, blakenet: {
      profile: { suite, genesis: `0x${"02".repeat(48)}` }, codec, authority: `0x${"03".repeat(48)}`,
      genesisFrames: { native: new Uint8Array(), consensus: new Uint8Array() },
    } }));
  }
  const field = "core::felt252";
  const bytes = "core::byte_array::ByteArray";
  const abi = [...transferAbi,
    { type: "struct", name: bytes, members: [
      { name: "data", type: "core::array::Array::<core::bytes_31::bytes31>" },
      { name: "pending_word", type: field },
      { name: "pending_word_len", type: "core::internal::bounded_int::BoundedInt::<0, 30>" },
    ] },
    { type: "function", name: "set_nested", state_mutability: "external", outputs: [],
      inputs: ["group", "key", "value"].map(name => ({ name, type: field })) },
    { type: "function", name: "set_text", state_mutability: "external", outputs: [],
      inputs: [{ name: "key", type: bytes }, { name: "value", type: field }] },
  ];
  const fullWord = "abcdefghijklmnopqrstuvwxyzABCDE";
  const packed = text => BigInt(`0x${Buffer.from(text).toString("hex")}`);
  for (const providerOrAccount of providers) {
    const contract = new Contract({ abi, address: "0x456", providerOrAccount });
    const words = call => [...call.calldata].map(BigInt);
    assert.deepEqual(words(contract.populateTransaction.transfer(0x1234n, (1n << 128n) + 4n)), [0x1234n, 4n, 1n]);
    assert.deepEqual(words(contract.populateTransaction.set_nested(5n, 8n, 43n)), [5n, 8n, 43n]);
    assert.deepEqual(words(contract.populateTransaction.set_text(`${fullWord}-tail`, 97n)), [1n, packed(fullWord), packed("-tail"), 5n, 97n]);
  }
});

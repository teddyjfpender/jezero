import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { Account as UpstreamAccount, Contract as UpstreamContract, RpcProvider as UpstreamProvider, CallData as UpstreamCallData } from "starknet";
import { Account, Contract, RpcProvider, CallData, Provider, UnsupportedBlakenetOperation } from "../dist/compat.js";
import { loadWasm } from "../dist/index.js";

test("standard Starknet uses upstream classes and exports from the compatibility entry point", async () => {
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
  assert.equal(CallData, UpstreamCallData);
  assert.equal(await provider.getBlockNumber(), 27);
  assert.deepEqual(methods, ["starknet_blockNumber"]);
  assert.throws(() => new RpcProvider(), /nodeUrl/);
});

test("strict configuration keeps full transaction IDs and rejects unavailable calls locally", async () => {
  const codec = await loadWasm(await readFile(new URL("../../../zig-out/bin/starknet_zig.wasm", import.meta.url)));
  const genesis = "02".repeat(48);
  const authority = "03".repeat(48);
  const digest = "ff".repeat(32);
  let requests = 0;
  const provider = new RpcProvider({ nodeUrl: "http://localhost:5050",
    blakenet: { profile: { suite: "blake3", genesis: `0x${genesis}` }, codec, authority: `0x${authority}`,
      genesisFrames: { native: new Uint8Array(), consensus: new Uint8Array() } },
    fetch: async (_url, init) => {
      requests++;
      const { method, params } = JSON.parse(init.body);
      const reply = result => Response.json({ id: 1, jsonrpc: "2.0", result });
      if (method === "perseverance_getHead") return reply({ height: 0, profile: provider.network.descriptor.slice(2),
        genesis_id: genesis, authority_id: authority, value: genesis, state: "10".repeat(32) });
      assert.equal(method, "perseverance_getTransactionStatus");
      assert.equal(params.transaction_id, digest);
      return reply({ status: "included", height: 1, index: 0, value: "20".repeat(48),
        receipt: { transaction_id: digest, execution: { Invoke: { execution_result: "Succeeded", events: [] } } } });
    },
  });
  await assert.rejects(provider.callContract({ contractAddress: "0x1", entrypoint: "get" }), UnsupportedBlakenetOperation);
  assert.equal(requests, 0);
  const receipt = await provider.waitForTransaction(`0x${digest}`);
  assert.equal(receipt.transaction_hash, `0x${digest}`);
  assert.equal(receipt.decision_id, `0x${"20".repeat(48)}`);
  assert(receipt.isSuccess());
});

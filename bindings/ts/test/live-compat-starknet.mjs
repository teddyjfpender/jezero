import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Account, Contract, RpcProvider } from "../dist/compat.js";
import { transferAbi } from "./erc20-abi.mjs";

const [nodeUrl, address] = process.argv.slice(2);
const provider = new RpcProvider({ nodeUrl, specVersion: "0.10.2" });
const account = new Account({ provider, address, signer: readFileSync(0, "utf8").trim(), cairoVersion: "1" });
const token = new Contract({
  providerOrAccount: account,
  address: "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d",
  abi: transferAbi,
});
const start = await provider.getBlockNumber();
const nonce = await provider.getNonceForAddress(address, "latest");
const sent = await token.invoke("transfer", [0x1234n, 1n], {
  resourceBounds: {
    l1_gas: { max_amount: 0x1000000n, max_price_per_unit: 0x10000000000n },
    l1_data_gas: { max_amount: 0x1000000n, max_price_per_unit: 0x10000000000n },
    l2_gas: { max_amount: 0x1000000n, max_price_per_unit: 0x10000000000n },
  },
});
const receipt = await provider.waitForTransaction(sent.transaction_hash, { retryInterval: 100 });
assert(receipt.isSuccess());
assert.equal(BigInt(await provider.getNonceForAddress(address, "latest")), BigInt(nonce) + 1n);
assert((await provider.getBlockNumber()) > start);
console.log("Starknet.js-compatible constructors verified a stock Starknet transfer and nonce");

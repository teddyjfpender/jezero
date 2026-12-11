import { readFileSync } from "node:fs";
import { Account, RpcProvider } from "jezero";
import { checkErc20Transfer } from "./live-erc20.mjs";

const [nodeUrl, address] = process.argv.slice(2);
const provider = new RpcProvider({ nodeUrl, specVersion: "0.10.2" });
const account = new Account({ provider, address, signer: readFileSync(0, "utf8").trim(), cairoVersion: "1" });
await checkErc20Transfer(provider, account, {
  l1_gas: { max_amount: 0x1000000n, max_price_per_unit: 0x10000000000n },
  l1_data_gas: { max_amount: 0x1000000n, max_price_per_unit: 0x10000000000n },
  l2_gas: { max_amount: 0x1000000n, max_price_per_unit: 0x10000000000n },
});
console.log("Shared ERC20 behavior passed on stock Starknet");

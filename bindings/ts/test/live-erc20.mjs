import assert from "node:assert/strict";
import { Contract } from "jezero";
import { transferAbi } from "./erc20-abi.mjs";

export const strkAddress = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";

const abi = [...transferAbi, {
  type: "function", name: "balanceOf", state_mutability: "view",
  inputs: [{ name: "owner", type: "core::starknet::contract_address::ContractAddress" }],
  outputs: [{ type: "core::integer::u256" }],
}];

async function balanceOf(token, owner) {
  const named = await token.balanceOf(owner);
  assert.equal(typeof named, "bigint");
  const generic = await token.call("balanceOf", [owner]);
  assert.equal(generic, named);
  return named;
}

export async function checkErc20Transfer(provider, account, resourceBounds) {
  const token = new Contract({ abi, address: strkAddress, providerOrAccount: account });
  const recipient = 0x1234n;
  const amount = 10n ** 18n;
  const beforeBlock = await provider.getBlockNumber();
  assert(Number.isSafeInteger(beforeBlock));
  const beforeNonce = await provider.getNonceForAddress(account.address, "latest");
  assert.match(beforeNonce, /^0x[0-9a-f]+$/i);
  const initialSenderBalance = await balanceOf(token, account.address);
  assert(initialSenderBalance >= amount);
  const senderCall = token.populate("balanceOf", [account.address]);
  const expectedLimbs = [initialSenderBalance % (1n << 128n), initialSenderBalance >> 128n]
    .map(limb => `0x${limb.toString(16)}`);
  assert.deepEqual(await provider.callContract(senderCall), expectedLimbs);
  assert.deepEqual(await provider.callContract({ ...senderCall, entrypoint: "balance_of" }), expectedLimbs);
  const beforeBalance = await balanceOf(token, recipient);

  const { transaction_hash: transactionHash } = await token.withOptions({ resourceBounds }).transfer(recipient, amount);
  assert.match(transactionHash, /^0x[0-9a-f]{1,64}$/i);
  const receipt = await provider.waitForTransaction(transactionHash, { retryInterval: 100 });
  assert.equal(receipt.transaction_hash, transactionHash);
  assert.equal(receipt.isSuccess(), true);
  assert.equal(receipt.execution_status, "SUCCEEDED");
  assert(Number.isSafeInteger(receipt.block_number));
  assert(receipt.block_number > beforeBlock);

  const afterNonce = await provider.getNonceForAddress(account.address, "latest");
  assert.match(afterNonce, /^0x[0-9a-f]+$/i);
  assert.equal(BigInt(afterNonce), BigInt(beforeNonce) + 1n);
  const afterBlock = await provider.getBlockNumber();
  assert(Number.isSafeInteger(afterBlock));
  assert(afterBlock >= receipt.block_number);
  const balance = await balanceOf(token, recipient);
  assert.equal(balance, beforeBalance + amount);
  return { transactionHash, receipt, recipient, balance, initialSenderBalance };
}

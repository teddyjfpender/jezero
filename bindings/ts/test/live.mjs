// The Python harness gives this example its own fresh loopback network.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { Account, CairoAbi, CodecError, Contract, Network, P256Signer, Provider, loadWasm, profile } from "jezero/blakenet";
import { Account as CompatAccount, RpcProvider, UnsupportedBlakenetOperation } from "jezero";
import { checkErc20Transfer, strkAddress } from "./live-erc20.mjs";

const files = new URL("../../../", import.meta.url);
const [mode, suite, url, genesis, authority, sender, ...args] = process.argv.slice(2);
const codec = await loadWasm(await readFile(new URL("zig-out/bin/starknet_zig.wasm", files)));
const net = new Network(codec, profile(suite, `0x${genesis}`));
const provider = await Provider.open(net, url, { authority: `0x${authority}` });
const funded = net.address(sender);
const token = net.address(strkAddress);
const head = await provider.getHead();
if (mode === "certified-head") {
  const [native, consensus, owner, slot] = args;
  const decided = await provider.getCertifiedHead({ native: await readFile(native), consensus: await readFile(consensus) });
  assert.equal(await provider.getStorageAt(decided.head, decided.checkpoint,
    net.address(owner), net.storageSlot(slot)), 17n);
  console.log(`${decided.checkpoint.height} ${decided.checkpoint.decision.slice(2)} ${decided.checkpoint.root.slice(2)}`);
} else if (mode === "genesis") {
  assert.equal(head.height, 0n);
  assert.equal(head.root, `0x${args[0]}`);
  assert.equal(await provider.getNonce(head, head, funded), 0n);
  assert.equal(await provider.getStorageAt(head, head, token,
    net.slot("ERC20_balances", [funded.hex])), (1n << 64n) - 1n);
  console.log(`${suite} TypeScript live profile, nonce and storage proof verified`);
} else if (mode === "counter") {
  const [accountSource, sierraFile, casmFile, witnessFile, blockFile, classProofFile, nativeGenesis, consensusGenesis] = args;
  const secret = new Uint8Array(32);
  secret[31] = 1;
  const signer = new P256Signer(codec, net, secret);
  try {
    const accountSourceId = net.sourceId(await readFile(accountSource));
    assert.equal(net.deriveAddress(accountSourceId, 0n, signer.constructorCalldata()).hex, funded.hex);
    const account = new Account(provider, funded, signer);
    async function options() {
      const latest = await provider.getHead();
      return {
        checkpoint: latest,
        bounds: {
          l1Gas: { amount: 60_000n, price: 10_000n },
          l1DataGas: { amount: 60_000n, price: 60_000n },
          l2Gas: { amount: 10_000_000_000n, price: 10_000_000n },
        },
      };
    }
    async function expectStatus(submission, reverted = false) {
      const status = await provider.waitForTransaction(submission.id);
      assert.equal(status.receipt.reverted, reverted, status.receipt.revertReason);
      assert.equal((await provider.getReceipt(status.height, status.index)).id.hex, submission.id.hex);
      return status;
    }

    const compatible = new RpcProvider({ nodeUrl: url, blakenet: {
      profile: net.settings, codec, authority: `0x${authority}`, genesisStateRoot: head.root,
      genesisFrames: { native: await readFile(nativeGenesis), consensus: await readFile(consensusGenesis) },
    } });
    const wallet = new CompatAccount({ provider: compatible, address: sender, signer: secret });
    let transfer;
    try {
      assert.equal(await compatible.getNonceForAddress(sender), "0x0");
      const accountProof = await provider.getStorageProof(head, funded, [net.storageSlot(0n)]);
      assert.equal(net.verifyOwnerClass(head, funded, accountProof)?.hex, accountSourceId.hex);
      await assert.rejects(compatible.callContract({
        contractAddress: funded.hex, entrypoint: "balanceOf", calldata: [funded.hex],
      }), UnsupportedBlakenetOperation);

      const { transactionHash, receipt, recipient, balance, initialSenderBalance } = await checkErc20Transfer(compatible, wallet, {
        l1_gas: { max_amount: 60_000n, max_price_per_unit: 10_000n },
        l1_data_gas: { max_amount: 60_000n, max_price_per_unit: 60_000n },
        l2_gas: { max_amount: 10_000_000_000n, max_price_per_unit: 10_000_000n },
      });
      assert.equal(initialSenderBalance, (1n << 128n) + (1n << 64n) - 1n);
      assert.equal(receipt.block_number, 1);
      assert.equal(await compatible.getStorageAt(token.hex, net.slot("ERC20_balances", [recipient]).hex), `0x${balance.toString(16)}`);
      console.error(`Shared ERC20 behavior passed on strict Blakenet ${suite}`);
      transfer = { id: net.transactionId(transactionHash) };
    } finally { wallet.destroy(); }
    const transferReceipt = await expectStatus(transfer);
    const tokenEvents = await provider.getEvents({
      fromBlock: transferReceipt.height, toBlock: transferReceipt.height,
      address: token, keys: [[net.selector("Transfer")]],
    });
    assert(tokenEvents.events.some(event => event.transactionId.hex === transfer.id.hex));
    const sierra = await readFile(sierraFile);
    const casm = await readFile(casmFile);
    const declaration = await account.declare(sierra, casm, await options());
    await expectStatus(declaration);
    const declaredHead = await provider.getHead();
    const exported = await provider.getVerifiedClass(declaredHead, declaredHead, declaration.source);
    assert.deepEqual(exported.sierra, new Uint8Array(sierra));
    assert.deepEqual(exported.casm, new Uint8Array(casm));
    assert.equal(exported.compiled.hex, declaration.compiled.hex);
    const classProof = await provider.getClassProof(declaredHead, declaration.source);
    const alteredCasm = new Uint8Array(casm);
    alteredCasm[0] ^= 1;
    assert.throws(() => net.verifyClass(declaredHead, declaration.source, classProof, sierra, alteredCasm), CodecError);
    assert.throws(() => net.verifyClass(head, declaration.source, classProof, sierra, casm), CodecError);
    const deployment = await account.deploy(declaration.source, 7n, [], await options(), true);
    await expectStatus(deployment);
    const counter = new Contract(deployment.address, new CairoAbi(codec, sierra));
    await expectStatus(await counter.invoke(account, "write_read", { value: 17n, revert_after: 0n }, await options()));
    await expectStatus(await counter.invoke(account, "write_read", { value: 93n, revert_after: 1n }, await options()), true);
    const verifiedHead = await provider.getHead();
    const resolved = await provider.getClassAt(verifiedHead, verifiedHead, deployment.address);
    assert.equal(resolved.source.hex, declaration.source.hex);
    assert.equal(resolved.compiled.hex, declaration.compiled.hex);
    assert.equal(net.checkExecutable(resolved.casm, "write_read").hasSyscallHints, true);
    const slot = net.slot("Counter.value");
    const witness = await provider.getStorageProof(verifiedHead, deployment.address, [slot]);
    assert.equal(net.verifyStorage(verifiedHead, deployment.address, slot, witness).value, 17n);
    await writeFile(witnessFile, witness);
    await writeFile(blockFile, await provider.getBlockData(verifiedHead, "package"));
    await writeFile(classProofFile, await provider.getClassProof(verifiedHead, resolved.source));
    console.log([verifiedHead.height, verifiedHead.decision, deployment.address.hex, slot.hex, resolved.source.hex,
      resolved.compiled.hex].map(part => typeof part === "bigint" ? part : part.slice(2)).join(" "));
  } finally {
    signer.destroy();
    secret.fill(0);
  }
} else {
  throw new Error("unsupported live binding mode");
}

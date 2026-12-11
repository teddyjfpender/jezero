// test-live.py loads this module on stdin from bindings/ts to use the Jezero package export.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Account, RpcProvider, Signer, hash } from 'jezero';

const [base, scratch, artifact, images, replay, python, oracle] = process.argv.slice(2);
const fixtures = {
  sha256: {
    publicKey: '0xd9853b32b4c3a1294931c23ae10f8fba',
    name: 'SHA-256 full input bytes; experimental',
  },
  blake2s: {
    publicKey: '0xa7cb3661b0dd3bf9fd3093c48f905c95',
    name: 'BLAKE2s-256 full input bytes; experimental',
  },
};
const fixture = fixtures[oracle];
const rpcUrl = `${base}/rpc`;
const provider = new RpcProvider({ nodeUrl: rpcUrl, specVersion: '0.10.2' });

async function rpc(method, params) {
  const response = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const value = await response.json();
  if (!response.ok || value.error) throw new Error(`${method}: ${JSON.stringify(value)}`);
  return value.result;
}

async function successful(transactionHash) {
  const receipt = await provider.waitForTransaction(transactionHash, { retryInterval: 100 });
  assert.ok(receipt.isSuccess(), `transaction ${transactionHash} did not succeed`);
  return receipt;
}

class ShrincsPublicTestSigner extends Signer {
  async signRaw(digest) {
    const output = join(scratch, 'signature.json');
    const message = BigInt(digest).toString(16).padStart(64, '0');
    execFileSync(python, ['-B', replay, images, output, '--oracle', oracle, '--message', message], {
      timeout: 150_000,
    });
    const witness = JSON.parse(await readFile(output, 'utf8'));
    assert.equal(witness.oracle, fixture.name);
    assert.equal(witness.message, message);
    assert.equal(`0x${witness.publicKey}`, fixture.publicKey);
    assert.equal(witness.verify.exit_code, 0);
    assert.match(witness.signature, /^[0-9a-f]{5516}$/);
    this.signedDigest = digest;
    return witness.signature.match(/.{1,62}/g).map((word) => `0x${word}`);
  }
}

async function measure(sent, signer) {
  const transactionHash = sent.transaction_hash;
  assert.equal(BigInt(transactionHash), BigInt(signer.signedDigest));
  const receipt = await successful(transactionHash);
  const trace = await rpc('starknet_traceTransaction', [transactionHash]);
  const validation = trace.validate_invocation?.execution_resources;
  assert.ok(Number.isSafeInteger(validation?.l2_gas) && validation.l2_gas > 0,
    `transaction ${transactionHash} has no validation L2 gas trace`);
  return {
    transactionHash,
    signedDigest: signer.signedDigest,
    executionStatus: receipt.execution_status,
    actualFee: receipt.actual_fee,
    receiptResources: receipt.execution_resources,
    validationResources: validation,
  };
}

const contract = await readFile(`${artifact}.contract_class.json`, 'utf8');
const casm = JSON.parse(await readFile(`${artifact}.compiled_contract_class.json`, 'utf8'));
const classHash = hash.computeContractClassHash(contract);
const compiledClassHash = hash.computeCompiledClassHashBlake(casm);
const resource = { max_amount: 1_000_000_000n, max_price_per_unit: 100_000_000_000n };
const resourceBounds = {
  l1_gas: resource,
  l1_data_gas: resource,
  l2_gas: { ...resource, max_amount: 50_000_000_000n },
};
const options = { resourceBounds, tip: 0n };
const [funder] = await rpc('devnet_getPredeployedAccounts', []);
const funding = new Account({ provider, address: funder.address, signer: funder.private_key, cairoVersion: '1' });
const declaration = await funding.declare({ contract, casm, compiledClassHash }, options);
await successful(declaration.transaction_hash);
assert.equal(BigInt(declaration.class_hash), BigInt(classHash));

const constructorCalldata = [fixture.publicKey];
const address = hash.calculateContractAddressFromHash(0, classHash, constructorCalldata, 0);
const mint = await rpc('devnet_mint', {
  address,
  amount: JSON.rawJSON('100000000000000000000000000'),
  unit: 'FRI',
});
await successful(mint.tx_hash);
const signer = new ShrincsPublicTestSigner('0x1');
const account = new Account({ provider, address, signer, cairoVersion: '1' });
const deployed = await account.deployAccount({
  classHash, constructorCalldata, addressSalt: 0, contractAddress: address,
}, options);
const deployAccount = await measure(deployed, signer);
const call = { contractAddress: address, entrypoint: 'get_public_key', calldata: [] };
const invoke = await measure(await account.execute([call], options), signer);
const [publicKey] = await provider.callContract(call);
assert.equal(BigInt(publicKey), BigInt(fixture.publicKey));

console.log(JSON.stringify({
  oracle,
  rpcSpecVersion: await rpc('starknet_specVersion', []),
  chainId: await provider.getChainId(),
  signatureBytes: 2758,
  address,
  publicKey: fixture.publicKey,
  classHash,
  compiledClassHash,
  declaration: { transactionHash: declaration.transaction_hash },
  deployAccount,
  invoke,
}));

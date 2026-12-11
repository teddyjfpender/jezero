import { Account, Network, P256Signer, P384Signer, type Codec, type Provider, type TrustedCheckpoint, profile } from "jezero/blakenet";
import { RpcProvider as CompatProvider, Account as CompatAccount, Contract as CompatContract, type Abi, type BlakenetTransactionHash, type JezeroProviderOptions } from "jezero";

declare const codec: Codec;
const net = new Network(codec, profile("blake3", "0x01"));
const anotherGenesis = new Network(codec, profile("blake3", "0x02"));
const anotherSuite = new Network(codec, profile("blake2s", "0x01"));
declare const provider: Provider<typeof net.settings>;
const signer = new P256Signer(codec, net, new Uint8Array(32));
const address = net.address(20n);
const constructor = [1n, 2n];
const source = net.sourceId(new Uint8Array(10));
const account = new Account(provider, address, signer);
net.deriveAddress(source, 5n, constructor);
declare const checkpoint: TrustedCheckpoint;
const resource = { amount: 1n, price: 1n };
const bounds = { l1Gas: resource, l1DataGas: resource, l2Gas: resource };
account.execute([], { checkpoint, bounds });
account.execute([], { nonce: 0n, bounds });
// @ts-expect-error A checkpoint and explicit nonce are mutually exclusive.
account.execute([], { checkpoint, nonce: 0n, bounds });

// @ts-expect-error The genesis participates in the SDK brand.
new Account(provider, anotherGenesis.address(20n), signer);
// @ts-expect-error The suite participates in the SDK brand.
net.deriveAddress(anotherSuite.sourceId(new Uint8Array()), 5n);
// @ts-expect-error A standalone P-384 signature cannot authorize a native account transaction.
new Account(provider, address, new P384Signer(codec, new Uint8Array(48)));

const rpc = new CompatProvider({ nodeUrl: "http://localhost:5050", specVersion: "0.10.2" });
const compatible = new CompatProvider({ nodeUrl: "http://localhost:5051", blakenet: {
  profile: net.settings, authority: "0x01", codec, genesisFrames: { native: new Uint8Array(), consensus: new Uint8Array() },
} });
new CompatAccount({ provider: rpc, address: "0x01", signer: "0x01" });
const native = new CompatAccount({ provider: compatible, address: "0x01", signer });
void native.execute({ contractAddress: "0x123", entrypoint: "set", calldata: [2n] }).then(
  ({ transaction_hash }): BlakenetTransactionHash<typeof net.settings> => transaction_hash,
);
// @ts-expect-error A signer bound to one genesis cannot be used with another.
new CompatAccount({ provider: compatible, address: "0x01", signer: new P256Signer(codec, anotherGenesis, new Uint8Array()) });

declare const backend: JezeroProviderOptions<typeof net.settings>;
declare const applicationAbi: Abi;
const selectedProvider = new CompatProvider(backend);
const selectedAccount = new CompatAccount({ provider: selectedProvider, address: "0x1", signer: new Uint8Array(32) });
const selectedContract = new CompatContract({ abi: applicationAbi, address: "0x2", providerOrAccount: selectedAccount });
void selectedContract.call("balanceOf", ["0x1"]);
void selectedProvider.getNonceForAddress("0x1", "latest");

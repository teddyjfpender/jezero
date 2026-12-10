import { Account, Network, P256Signer, type Codec, type Provider, profile } from "../src/index.js";

declare const codec: Codec;
const net = new Network(codec, profile("blake3", "0x01"));
const anotherGenesis = new Network(codec, profile("blake3", "0x02"));
const anotherSuite = new Network(codec, profile("blake2s", "0x01"));
declare const provider: Provider<typeof net.settings>;
const signer = new P256Signer(codec, net, new Uint8Array(32));
const address = net.address(20n);
const constructor = [1n, 2n];
const source = net.sourceId(new Uint8Array(10));
new Account(provider, address, signer);
net.deriveAddress(source, 5n, constructor);

// @ts-expect-error The genesis participates in the SDK brand.
new Account(provider, anotherGenesis.address(20n), signer);
// @ts-expect-error The suite participates in the SDK brand.
net.deriveAddress(anotherSuite.sourceId(new Uint8Array()), 5n);

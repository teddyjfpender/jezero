import { Codec } from "./abi.js";
import type { Address, Call, Felt, Profile, TransactionOptions } from "./blakenet.js";
import { encodeFelts, hex } from "./blakenet.js";
import { Account, type Receipt, type Submission } from "./provider.js";

export type AbiValue =
  | bigint | number | string | boolean | null
  | readonly AbiValue[] | { readonly [key: string]: AbiValue };
export type Arguments = readonly AbiValue[] | { readonly [name: string]: AbiValue };

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export class CairoAbi {
  readonly #schema: Uint8Array;

  constructor(private readonly codec: Codec, artifact: Uint8Array | string | readonly object[]) {
    this.#schema = artifact instanceof Uint8Array ? new Uint8Array(artifact)
      : encoder.encode(typeof artifact === "string" ? artifact : JSON.stringify(artifact));
  }

  calldata(name: string, args: Arguments): bigint[] {
    const fn = encoder.encode(name);
    const json = encoder.encode(JSON.stringify(args, (_, value) => {
      if (typeof value === "bigint") return value.toString();
      if (typeof value === "number" && !Number.isSafeInteger(value)) throw new RangeError("Cairo arguments require safe integers or bigint");
      return value;
    }));
    const bytes = this.codec.scope(mem => mem.variable("sz_encode_calldata",
      [mem.copy(this.#schema), this.#schema.length, mem.copy(fn), fn.length, mem.copy(json), json.length], 512));
    const words: bigint[] = [];
    for (let offset = 0; offset < bytes.length; offset += 32) words.push(BigInt(hex(bytes.subarray(offset, offset + 32))));
    return words;
  }

  returns(name: string, data: readonly Felt[]): AbiValue[] {
    return this.decode(name, 0, [], data) as AbiValue[];
  }

  decodeEvent(eventRoot: string, keys: readonly Felt[], data: readonly Felt[]): AbiValue {
    return this.decode(eventRoot, 1, keys, data);
  }

  private decode(name: string, kind: number, keys: readonly Felt[], data: readonly Felt[]): AbiValue {
    const entry = encoder.encode(name);
    const keyWords = encodeFelts(keys);
    const dataWords = encodeFelts(data);
    const json = this.codec.scope(mem => mem.variable("sz_decode_calldata",
      [mem.copy(this.#schema), this.#schema.length, mem.copy(entry), entry.length, kind,
        mem.copy(keyWords), keyWords.length, mem.copy(dataWords), dataWords.length], 512));
    return JSON.parse(decoder.decode(json)) as AbiValue;
  }

}

export class Contract<P extends Profile> {
  constructor(readonly address: Address<P>, readonly abi: CairoAbi) {}

  populate(name: string, args: Arguments): Call<P> {
    return { to: this.address, entrypoint: name, calldata: this.abi.calldata(name, args) };
  }

  invoke(account: Account<NoInfer<P>>, name: string, args: Arguments, options: TransactionOptions): Promise<Submission<P>> {
    return account.execute([this.populate(name, args)], options);
  }

  decodeEvents(receipt: Receipt<P>, eventRoot: string): AbiValue[] {
    return this.events(receipt).map(event => {
      const raw = event as { keys: readonly Felt[]; data: readonly Felt[] };
      if (!Array.isArray(raw.keys) || !Array.isArray(raw.data)) throw new TypeError("Invalid RPC event words");
      return this.abi.decodeEvent(eventRoot, raw.keys, raw.data);
    });
  }

  events(receipt: Receipt<P>): readonly unknown[] {
    return receipt.events.filter(event => {
      if (!event || typeof event !== "object" || !("from_address" in event)) return false;
      const address = event.from_address;
      return typeof address === "string" && /^0x[0-9a-f]+$/i.test(address) && BigInt(address) === BigInt(this.address.hex);
    });
  }
}

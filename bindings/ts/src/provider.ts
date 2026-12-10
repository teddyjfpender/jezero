import {
  type Address, type Call, type CompiledId, type Felt, type Hex, Network, type Prepared, type Profile,
  type Signed, type Signer, type Slot, type SourceId, type TransactionId, type TransactionOptions,
  type CertifiedCheckpoint, type GenesisFrames, type TrustedCheckpoint, fromHex, hex,
} from "./blakenet.js";

export class RpcError extends Error {
  constructor(public readonly code: number, message: string, public readonly data: unknown) {
    super(message);
    this.name = "RpcError";
  }
}

type Json = Record<string, unknown>;
export type Head = TrustedCheckpoint & { decision: Hex; authority: Hex };
export class HeadChangedError extends Error {
  constructor(public readonly expected: Head, public readonly observed: Head) {
    super("Blakenet head changed before submission");
    this.name = "HeadChangedError";
  }
}

export type AccountOptions =
  | (TransactionOptions & { checkpoint?: never })
  | (Omit<TransactionOptions, "nonce"> & { checkpoint: TrustedCheckpoint; nonce?: never });
export interface Receipt<P extends Profile> {
  id: TransactionId<P>;
  kind: string;
  reverted: boolean;
  revertReason?: string;
  events: readonly unknown[];
  raw: Readonly<Json>;
}
export interface Submission<P extends Profile> {
  id: TransactionId<P>;
  height: bigint;
  parent: Hex;
}
export interface ClassArtifacts<P extends Profile> {
  source: SourceId<P>;
  compiled: CompiledId<P>;
  sierra: Uint8Array<ArrayBuffer>;
  casm: Uint8Array<ArrayBuffer>;
}
export type Status<P extends Profile> =
  | { status: "pending" | "rejected"; parentHeight: bigint }
  | { status: "unknown" }
  | { status: "searching"; beforeHeight: bigint }
  | { status: "included"; height: bigint; index: number; decision: Hex; receipt: Receipt<P> };

export interface EventCursor {
  height: bigint;
  receiptIndex: number;
  eventIndex: number;
}

export interface EventFilter<P extends Profile> {
  fromBlock: bigint;
  toBlock: bigint;
  address?: Address<P>;
  keys?: readonly (readonly Felt[])[];
  limit?: number;
  maxReceipts?: number;
  continuation?: EventCursor;
}

export interface ContractEvent<P extends Profile> {
  from: Address<P>;
  keys: readonly bigint[];
  data: readonly bigint[];
  transactionId: TransactionId<P>;
  height: bigint;
  receiptIndex: number;
  eventIndex: number;
}

export interface ProviderOptions {
  authority?: Hex;
  fetch?: typeof fetch;
  requestTimeoutMs?: number;
  responseLimit?: number;
}

export class Provider<P extends Profile> {
  readonly #url: URL;
  readonly #authority?: Hex;
  readonly #fetch: typeof fetch;
  readonly #timeout: number;
  readonly #maxResponse: number;

  private constructor(readonly network: Network<P>, endpoint: string | URL, options: ProviderOptions) {
    this.#url = new URL(endpoint);
    if (!["https:", "http:"].includes(this.#url.protocol) || this.#url.username || this.#url.password || this.#url.hash) {
      throw new TypeError("Expected an HTTP(S) RPC endpoint without credentials or fragment");
    }
    this.#authority = options.authority && hex(fromHex(options.authority, 48));
    this.#fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.#timeout = positiveInteger(options.requestTimeoutMs ?? 15_000, "request timeout");
    this.#maxResponse = positiveInteger(options.responseLimit ?? 16 * 1024 * 1024 + 4096, "response limit");
  }

  static async open<P extends Profile>(network: Network<P>, endpoint: string | URL, options: ProviderOptions = {}): Promise<Provider<P>> {
    const provider = new Provider(network, endpoint, options);
    await provider.getHead();
    return provider;
  }

  async getHead(): Promise<Head> {
    const result = object(await this.request("perseverance_getHead", {}));
    const authority = wireHex(result.authority_id, 48);
    if (wireHex(result.profile, 14) !== this.network.descriptor ||
        wireHex(result.genesis_id, 48) !== this.network.settings.genesis.toLowerCase()) throw new Error("Blakenet profile mismatch");
    if (this.#authority !== undefined && authority !== this.#authority) throw new Error("Blakenet authority mismatch");
    return {
      height: BigInt(count(result.height)),
      root: wireHex(result.state, 32),
      decision: wireHex(result.value, 48),
      authority,
    };
  }

  async submit(signed: Signed<P>, expectedHead?: Head): Promise<Submission<P>> {
    const record = this.network.exportRecord(signed);
    const id = this.network.inspect(record);
    if (id.hex !== signed.id.hex) throw new Error("Signed transaction ID mismatch");
    const expected = expectedHead && { ...expectedHead };
    const head = await this.getHead();
    if (expected) checkHead(expected, head);
    const result = object(await this.request("perseverance_submitTransaction", {
      parent: bare(head.decision),
      transaction: bare(hex(record)),
    }));
    const height = BigInt(count(result.height));
    const parent = wireHex(result.parent, 48);
    if (wireHex(result.transaction_id, 32) !== id.hex) throw new Error("RPC transaction ID mismatch");
    if (height !== head.height + 1n || parent !== head.decision) throw new Error("RPC submission parent mismatch");
    return { id, height, parent };
  }

  async getTransactionStatus(id: TransactionId<P>, beforeHeight?: bigint): Promise<Status<P>> {
    this.network.require(id, "transaction");
    const result = object(await this.request("perseverance_getTransactionStatus", {
      transaction_id: bare(id.hex),
      before_height: beforeHeight === undefined ? undefined : safeHeight(beforeHeight),
    }));
    switch (result.status) {
    case "pending":
    case "rejected": return { status: result.status, parentHeight: BigInt(count(result.parent_height)) };
    case "searching": return { status: "searching", beforeHeight: BigInt(count(result.before_height)) };
    case "unknown": return { status: "unknown" };
    case "included": return { status: "included", height: BigInt(count(result.height)), index: count(result.index),
      decision: wireHex(result.value, 48), receipt: this.parseReceipt(result.receipt, id) };
    default: throw new TypeError("Unrecognized Blakenet transaction status");
    }
  }

  async waitForTransaction(id: TransactionId<P>, options: { maxPolls?: number; intervalMs?: number } = {}): Promise<Extract<Status<P>, { status: "included" }>> {
    const polls = positiveInteger(options.maxPolls ?? 60, "poll count");
    const interval = count(options.intervalMs ?? 1_000);
    let before: bigint | undefined;
    for (let index = 0; index < polls; index++) {
      const outcome = await this.getTransactionStatus(id, before);
      if (outcome.status === "included") return outcome;
      if (outcome.status === "rejected") throw new Error("Blakenet transaction rejected");
      if (outcome.status === "searching") {
        if (before !== undefined && outcome.beforeHeight >= before) throw new Error("Invalid RPC archive continuation");
        before = outcome.beforeHeight;
        continue;
      }
      before = undefined;
      if (index + 1 < polls) await new Promise(resolve => setTimeout(resolve, interval));
    }
    throw new Error("Blakenet transaction wait timed out");
  }

  async getReceipt(height: bigint, index: number): Promise<Receipt<P> | null> {
    const result = await this.request("perseverance_getReceipt", { height: safeHeight(height), index: count(index) });
    return result === null ? null : this.parseReceipt(result);
  }

  /** Search receipt events over an explicit historical range and a bounded number of RPC reads. */
  async getEvents(filter: EventFilter<P>): Promise<{ events: ContractEvent<P>[]; continuation?: EventCursor }> {
    const first = safeHeight(filter.fromBlock);
    const last = safeHeight(filter.toBlock);
    if (first === 0 || last < first) throw new RangeError("Invalid event block range");
    const limit = positiveInteger(filter.limit ?? 100, "event limit");
    const maxReceipts = positiveInteger(filter.maxReceipts ?? 256, "receipt read limit");
    const address = filter.address && hex(this.network.require(filter.address, "address"));
    const keys = filter.keys?.map(group => group.map(feltValue)) ?? [];
    let height = filter.continuation ? safeHeight(filter.continuation.height) : first;
    let receiptIndex = count(filter.continuation?.receiptIndex ?? 0);
    let eventIndex = count(filter.continuation?.eventIndex ?? 0);
    if (height < first || height > last) throw new RangeError("Event continuation is outside the requested range");
    const events: ContractEvent<P>[] = [];
    const continuation = () => ({ height: BigInt(height), receiptIndex, eventIndex });
    for (let attempts = 0; height <= last && attempts < maxReceipts; attempts++) {
      const receipt = await this.getReceipt(BigInt(height), receiptIndex);
      if (receipt === null) {
        height++;
        receiptIndex = eventIndex = 0;
        continue;
      }
      for (; eventIndex < receipt.events.length; eventIndex++) {
        const event = object(receipt.events[eventIndex]);
        const emitter = this.network.address(feltValue(event.from_address));
        if (address !== undefined && emitter.hex !== address) continue;
        const eventKeys = parseFelts(event.keys);
        if (!keys.every((group, index) => group.length === 0 || group.some(key => key === eventKeys[index]))) continue;
        events.push({ from: emitter, keys: eventKeys, data: parseFelts(event.data), transactionId: receipt.id,
          height: BigInt(height), receiptIndex, eventIndex });
        if (events.length === limit) {
          eventIndex++;
          return { events, continuation: continuation() };
        }
      }
      receiptIndex++;
      eventIndex = 0;
    }
    return height > last ? { events } : { events, continuation: continuation() };
  }

  async getStorageProof(head: Head, owner: Address<P>, keys: readonly Slot<P>[]): Promise<Uint8Array<ArrayBuffer>> {
    if (keys.length < 1 || keys.length > 64) throw new RangeError("Expected between 1 and 64 storage keys");
    const result = await this.request("perseverance_getStateProof", {
      ...blockReference(head),
      query: { storage: bare(hex(this.network.require(owner, "address"))) },
      keys: keys.map(key => bare(hex(this.network.require(key, "slot")))),
    });
    return fromHex(string(result));
  }

  async getStorageAt(head: Head, checkpoint: TrustedCheckpoint, owner: Address<P>, slot: Slot<P>): Promise<bigint | null> {
    return (await this.verifiedStorage(head, checkpoint, owner, slot)).value;
  }

  async getNonce(head: Head, checkpoint: TrustedCheckpoint, owner: Address<P>): Promise<bigint> {
    const { nonce } = await this.verifiedStorage(head, checkpoint, owner, this.network.storageSlot(0n));
    if (nonce === null) throw new Error("Blakenet account absent at checkpoint");
    return nonce;
  }

  async getClass(head: Head, source: SourceId<P>, maxBytes = 4 * 1024 * 1024): Promise<Uint8Array<ArrayBuffer>> {
    this.network.require(source, "source");
    const bytes = await this.archive("perseverance_getClassData", head, { key: bare(source.hex), kind: "source" }, maxBytes);
    if (this.network.sourceId(bytes).hex !== source.hex) throw new Error("Class source ID mismatch");
    return bytes;
  }

  async getCompiledClass(head: Head, source: SourceId<P>, compiled: CompiledId<P>, maxBytes = 4 * 1024 * 1024): Promise<Uint8Array<ArrayBuffer>> {
    this.network.require(source, "source");
    this.network.require(compiled, "compiled");
    const bytes = await this.archive("perseverance_getClassData", head, { key: bare(source.hex), kind: "executable" }, maxBytes);
    if (this.network.compiledId(bytes).hex !== compiled.hex) throw new Error("Compiled class ID mismatch");
    return bytes;
  }

  async getClassProof(head: Head, source: SourceId<P>): Promise<Uint8Array<ArrayBuffer>> {
    const key = this.network.require(source, "source");
    const result = await this.request("perseverance_getStateProof", {
      ...blockReference(head), query: "classes", keys: [bare(hex(key))],
    });
    return fromHex(string(result));
  }

  async getVerifiedClass(head: Head, checkpoint: TrustedCheckpoint, source: SourceId<P>, maxBytes = 4 * 1024 * 1024): Promise<ClassArtifacts<P>> {
    checkCheckpoint(head, checkpoint);
    const witness = await this.getClassProof(head, source);
    const sierra = await this.getClass(head, source, maxBytes);
    const casm = await this.archive("perseverance_getClassData", head, { key: bare(source.hex), kind: "executable" }, maxBytes);
    const compiled = this.network.verifyClass(checkpoint, source, witness, sierra, casm);
    return { source, compiled, sierra, casm };
  }

  async getClassAt(head: Head, checkpoint: TrustedCheckpoint, owner: Address<P>, maxBytes = 4 * 1024 * 1024): Promise<ClassArtifacts<P>> {
    checkCheckpoint(head, checkpoint);
    const witness = await this.getStorageProof(head, owner, [this.network.storageSlot(0n)]);
    const source = this.network.verifyOwnerClass(checkpoint, owner, witness);
    if (!source) throw new Error("Blakenet contract absent at checkpoint");
    return this.getVerifiedClass(head, checkpoint, source, maxBytes);
  }

  async getBlockData(head: Head, part: "payload" | "package", maxBytes = 16 * 1024 * 1024): Promise<Uint8Array<ArrayBuffer>> {
    return this.archive("perseverance_getBlockData", head, { part }, maxBytes);
  }

  async getCertificate(head: Head): Promise<Uint8Array<ArrayBuffer>> {
    if (!this.#authority) throw new Error("Missing independently trusted authority pin");
    return fromHex(string(await this.request("perseverance_getCertificate", {
      ...blockReference(head),
      authority: bare(this.#authority),
    })));
  }

  /** Verify the reported head against the independently pinned static consensus authority. */
  async getCertifiedHead(genesis: GenesisFrames): Promise<{ head: Head; checkpoint: CertifiedCheckpoint<P> }> {
    if (!this.#authority) throw new Error("Missing independently trusted authority pin");
    const head = await this.getHead();
    if (head.height === 0n) throw new Error("Genesis has no decision certificate");
    const [archive, certificate] = await Promise.all([this.getBlockData(head, "package", 2 * 1024 * 1024), this.getCertificate(head)]);
    const checkpoint = this.network.verifyCertificate(this.#authority, genesis, archive, certificate);
    checkCheckpoint(head, checkpoint);
    return { head, checkpoint };
  }

  private async verifiedStorage(head: Head, checkpoint: TrustedCheckpoint, owner: Address<P>, slot: Slot<P>) {
    checkCheckpoint(head, checkpoint);
    return this.network.verifyStorage(checkpoint, owner, slot, await this.getStorageProof(head, owner, [slot]));
  }

  private parseReceipt(input: unknown, expectedId?: TransactionId<P>): Receipt<P> {
    const raw = object(input);
    const id = this.network.transactionId(wireHex(raw.transaction_id, 32));
    if (expectedId && id.hex !== expectedId.hex) throw new Error("RPC receipt ID mismatch");
    const execution = Object.entries(object(raw.execution));
    if (execution.length !== 1) throw new TypeError("Invalid Blakenet receipt execution");
    const [kind, body] = execution[0]!;
    const result = object(body);
    const outcome = result.execution_result;
    const revertReason = outcome === "Succeeded" ? undefined : string(object(object(outcome).Reverted).reason);
    if (!Array.isArray(result.events)) throw new TypeError("Invalid Blakenet receipt events");
    return { id, kind, reverted: revertReason !== undefined, revertReason, events: result.events, raw };
  }

  private async archive(method: string, head: Head, part: Json, maxBytes: number): Promise<Uint8Array<ArrayBuffer>> {
    positiveInteger(maxBytes, "archive byte limit");
    const pageSize = 65_536;
    let output: Uint8Array<ArrayBuffer> | undefined;
    let offset = 0;
    do {
      const page = object(await this.request(method, { ...blockReference(head), ...part, offset, length: pageSize }));
      const total = count(page.total);
      if (total > maxBytes || total < offset || count(page.offset) !== offset || (output && total !== output.length)) {
        throw new Error("Invalid RPC archive page");
      }
      output ??= new Uint8Array(total);
      const bytes = fromHex(string(page.bytes), Math.min(total - offset, pageSize));
      output.set(bytes, offset);
      offset += bytes.length;
    } while (offset < output.length);
    return output;
  }

  private async request(method: string, params: Json): Promise<unknown> {
    const signal = AbortSignal.timeout(this.#timeout);
    const response = await this.#fetch(this.#url, {
      method: "POST", headers: { "content-type": "application/json" }, redirect: "error", signal,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Blakenet HTTP status ${response.status}`);
    }
    const result = object(JSON.parse(await limitedText(response, this.#maxResponse)));
    if (result.jsonrpc !== "2.0" || result.id !== 1 || Object.hasOwn(result, "result") === Object.hasOwn(result, "error")) {
      throw new Error("Invalid JSON-RPC envelope");
    }
    if (Object.hasOwn(result, "error")) {
      const error = object(result.error);
      if (!Number.isSafeInteger(error.code)) throw new TypeError("Invalid JSON-RPC error code");
      throw new RpcError(error.code as number, string(error.message), error.data);
    }
    return result.result;
  }
}

export class Account<P extends Profile> {
  constructor(readonly provider: Provider<P>, readonly address: Address<NoInfer<P>>, private readonly signer: Signer<NoInfer<P>>) {
    provider.network.require(address, "address");
  }

  async execute(calls: readonly Call<P>[], options: AccountOptions): Promise<Submission<P>> {
    const planned = options.checkpoint === undefined ? calls : calls.map(call => ({ ...call, calldata: call.calldata?.slice() }));
    return this.authorize(options, tx => this.provider.network.prepareInvoke(this.address, planned, tx));
  }

  async declare(sierra: Uint8Array, casm: Uint8Array, options: AccountOptions): Promise<Submission<P> & { source: SourceId<P>; compiled: CompiledId<P> }> {
    const net = this.provider.network;
    const sourceBytes = options.checkpoint === undefined ? sierra : new Uint8Array(sierra);
    const executableBytes = options.checkpoint === undefined ? casm : new Uint8Array(casm);
    const source = net.sourceId(sourceBytes);
    const compiled = net.compiledId(executableBytes);
    const submission = await this.authorize(options, tx => net.prepareDeclare(this.address, sourceBytes, executableBytes, tx));
    return { ...submission, source, compiled };
  }

  async deploy(source: SourceId<P>, salt: Felt, constructor: readonly Felt[], options: AccountOptions, unique = false): Promise<Submission<P> & { address: Address<P> }> {
    const net = this.provider.network;
    const address = net.deriveAddress(source, salt, constructor, unique ? this.address : net.address(0n));
    const submission = await this.execute([net.deployment(source, salt, constructor, unique)], options);
    return { ...submission, address };
  }

  async deployAccount(source: SourceId<P>, salt: Felt, constructor: readonly Felt[], options: TransactionOptions): Promise<Submission<P>> {
    return this.send(this.provider.network.prepareDeployAccount(this.address, source, salt, constructor, options));
  }

  async upgrade(address: Address<P>, entrypoint: string, source: SourceId<P>, options: AccountOptions): Promise<Submission<P>> {
    return this.execute([this.provider.network.upgrade(address, entrypoint, source)], options);
  }

  private async authorize(options: AccountOptions, prepare: (tx: TransactionOptions) => Prepared<P>): Promise<Submission<P>> {
    if (options.checkpoint === undefined) return this.send(prepare(options));
    if (options.nonce !== undefined) throw new TypeError("Choose a checkpoint or an explicit nonce");
    const checkpoint = { ...options.checkpoint };
    const tip = options.tip;
    const bounds = { l1Gas: { ...options.bounds.l1Gas }, l1DataGas: { ...options.bounds.l1DataGas }, l2Gas: { ...options.bounds.l2Gas } };
    const head = await this.provider.getHead();
    const nonce = await this.provider.getNonce(head, checkpoint, this.address);
    return this.send(prepare({ nonce, bounds, tip }), head);
  }

  private async send(prepared: Prepared<P>, parent?: Head): Promise<Submission<P>> {
    const head = await this.provider.getHead();
    if (parent) checkHead(parent, head);
    const signature = await this.signer.sign(prepared.id);
    return this.provider.submit(this.provider.network.attachSignature(prepared, signature), parent);
  }
}

function object(value: unknown): Json {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new TypeError("Expected an RPC object");
  return value as Json;
}

function string(value: unknown): string {
  if (typeof value !== "string") throw new TypeError("Expected an RPC string");
  return value;
}

function feltValue(value: unknown): bigint {
  if (typeof value !== "bigint" && (typeof value !== "string" || !/^0x[0-9a-f]+$/i.test(value))) {
    throw new TypeError("Expected a felt hexadecimal string");
  }
  const felt = BigInt(value);
  if (felt < 0n || felt >= (1n << 251n) + (17n << 192n) + 1n) throw new RangeError("Invalid felt value");
  return felt;
}

function parseFelts(values: unknown): bigint[] {
  if (!Array.isArray(values)) throw new TypeError("Expected a list of felt words");
  return values.map(feltValue);
}

function count(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new RangeError("Expected a safe nonnegative integer");
  return value;
}

function positiveInteger(value: number, name: string): number {
  if (!count(value)) throw new RangeError(`Expected positive ${name}`);
  return value;
}

function safeHeight(value: bigint): number {
  return count(Number(value));
}

function wireHex(value: unknown, bytes: number): Hex {
  return hex(fromHex(string(value), bytes));
}

function bare(value: Hex): string { return value.slice(2); }

function blockReference(head: Head) {
  return { height: safeHeight(head.height), value: bare(wireHex(head.decision, 48)) };
}

function checkCheckpoint(head: Head, checkpoint: TrustedCheckpoint): void {
  if (head.height !== checkpoint.height || head.root !== wireHex(checkpoint.root, 32) ||
      (checkpoint.decision !== undefined && head.decision !== wireHex(checkpoint.decision, 48))) {
    throw new Error("State proof checkpoint mismatch");
  }
}

function checkHead(expected: Head, observed: Head): void {
  if (expected.height !== observed.height || expected.decision !== observed.decision ||
      expected.root !== observed.root || expected.authority !== observed.authority) throw new HeadChangedError(expected, observed);
}

async function limitedText(response: Response, limit: number): Promise<string> {
  if (!response.body) throw new Error("Missing RPC response body");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const chunks: string[] = [];
  let size = 0;
  try {
    while (true) {
      const read = await reader.read();
      if (read.done) break;
      size += read.value.byteLength;
      if (size > limit) throw new Error("RPC response exceeds byte limit");
      chunks.push(decoder.decode(read.value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return chunks.join("");
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally { reader.releaseLock(); }
}

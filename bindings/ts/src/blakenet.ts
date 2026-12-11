import { Codec } from "./abi.js";

export type Hex = `0x${string}`;
export type Suite = "blake2s" | "blake3";
export type Felt = bigint | Hex;
const p = (1n << 251n) + (17n << 192n) + 1n;
const width = 32;
const encoder = new TextEncoder();
const empty = new Uint8Array();
const hexPairs = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));

export interface Profile<S extends Suite = Suite, G extends Hex = Hex> {
  readonly suite: S;
  readonly genesis: G;
}

export function profile<const S extends Suite, const G extends Hex>(suite: S, genesis: G): Profile<S, G> {
  if (suite !== "blake2s" && suite !== "blake3") throw new TypeError("Unsupported suite");
  fromHex(genesis, 48);
  return Object.freeze({ suite, genesis });
}

const tag = Symbol("blakenet value");
type Value<P extends Profile, K extends string> = Readonly<{
  hex: Hex;
  [tag]: { readonly profile: P; readonly kind: K };
}>;
export type Address<P extends Profile> = Value<P, "address">;
export type Slot<P extends Profile> = Value<P, "slot">;
export type SourceId<P extends Profile> = Value<P, "source">;
export type CompiledId<P extends Profile> = Value<P, "compiled">;
export type TransactionId<P extends Profile> = Value<P, "transaction">;
export type Call<P extends Profile> = { to: Address<P>; entrypoint: string | bigint; calldata?: readonly Felt[] };
export type Bound = { amount: bigint; price: bigint };
export interface TransactionOptions {
  nonce: Felt;
  bounds: { l1Gas: Bound; l1DataGas: Bound; l2Gas: Bound };
  tip?: bigint;
}
export interface TrustedCheckpoint { height: bigint; root: Hex; decision?: Hex }
export interface GenesisFrames { readonly native: Uint8Array; readonly consensus: Uint8Array }
const checkpointProfile = Symbol("certified checkpoint profile");
export type CertifiedCheckpoint<P extends Profile> = Readonly<TrustedCheckpoint & {
  decision: Hex;
  [checkpointProfile]: P;
}>;

// Rejection bytes from sz_check_executable, indexed by wire code.
const executableRejections = [undefined, "CasmTextBound", "BytecodeWordBound", "SegmentTableBound", "HintTableBound",
  "EntrypointTableBound", "InvalidCasm", "NonCanonicalCasm", "UnsupportedCompiler", "InvalidBytecodeWord",
  "InvalidSegmentTable", "InvalidHintTable", "UnsupportedHint", "UnsupportedHintOperand", "HintMirrorMismatch",
  "InvalidEntrypoint", "UnsupportedEntrypoint", "UnsupportedBuiltin", "MissingEntrypoint"] as const;
export type ExecutableRejection = Exclude<(typeof executableRejections)[number], undefined>;

export class ExecutableAdmissionError extends Error {
  constructor(public readonly reason: ExecutableRejection) {
    super(`Strict Blakenet executable rejected (${reason})`);
    this.name = "ExecutableAdmissionError";
  }
}

export interface ExecutableImage {
  readonly entryOffset: number;
  readonly bytecodeWords: number;
  readonly hasSyscallHints: boolean;
}

const preparedTag = Symbol("prepared transaction");
export type Prepared<P extends Profile> = Readonly<{
  id: TransactionId<P>;
  [preparedTag]: { readonly frame: Uint8Array; readonly sierra: Uint8Array };
}>;
const signedTag = Symbol("signed transaction");
export type Signed<P extends Profile> = Readonly<{
  id: TransactionId<P>;
  [signedTag]: Uint8Array;
}>;

export class Network<P extends Profile> {
  readonly settings: P;
  readonly #suite: number;
  readonly #genesis: Uint8Array;

  constructor(private readonly codec: Codec, settings: P) {
    this.settings = Object.freeze({ ...settings });
    const checked = profile(this.settings.suite, this.settings.genesis);
    this.#suite = checked.suite === "blake3" ? 1 : 2;
    this.#genesis = fromHex(checked.genesis, 48);
  }

  get descriptor(): Hex {
    return hex(this.codec.scope(mem => mem.fixed("sz_descriptor", 14, this.#suite)));
  }

  address(value: Felt): Address<P> {
    return this.wrap(uint(value, width, 1n << 251n), "address");
  }

  storageSlot(value: Felt): Slot<P> {
    return this.wrap(uint(value, width, 1n << 250n), "slot");
  }

  transactionId(bytes: Hex): TransactionId<P> {
    return this.wrap(fromHex(bytes, width), "transaction");
  }

  sourceId(sierra: Uint8Array): SourceId<P> {
    return this.wrap(this.artifact(sierra, 1), "source");
  }

  compiledId(casm: Uint8Array): CompiledId<P> {
    return this.wrap(this.artifact(casm, 2), "compiled");
  }

  slot(member: string, keys: readonly Felt[] = []): Slot<P> {
    const name = encoder.encode(member);
    const fields = encodeFelts(keys);
    return this.wrap(this.codec.scope(mem =>
      mem.fixed("sz_slot", width, this.#suite, mem.copy(name), name.length, mem.copy(fields), fields.length)), "slot");
  }

  deriveAddress(source: SourceId<P>, salt: Felt, constructor: readonly Felt[] = [], deployer = this.address(0n)): Address<P> {
    const compiled = encodeFelts(constructor);
    return this.wrap(this.codec.scope(mem =>
      mem.fixed("sz_address", width, this.#suite, mem.copy(this.require(deployer, "address")),
        mem.copy(this.require(source, "source")), mem.copy(felt(salt)), mem.copy(compiled), compiled.length)), "address");
  }

  selector(name: string): bigint {
    const text = encoder.encode(name);
    return integer(this.codec.scope(mem => mem.fixed("sz_selector", width, mem.copy(text), text.length)));
  }

  /** Check the compiler-exact CASM image for a declared external entrypoint. */
  checkExecutable(casm: Uint8Array, entrypoint: string | bigint): ExecutableImage {
    const entry = felt(typeof entrypoint === "string" ? this.selector(entrypoint) : entrypoint);
    const result = this.codec.scope(mem => mem.fixed("sz_check_executable", 6,
      mem.copy(casm), casm.length, mem.copy(entry)));
    const report = new DataView(result.buffer, result.byteOffset, result.byteLength);
    const code = report.getUint8(0);
    if (code !== 0) {
      const reason = executableRejections[code];
      if (!reason) throw new Error(`Unknown executable rejection ${code}`);
      throw new ExecutableAdmissionError(reason);
    }
    return { entryOffset: report.getUint16(2), bytecodeWords: report.getUint16(4), hasSyscallHints: report.getUint8(1) !== 0 };
  }

  prepareInvoke(sender: Address<P>, calls: readonly Call<P>[], tx: TransactionOptions): Prepared<P> {
    const frameCalls = this.encodeCalls(calls);
    return this.prepare(sender, tx, 5, frameCalls);
  }

  prepareDeclare(sender: Address<P>, sierra: Uint8Array, casm: Uint8Array, tx: TransactionOptions): Prepared<P> {
    return this.prepare(sender, tx, 6, new Uint8Array(sierra), casm);
  }

  prepareDeployAccount(sender: Address<P>, source: SourceId<P>, salt: Felt, constructor: readonly Felt[], tx: TransactionOptions): Prepared<P> {
    return this.prepare(sender, tx, 7, join([this.require(source, "source"), felt(salt), encodeFelts(constructor)]));
  }

  deployment(source: SourceId<P>, salt: Felt, constructor: readonly Felt[] = [], unique = false): Call<P> {
    const code = this.require(source, "source");
    const args = encodeFelts(constructor);
    const result = this.codec.scope(mem =>
      mem.variable("sz_deploy_calldata", [this.#suite, mem.copy(code), mem.copy(felt(salt)),
        Number(unique), mem.copy(args), args.length], 6 * 32 + args.length));
    return { to: this.address(integer(encoder.encode("PVID_UDC"))), entrypoint: "deploy", calldata: decodeWords(result) };
  }

  upgrade(address: Address<P>, entrypoint: string, source: SourceId<P>): Call<P> {
    this.require(address, "address");
    const id = this.require(source, "source");
    return { to: address, entrypoint, calldata: decodeWords(this.codec.scope(mem =>
      mem.fixed("sz_upgrade_calldata", 128, this.#suite, mem.copy(id)))) };
  }

  attachSignature(prepared: Prepared<P>, signature: Uint8Array): Signed<P> {
    const id = this.require(prepared.id, "transaction");
    const { frame, sierra } = prepared[preparedTag];
    const record = this.codec.scope(mem =>
      mem.variable("sz_finish", [this.#suite, mem.copy(this.#genesis), mem.copy(frame),
        frame.length, mem.copy(signature), signature.length, mem.copy(sierra), sierra.length],
      frame.length + signature.length + sierra.length + 22));
    if (this.inspect(record).hex !== hex(id)) throw new Error("Signed record ID differs from prepared ID");
    return Object.freeze({ id: prepared.id, [signedTag]: record });
  }

  inspect(record: Uint8Array): TransactionId<P> {
    return this.wrap(this.codec.scope(mem => mem.fixed("sz_inspect", width, this.#suite, mem.copy(this.#genesis),
      mem.copy(record), record.length)), "transaction");
  }

  exportRecord(signed: Signed<P>): Uint8Array<ArrayBuffer> {
    this.require(signed.id, "transaction");
    return new Uint8Array(signed[signedTag]);
  }

  verifyCertificate(authority: Hex, genesis: GenesisFrames, archive: Uint8Array, certificate: Uint8Array): CertifiedCheckpoint<P> {
    const result = this.codec.scope(mem => mem.fixed("sz_verify_checkpoint", 88, this.#suite,
      mem.copy(this.#genesis), mem.copy(fromHex(authority, 48)), mem.copy(genesis.native), genesis.native.length,
      mem.copy(genesis.consensus), genesis.consensus.length, mem.copy(archive), archive.length,
      mem.copy(certificate), certificate.length));
    return Object.freeze({ height: integer(result.subarray(0, 8)), decision: hex(result.subarray(8, 56)),
      root: hex(result.subarray(56)), [checkpointProfile]: this.settings });
  }

  verifyStorage(checkpoint: TrustedCheckpoint, owner: Address<P>, slot: Slot<P>, witness: Uint8Array): { nonce: bigint | null; value: bigint | null } {
    this.checkCheckpointProfile(checkpoint);
    const result = this.codec.scope(mem => mem.fixed("sz_verify_storage", 65, this.#suite,
      mem.copy(this.#genesis), mem.copy(uint(checkpoint.height, 8)), mem.copy(fromHex(checkpoint.root, width)),
      mem.copy(this.require(owner, "address")), mem.copy(this.require(slot, "slot")), mem.copy(witness), witness.length));
    const flags = result[0]!;
    return { nonce: flags & 1 ? integer(result.slice(1, 33)) : null, value: flags & 2 ? integer(result.slice(33)) : null };
  }

  /** Authenticate the contract's source and up to 64 storage values in slot order. */
  verifyStorageValues(checkpoint: TrustedCheckpoint, owner: Address<P>, slots: readonly Slot<P>[], witness: Uint8Array): {
    source: SourceId<P> | null; values: readonly (bigint | null)[];
  } {
    this.checkCheckpointProfile(checkpoint);
    if (slots.length < 1 || slots.length > 64) throw new RangeError("Expected between 1 and 64 storage keys");
    const keys = new Uint8Array(slots.length * width);
    for (const [i, slot] of slots.entries()) keys.set(this.require(slot, "slot"), i * width);
    const rowWidth = 1 + width;
    const size = rowWidth * (1 + slots.length);
    const result = this.codec.scope(mem => {
      const out = mem.alloc(size);
      mem.checked("sz_verify_storage_values", this.#suite,
        mem.copy(this.#genesis), mem.copy(uint(checkpoint.height, 8)), mem.copy(fromHex(checkpoint.root, width)),
        mem.copy(this.require(owner, "address")), mem.copy(keys), keys.length, mem.copy(witness), witness.length,
        out, size);
      return mem.output(out, size);
    });
    const source = result[0] ? this.wrap(result.subarray(1, rowWidth), "source") : null;
    const values = slots.map((_, i) => {
      const offset = (i + 1) * rowWidth;
      return result[offset] ? integer(result.subarray(offset + 1, offset + rowWidth)) : null;
    });
    return { source, values };
  }

  verifyOwnerClass(checkpoint: TrustedCheckpoint, owner: Address<P>, witness: Uint8Array): SourceId<P> | null {
    this.checkCheckpointProfile(checkpoint);
    const result = this.codec.scope(mem => mem.fixed("sz_verify_owner", 33, this.#suite,
      mem.copy(this.#genesis), mem.copy(uint(checkpoint.height, 8)), mem.copy(fromHex(checkpoint.root, width)),
      mem.copy(this.require(owner, "address")), mem.copy(witness), witness.length));
    return result[0] ? this.wrap(result.subarray(1), "source") : null;
  }

  verifyClass(checkpoint: TrustedCheckpoint, source: SourceId<P>, witness: Uint8Array, sierra: Uint8Array, casm: Uint8Array): CompiledId<P> {
    this.checkCheckpointProfile(checkpoint);
    const id = this.require(source, "source");
    const result = this.codec.scope(mem => mem.fixed("sz_verify_class", width, this.#suite,
      mem.copy(this.#genesis), mem.copy(uint(checkpoint.height, 8)), mem.copy(fromHex(checkpoint.root, width)),
      mem.copy(id), mem.copy(witness), witness.length, mem.copy(sierra), sierra.length, mem.copy(casm), casm.length));
    return this.wrap(result, "compiled");
  }

  require<K extends string>(value: Value<P, K>, kind: K): Uint8Array<ArrayBuffer> {
    const marker = value[tag];
    if (!marker || marker.kind !== kind || marker.profile.suite !== this.settings.suite ||
        marker.profile.genesis.toLowerCase() !== this.settings.genesis.toLowerCase()) throw new TypeError("Blakenet profile or value kind mismatch");
    return fromHex(value.hex, width);
  }

  private wrap<K extends string>(bytes: Uint8Array, kind: K): Value<P, K> {
    return Object.freeze({ hex: hex(bytes), [tag]: Object.freeze({ profile: this.settings, kind }) });
  }

  private checkCheckpointProfile(checkpoint: TrustedCheckpoint): void {
    const settings = (checkpoint as Partial<CertifiedCheckpoint<Profile>>)[checkpointProfile];
    if (settings && (settings.suite !== this.settings.suite ||
        settings.genesis.toLowerCase() !== this.settings.genesis.toLowerCase())) throw new TypeError("Blakenet checkpoint profile mismatch");
  }

  private artifact(bytes: Uint8Array, role: number): Uint8Array<ArrayBuffer> {
    return this.codec.scope(mem => mem.fixed("sz_artifact", width, this.#suite, role, mem.copy(bytes), bytes.length));
  }

  private prepare(sender: Address<P>, tx: TransactionOptions, role: number, data: Uint8Array, extra: Uint8Array = empty): Prepared<P> {
    const bindings = join([this.require(sender, "address"), felt(tx.nonce),
      ...[tx.bounds.l1Gas, tx.bounds.l1DataGas, tx.bounds.l2Gas].flatMap(bound => [uint(bound.amount, 8), uint(bound.price, 16)]),
      uint(tx.tip ?? 0n, 8)]);
    const sierra = role === 6 ? data : empty;
    const { frame, id } = this.codec.scope(mem => {
      const digest = mem.alloc(width);
      const frame = mem.variable("sz_prepare", [this.#suite, mem.copy(this.#genesis), mem.copy(bindings),
        role, mem.copy(data), data.length, mem.copy(extra), extra.length, digest],
      role === 6 ? 293 : 256 + data.length);
      return { frame, id: this.wrap(mem.output(digest, width), "transaction") };
    });
    return Object.freeze({ id, [preparedTag]: Object.freeze({ frame, sierra }) });
  }

  private encodeCalls(calls: readonly Call<P>[]): Uint8Array<ArrayBuffer> {
    const parts = calls.flatMap(call => {
      const calldata = call.calldata ?? [];
      return [this.require(call.to, "address"), felt(typeof call.entrypoint === "string" ?
        this.selector(call.entrypoint) : call.entrypoint), uint(BigInt(calldata.length), 4), encodeFelts(calldata)];
    });
    const bytes = join(parts);
    return this.codec.scope(mem => mem.variable("sz_calls",
      [this.#suite, mem.copy(bytes), bytes.length], 32 + bytes.length + 28 * calls.length));
  }
}

export interface Signer<P extends Profile> { sign(id: TransactionId<P>): Uint8Array | Promise<Uint8Array> }

export class FalconExternalSigner<P extends Profile> implements Signer<P> {
  readonly #packedKey: Uint8Array;
  readonly #calldata: bigint[];

  constructor(private readonly codec: Codec, private readonly network: Network<P>, publicKey: Uint8Array,
    private readonly signDigest: Signer<P>["sign"]) {
    const words = this.codec.scope(mem => mem.fixed("sz_falcon_constructor", 960, mem.copy(publicKey), publicKey.length));
    this.#packedKey = words.subarray(width);
    this.#calldata = decodeWords(words);
  }

  constructorCalldata(): bigint[] {
    return this.#calldata.slice();
  }

  async sign(id: TransactionId<P>): Promise<Uint8Array<ArrayBuffer>> {
    const digest = this.network.require(id, "transaction");
    const signature = new Uint8Array(await this.signDigest(id));
    this.codec.scope(mem => mem.checked("sz_falcon_verify", mem.copy(this.#packedKey), this.#packedKey.length,
      mem.copy(digest), mem.copy(signature), signature.length));
    return signature;
  }
}

export class P256Signer<P extends Profile> implements Signer<P> {
  readonly #secret: Uint8Array;
  #destroyed = false;

  constructor(private readonly codec: Codec, private readonly network: Network<P>, secret: Uint8Array) {
    if (secret.length !== 32) throw new RangeError("Expected a 32-byte P-256 secret");
    this.#secret = new Uint8Array(secret);
    try { this.constructorCalldata(); } catch (err) { this.destroy(); throw err; }
  }

  constructorCalldata(): bigint[] {
    this.active();
    return decodeWords(this.codec.scope(mem => mem.fixed("sz_p256_constructor", 128, mem.copy(this.#secret, true))));
  }

  sign(id: TransactionId<P>): Uint8Array<ArrayBuffer> {
    this.active();
    const digest = this.network.require(id, "transaction");
    const entropy = crypto.getRandomValues(new Uint8Array(32));
    try {
      return this.codec.scope(mem => mem.fixed("sz_p256_sign", 70,
        mem.copy(this.#secret, true), mem.copy(digest), mem.copy(entropy, true)));
    } finally { entropy.fill(0); }
  }

  destroy(): void {
    this.#secret.fill(0);
    this.#destroyed = true;
  }

  private active(): void {
    if (this.#destroyed) throw new Error("P-256 signer is destroyed");
  }
}

export function hex(bytes: Uint8Array): Hex {
  const direct = (bytes as Uint8Array & { toHex?: () => string }).toHex;
  if (direct) return `0x${direct.call(bytes)}`;
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16_384) {
    chunks.push(Array.from(bytes.subarray(offset, offset + 16_384), byte => hexPairs[byte]).join(""));
  }
  return `0x${chunks.join("")}`;
}

export function fromHex(data: string, size?: number): Uint8Array<ArrayBuffer> {
  const text = data.startsWith("0x") ? data.slice(2) : data;
  if (!/^[0-9a-f]*$/i.test(text) || text.length % 2 || (size !== undefined && text.length !== size * 2)) {
    throw new TypeError("Invalid hexadecimal byte string");
  }
  const bytes = new Uint8Array(text.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function uint(value: Felt, size: number, limit = 1n << BigInt(8 * size)): Uint8Array<ArrayBuffer> {
  if (typeof value !== "bigint" && (typeof value !== "string" || !/^0x[0-9a-f]+$/i.test(value))) throw new TypeError("Expected bigint or hex");
  let number = BigInt(value);
  if (number < 0n || number >= limit) throw new RangeError("Integer outside canonical range");
  const out = new Uint8Array(size);
  for (let i = size - 1; i >= 0; i--, number >>= 8n) out[i] = Number(number & 255n);
  return out;
}

function felt(value: Felt): Uint8Array<ArrayBuffer> { return uint(value, width, p); }

function integer(bytes: Uint8Array): bigint {
  return BigInt(hex(bytes));
}

function decodeWords(bytes: Uint8Array): bigint[] {
  const fields: bigint[] = [];
  for (let i = 0; i < bytes.length; i += width) fields.push(integer(bytes.slice(i, i + width)));
  return fields;
}

export function encodeFelts(values: readonly Felt[]): Uint8Array<ArrayBuffer> { return join(values.map(felt)); }

function join(values: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(values.reduce((sum, value) => sum + value.length, 0));
  let offset = 0;
  for (const value of values) {
    bytes.set(value, offset);
    offset += value.length;
  }
  return bytes;
}

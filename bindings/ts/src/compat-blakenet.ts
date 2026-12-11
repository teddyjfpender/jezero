import { CallData, hash, type Abi, type BigNumberish, type BlockIdentifier, type Call, type CallOptions, type CallResult, type CommonContractOptions, type RawArgs, type RawArgsArray, type ResourceBoundsBN } from "starknet";
import { type Codec } from "./abi.js";
import { type GenesisFrames, type Hex, Network, P256Signer, type Profile, type Signer, type TrustedCheckpoint, fromHex } from "./blakenet.js";
import { Account as NativeAccount, Provider as NativeProvider, type Head, type ProviderOptions } from "./provider.js";

export interface BlakenetConfig<P extends Profile> {
  readonly profile: P;
  readonly codec: Codec;
  readonly authority: Hex;
  readonly genesisFrames: GenesisFrames;
  readonly genesisStateRoot?: Hex;
  readonly resourceBounds?: ResourceBoundsBN;
}

export interface BlakenetProviderOptions<P extends Profile> extends Omit<ProviderOptions, "authority"> {
  nodeUrl: string;
  blakenet: BlakenetConfig<P>;
}

declare const transactionBrand: unique symbol;
export type BlakenetTransactionHash<P extends Profile> = Hex & { readonly [transactionBrand]: P };
type InvokeResponse<P extends Profile> = { transaction_hash: BlakenetTransactionHash<P> };

// Exact role-1 IDs of the pinned Perseverance genesis fee tokens.
const feeTokenSources = {
  blake2s: "0xe142428fb7e407bb06e038e5d70ad395ce29cd815f9c8e8829c3e4b4337bf41a",
  blake3: "0xf46cbc4d1c08352d89502b2fb26d638f8c00ee492c535f8006c868aec12ffa2f",
} as const;
const balanceSelectors = new Set([hash.getSelectorFromName("balanceOf"), hash.getSelectorFromName("balance_of")].map(BigInt));

export class UnsupportedBlakenetOperation extends Error {
  constructor(operation: string) {
    super(`${operation} is unavailable on strict Blakenet`);
    this.name = "UnsupportedBlakenetOperation";
  }
}

export class BlakenetRpcProvider<P extends Profile> {
  readonly network: Network<P>;
  readonly codec: Codec;
  readonly #options: BlakenetProviderOptions<P>;
  readonly #frames: GenesisFrames;
  readonly #genesisRoot?: Hex;
  readonly #bounds?: ReturnType<typeof bounds>;
  #connection?: Promise<NativeProvider<P>>;

  constructor(options: BlakenetProviderOptions<P>) {
    const config = options.blakenet;
    this.codec = config.codec;
    this.network = new Network(this.codec, config.profile);
    this.#options = { ...options, blakenet: { ...config } };
    this.#frames = { native: new Uint8Array(config.genesisFrames.native), consensus: new Uint8Array(config.genesisFrames.consensus) };
    this.#genesisRoot = config.genesisStateRoot;
    fromHex(config.authority, 48);
    if (this.#genesisRoot !== undefined) fromHex(this.#genesisRoot, 32);
    this.#bounds = config.resourceBounds === undefined ? undefined : bounds(config.resourceBounds);
  }

  open(): Promise<NativeProvider<P>> {
    const { nodeUrl, blakenet, ...options } = this.#options;
    return this.#connection ??= NativeProvider.open(this.network, nodeUrl, { ...options, authority: blakenet.authority })
      .catch((error: unknown) => { this.#connection = undefined; throw error; });
  }

  async getBlockNumber(): Promise<number> {
    return Number((await (await this.open()).getHead()).height);
  }

  async getStorageAt(address: BigNumberish, key: BigNumberish, blockIdentifier: "latest" = "latest"): Promise<Hex> {
    latest(blockIdentifier);
    const { provider, head, checkpoint } = await this.checkpoint();
    const value = await provider.getStorageAt(head, checkpoint, this.network.address(unsigned(address)), this.network.storageSlot(unsigned(key)));
    return quantity(value ?? 0n);
  }

  async getNonceForAddress(address: BigNumberish, blockIdentifier: "latest" = "latest"): Promise<Hex> {
    latest(blockIdentifier);
    const { provider, head, checkpoint } = await this.checkpoint();
    return quantity(await provider.getNonce(head, checkpoint, this.network.address(unsigned(address))));
  }

  async waitForTransaction(hash: string, options: { retries?: number; retryInterval?: number } = {}) {
    const native = await this.open();
    const status = await native.waitForTransaction(this.network.transactionId(hash as Hex), {
      maxPolls: options.retries, intervalMs: options.retryInterval,
    });
    return {
      transaction_hash: status.receipt.id.hex as BlakenetTransactionHash<P>,
      block_number: Number(status.height),
      decision_id: status.decision,
      execution_status: status.receipt.reverted ? "REVERTED" as const : "SUCCEEDED" as const,
      events: status.receipt.events,
      revert_reason: status.receipt.revertReason,
      isSuccess: () => !status.receipt.reverted,
      isReverted: () => status.receipt.reverted,
    };
  }

  async callContract(call: Call, blockIdentifier: BlockIdentifier = "latest"): Promise<Hex[]> {
    latest(blockIdentifier);
    if (!balanceSelectors.has(BigInt(hash.getSelector(call.entrypoint))))
      throw new UnsupportedBlakenetOperation("This read-only contract call");
    const field: unknown = Array.isArray(call.calldata) && call.calldata.length === 1 ? call.calldata[0] : undefined;
    if (typeof field !== "string" && typeof field !== "bigint" && typeof field !== "number")
      throw new TypeError("ERC-20 balance calldata requires one owner address");
    const token = this.network.address(unsigned(call.contractAddress));
    const owner = this.network.address(unsigned(field));
    const base = this.network.slot("ERC20_balances", [owner.hex]);
    const slots = [base, this.network.storageSlot(BigInt(base.hex) + 1n)];
    const { provider, head, checkpoint } = await this.checkpoint();
    const witness = await provider.getStorageProof(head, token, slots);
    const { source, values } = this.network.verifyStorageValues(checkpoint, token, slots, witness);
    if (source?.hex !== feeTokenSources[this.network.settings.suite])
      throw new UnsupportedBlakenetOperation("Storage-backed balance reads for this contract class");
    return values.map(value => {
      const limb = value ?? 0n;
      if (limb >= 1n << 128n) throw new RangeError("Invalid ERC-20 balance limb");
      return quantity(limb);
    });
  }

  async checkpoint(): Promise<{ provider: NativeProvider<P>; head: Head; checkpoint: TrustedCheckpoint }> {
    const provider = await this.open();
    const head = await provider.getHead();
    if (head.height !== 0n) return { provider, ...await provider.getCertifiedHead(this.#frames) };
    if (this.#genesisRoot === undefined) throw new Error("Provide an independently trusted genesis state root for height zero");
    return { provider, head, checkpoint: { height: 0n, root: this.#genesisRoot, decision: this.network.settings.genesis.toLowerCase() as Hex } };
  }

  transactionBounds(override?: ResourceBoundsBN) {
    const result = override === undefined ? this.#bounds : bounds(override);
    if (!result) throw new Error("Provide resourceBounds in the Blakenet config or execute options");
    return result;
  }
}

export interface BlakenetAccountOptions<P extends Profile> {
  provider: BlakenetRpcProvider<P>;
  address: string;
  signer: string | Uint8Array | Signer<NoInfer<P>>;
}

type InvokeCall = { contractAddress: string; entrypoint: string; calldata?: readonly BigNumberish[] };
type InvokeDetails = { nonce?: BigNumberish; resourceBounds?: ResourceBoundsBN; tip?: BigNumberish; version?: BigNumberish };

export class BlakenetAccount<P extends Profile> {
  readonly provider: BlakenetRpcProvider<P>;
  readonly address: string;
  readonly #signer: Signer<P>;
  readonly #local?: P256Signer<P>;

  constructor(options: BlakenetAccountOptions<P>) {
    const { provider, address, signer } = options;
    this.provider = provider;
    this.address = provider.network.address(unsigned(address)).hex;
    if (typeof signer === "string" || signer instanceof Uint8Array) {
      const secret = typeof signer === "string"
        ? fromHex(unsigned(signer).toString(16).padStart(64, "0"), 32)
        : new Uint8Array(signer);
      try { this.#local = new P256Signer(provider.codec, provider.network, secret); } finally { secret.fill(0); }
      this.#signer = this.#local;
    } else {
      this.#signer = signer;
    }
  }

  destroy(): void {
    this.#local?.destroy();
  }

  async execute(calls: InvokeCall | readonly InvokeCall[], details: InvokeDetails = {}): Promise<InvokeResponse<P>> {
    for (const key of Object.keys(details)) {
      if (!["nonce", "resourceBounds", "tip", "version"].includes(key)) throw new UnsupportedBlakenetOperation(key);
    }
    if (details.version !== undefined && unsigned(details.version) !== 3n) throw new UnsupportedBlakenetOperation("Non-V3 transactions");
    const { network } = this.provider;
    const list = Array.isArray(calls) ? calls as readonly InvokeCall[] : [calls as InvokeCall];
    const planned = list.map(call => ({
      to: network.address(unsigned(call.contractAddress)),
      entrypoint: call.entrypoint,
      calldata: call.calldata?.map(unsigned),
    }));
    const resourceBounds = this.provider.transactionBounds(details.resourceBounds);
    const tip = details.tip === undefined ? undefined : unsigned(details.tip);
    const tx = details.nonce === undefined
      ? { checkpoint: (await this.provider.checkpoint()).checkpoint, bounds: resourceBounds, tip }
      : { nonce: unsigned(details.nonce), bounds: resourceBounds, tip };
    const account = new NativeAccount(await this.provider.open(), network.address(unsigned(this.address)), this.#signer);
    const result = await account.execute(planned, tx);
    return { transaction_hash: result.id.hex as BlakenetTransactionHash<P> };
  }
}

export interface BlakenetContractOptions<P extends Profile> extends CommonContractOptions {
  abi: Abi;
  address: string;
  providerOrAccount: BlakenetRpcProvider<P> | BlakenetAccount<P>;
}

export class BlakenetContract<P extends Profile> {
  readonly address: string;
  // The ABI determines the direct methods at runtime, as in Starknet.js Contract.
  readonly [name: string]: any;
  readonly functions: Record<string, (...args: RawArgsArray) => Promise<InvokeResponse<P> | CallResult>> = Object.create(null);
  readonly callStatic: Record<string, (...args: RawArgsArray) => Promise<CallResult>> = Object.create(null);
  readonly populateTransaction: Record<string, (...args: RawArgsArray) => InvokeCall> = Object.create(null);
  readonly #calldata: CallData;
  readonly #connection: BlakenetContractOptions<P>["providerOrAccount"];
  readonly #parseRequest: boolean;
  readonly #parseResponse: boolean;
  #methodOptions?: InvokeDetails & CallOptions;

  constructor(options: BlakenetContractOptions<P>) {
    this.#connection = options.providerOrAccount;
    this.address = this.provider.network.address(unsigned(options.address)).hex;
    this.#calldata = new CallData(options.abi, options.parsingStrategy);
    this.#parseRequest = options.parseRequest ?? true;
    this.#parseResponse = options.parseResponse ?? true;
    for (const entry of this.#calldata.parser.getLegacyFormat()) {
      if (entry.type !== "function" || Object.hasOwn(this.functions, entry.name)) continue;
      const name = entry.name;
      const call = (...args: RawArgsArray) => {
        const details = this.#methodOptions;
        this.#methodOptions = undefined;
        return this.call(name, args, details);
      };
      const invoke = (...args: RawArgsArray) => {
        const details = this.#methodOptions;
        this.#methodOptions = undefined;
        return this.invoke(name, args, details);
      };
      const method = entry.state_mutability === "view" || entry.stateMutability === "view" ? call : invoke;
      this.functions[name] = method;
      this.callStatic[name] = call;
      this.populateTransaction[name] = (...args) => this.populate(name, args);
      // Keep SDK methods and JavaScript's thenable protocol separate from entry-point names.
      if (!(name in this) && name !== "then") Object.defineProperty(this, name, { enumerable: true, value: method });
    }
  }

  private get provider(): BlakenetRpcProvider<P> {
    return this.#connection instanceof BlakenetAccount ? this.#connection.provider : this.#connection;
  }

  withOptions(details: InvokeDetails & CallOptions): this {
    this.#methodOptions = { ...details };
    return this;
  }

  populate(method: string, args: RawArgs = []): InvokeCall {
    return { contractAddress: this.address, entrypoint: method, calldata: this.#calldata.compile(method, args) };
  }

  async invoke(method: string, args?: RawArgs, details?: InvokeDetails): Promise<InvokeResponse<P>> {
    if (!(this.#connection instanceof BlakenetAccount)) throw new TypeError("Attach an account to invoke a Blakenet contract");
    return this.#connection.execute(this.populate(method, args), details);
  }

  async call(method: string, args: RawArgs = [], options: CallOptions = {}): Promise<CallResult> {
    const { parseRequest = this.#parseRequest, parseResponse = this.#parseResponse, formatResponse, blockIdentifier } = options;
    const compiled = compiledCalldata(args);
    const calldata = compiled ?? (parseRequest ? this.#calldata.compile(method, args) : args);
    const response = await this.provider.callContract({ contractAddress: this.address, entrypoint: method, calldata }, blockIdentifier);
    if (!parseResponse) return response;
    if (formatResponse) return this.#calldata.format(method, response, formatResponse);
    return this.#calldata.parse(method, response);
  }
}

function compiledCalldata(args: RawArgs): RawArgsArray | undefined {
  if (!Array.isArray(args)) return undefined;
  if ("__compiled__" in args) return args;
  const first = args[0];
  if (Array.isArray(first) && "__compiled__" in first) return first;
  return undefined;
}

function unsigned(value: BigNumberish): bigint {
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new RangeError("Expected a safe integer");
  if (typeof value === "string" && !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(value)) throw new TypeError("Expected an integer string");
  const integer = BigInt(value);
  if (integer < 0n || integer >= 1n << 256n) throw new RangeError("Expected an unsigned 256-bit value");
  return integer;
}

function latest(blockIdentifier: BlockIdentifier): void {
  if (blockIdentifier !== "latest") throw new UnsupportedBlakenetOperation("Historical and pending reads");
}

function quantity(value: bigint): Hex {
  return `0x${value.toString(16)}`;
}

function bounds(value: ResourceBoundsBN) {
  const bound = (entry: ResourceBoundsBN["l1_gas"]) => ({ amount: unsigned(entry.max_amount), price: unsigned(entry.max_price_per_unit) });
  if (!value.l1_data_gas) throw new TypeError("Strict Blakenet requires L1 data gas bounds");
  return { l1Gas: bound(value.l1_gas), l1DataGas: bound(value.l1_data_gas), l2Gas: bound(value.l2_gas) };
}

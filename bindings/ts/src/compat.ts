import {
  Account as StarknetAccount, Contract as StarknetContract, RpcProvider as StarknetRpcProvider,
  type AccountOptions, type ContractOptions, type ProviderInterface, type RpcProviderOptions,
} from "starknet";
import type { Profile } from "./blakenet.js";
import {
  BlakenetAccount, BlakenetContract, BlakenetRpcProvider,
  type BlakenetAccountOptions, type BlakenetContractOptions, type BlakenetProviderOptions,
} from "./compat-blakenet.js";

export * from "starknet";
export * from "./compat-blakenet.js";

// Keep upstream static APIs and the standard prototypes on the Starknet path.
type Statics<T> = { [K in keyof T]: T[K] };
type StarknetOptions = RpcProviderOptions & { nodeUrl: NonNullable<RpcProviderOptions["nodeUrl"]>; blakenet?: never };
export type JezeroProviderOptions<P extends Profile> = StarknetOptions | BlakenetProviderOptions<P>;

async function createProvider(this: typeof StarknetRpcProvider, options: StarknetOptions | BlakenetProviderOptions<Profile>) {
  if (options?.blakenet !== undefined) {
    const provider = new BlakenetRpcProvider(options);
    await provider.open();
    return provider;
  }
  if (!options?.nodeUrl) throw new TypeError("Provide an explicit Starknet RPC nodeUrl");
  return StarknetRpcProvider.create.call(this, options);
}

export type RpcProvider = StarknetRpcProvider;
export const RpcProvider = new Proxy(StarknetRpcProvider, {
  construct(target, args, newTarget) {
    const options = args[0];
    if (options?.blakenet !== undefined) return new BlakenetRpcProvider(options);
    if (!options?.nodeUrl && !options?.channel) throw new TypeError("Provide a Starknet RPC nodeUrl or an existing provider");
    return Reflect.construct(target, args, newTarget);
  },
  get(target, name, receiver) {
    return name === "create" ? createProvider : Reflect.get(target, name, receiver);
  },
}) as unknown as Omit<Statics<typeof StarknetRpcProvider>, "create"> & {
  new <P extends Profile>(options: BlakenetProviderOptions<P>): BlakenetRpcProvider<P>;
  new (options: StarknetOptions): StarknetRpcProvider;
  new (provider: ProviderInterface): StarknetRpcProvider;
  new <P extends Profile>(options: JezeroProviderOptions<P>): StarknetRpcProvider | BlakenetRpcProvider<P>;
  create<P extends Profile>(options: BlakenetProviderOptions<P>): Promise<BlakenetRpcProvider<P>>;
  create(options: StarknetOptions): Promise<StarknetRpcProvider>;
  create<P extends Profile>(options: JezeroProviderOptions<P>): Promise<StarknetRpcProvider | BlakenetRpcProvider<P>>;
};
export { RpcProvider as Provider };

export type Account = StarknetAccount;
export const Account = new Proxy(StarknetAccount, {
  construct(target, args, newTarget) {
    if (args[0]?.provider instanceof BlakenetRpcProvider) return new BlakenetAccount(args[0]);
    return Reflect.construct(target, args, newTarget);
  },
}) as unknown as Statics<typeof StarknetAccount> & {
  new <P extends Profile>(options: BlakenetAccountOptions<P>): BlakenetAccount<P>;
  new (options: AccountOptions): StarknetAccount;
  new <P extends Profile>(options: {
    provider: StarknetRpcProvider | BlakenetRpcProvider<P>;
    address: string;
    signer: string | Uint8Array;
  }): StarknetAccount | BlakenetAccount<P>;
};

export type Contract = StarknetContract;
export const Contract = new Proxy(StarknetContract, {
  construct(target, args, newTarget) {
    const client = args[0]?.providerOrAccount;
    if (client instanceof BlakenetRpcProvider || client instanceof BlakenetAccount) return new BlakenetContract(args[0]);
    return Reflect.construct(target, args, newTarget);
  },
}) as unknown as Statics<typeof StarknetContract> & {
  new <P extends Profile>(options: BlakenetContractOptions<P>): BlakenetContract<P>;
  new (options: ContractOptions): StarknetContract;
  new <P extends Profile>(options: Omit<BlakenetContractOptions<P>, "providerOrAccount"> & {
    providerOrAccount: NonNullable<ContractOptions["providerOrAccount"]> | BlakenetContractOptions<P>["providerOrAccount"];
  }): StarknetContract | BlakenetContract<P>;
};

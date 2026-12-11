import {
  Account as StarknetAccount, Contract as StarknetContract, RpcProvider as StarknetRpcProvider,
  type AccountOptions, type ContractOptions, type RpcProviderOptions,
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

export type RpcProvider = StarknetRpcProvider;
export const RpcProvider = new Proxy(StarknetRpcProvider, {
  construct(target, args, newTarget) {
    const options = args[0];
    if (options?.blakenet !== undefined) return new BlakenetRpcProvider(options);
    if (!options?.nodeUrl) throw new TypeError("Provide an explicit Starknet RPC nodeUrl");
    return Reflect.construct(target, args, newTarget);
  },
}) as unknown as Statics<typeof StarknetRpcProvider> & {
  new <P extends Profile>(options: BlakenetProviderOptions<P>): BlakenetRpcProvider<P>;
  new (options: RpcProviderOptions & { nodeUrl: NonNullable<RpcProviderOptions["nodeUrl"]>; blakenet?: never }): StarknetRpcProvider;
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
};

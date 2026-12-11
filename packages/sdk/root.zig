const identifiers = @import("identifiers");
const transactions = @import("transactions");
const accounts = @import("accounts");

pub const profiles = @import("profiles");
pub const Suite = profiles.Suite;
pub const Felt = @import("primitives").Felt;
pub const U256 = @import("primitives").U256;
pub const P256Key = accounts.P256Key;
pub const P384 = @import("p384");
pub const Falcon = accounts.Falcon;
pub const selector = accounts.selector;

pub const StarknetKey = @import("stark-ecdsa").Key;
pub const StarknetProvider = @import("starknet-rpc").Client;

pub fn Network(comptime profile: anytype) type {
    return switch (@TypeOf(profile)) {
        profiles.Blakenet => BlakenetNetwork(profile),
        profiles.Starknet => StarknetNetwork(profile),
        else => @compileError("pass an explicit Blakenet or Starknet profile"),
    };
}

fn StarknetNetwork(comptime profile: profiles.Starknet) type {
    const Rpc = StarknetProvider(profile);
    const Id = Rpc.Identifiers;
    return struct {
        pub const Provider = Rpc;
        pub const Transaction = Rpc.Transaction;
        pub const Sierra = Rpc.Sierra;
        pub const ParsedSierra = Rpc.ParsedSierra;
        pub const ParsedCasm = Rpc.ParsedCasm;
        pub const Erc20 = @import("erc20.zig").Contract(profile);
        pub const SlhRelay = @import("slh_relay.zig").Relay(profile);
        pub const ConnectedAccount = @import("starknet_account.zig").Account(profile);
        pub const Address = Id.Address;
        pub const StorageKey = Id.StorageKey;
        pub const ClassHash = Id.ClassHash;
        pub const CompiledClassHash = Id.CompiledClassHash;
        pub const TransactionHash = Id.TransactionHash;
        pub const BlockHash = Id.BlockHash;
        pub const Nonce = Id.Nonce;
        pub const BlockId = Rpc.BlockId;
        pub const Call = Rpc.Call;
        pub const contractAddress = Id.contractAddress;
        pub const udcAddress = Id.udcAddress;
        pub const storageKey = Id.storageKey;
        pub const sierraClassHash = Id.sierraClassHash;
        pub const compiledClassHash = Id.compiledClassHash;
    };
}

fn BlakenetNetwork(comptime profile: profiles.Blakenet) type {
    const Id = identifiers.Network(profile);
    return struct {
        pub const Address = Id.Address;
        pub const ContractAddress = Id.ContractAddress;
        pub const contractAddress = Id.contractAddress;
        pub const StorageSlot = Id.StorageSlot;
        pub const SourceId = Id.SourceId;
        pub const CompiledId = Id.CompiledId;
        pub const ClassHandle = Id.ClassHandle;
        pub const CompiledHandle = Id.CompiledHandle;
        pub const ClassIndexKey = Id.ClassIndexKey;
        pub const TransactionId = Id.TransactionId;
        pub const addressOf = Id.addressOf;
        pub const slot = Id.slot;
        pub const sourceId = Id.sourceId;
        pub const compiledId = Id.compiledId;
        pub const classHandle = Id.classHandle;
        pub const compiledHandle = Id.compiledHandle;
        pub const classIndexKey = Id.classIndexKey;
        pub const Transaction = transactions.Wire(profile);
        pub const Account = accounts.Accounts(profile);
        pub const StateProof = @import("state-proof").Verifier(profile);
        pub const Provider = @import("wallet-rpc").Client(profile);
        pub const ConnectedAccount = @import("connected_account.zig").Account(profile);
    };
}

pub const Http = @import("jsonrpc").Http;
pub const Transport = @import("jsonrpc").Transport;
pub const AdmissionLimits = @import("admission").Limits;
pub const checkClass = @import("admission").check;
pub const ExecutableError = @import("admission").ExecutableError;
pub const ExecutableImage = @import("admission").ExecutableImage;
pub const checkExecutable = @import("admission").checkExecutable;

pub const RuntimeWire = transactions.RuntimeWire;

pub const runtimeStorage = @import("state-proof").runtimeStorage;
pub const runtimeStorageValues = @import("state-proof").runtimeStorageValues;
pub const max_storage_keys = @import("state-proof").max_storage_keys;
pub const runtimeVerifyClass = @import("state-proof").runtimeVerifyClass;
pub const runtimeVerifyCertificate = @import("state-proof").runtimeVerifyCertificate;
pub const GenesisFrames = @import("state-proof").GenesisFrames;

pub const CairoAbi = @import("calldata-abi").Abi;

pub const SlotMap = @import("slot_map.zig").SlotMap;

test {
    _ = @import("starknet_account.zig");
    _ = @import("erc20.zig");
    _ = @import("slh_relay.zig");
}

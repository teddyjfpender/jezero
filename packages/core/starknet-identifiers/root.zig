const std = @import("std");
const hash = @import("starknet-hash");
const keccak = @import("keccak");
const Felt = @import("primitives").Felt;
const profiles = @import("profiles");
const artifacts = @import("artifacts.zig");

pub const sierra_version = "0.1.0";
pub const address_derivation_bound = artifacts.address_derivation_bound;
pub const patricia_key_bound: u252 = 1 << 251;
pub const SierraEntryPoint = artifacts.SierraEntryPoint;
pub const Sierra = artifacts.Sierra;
pub const CasmEntryPoint = artifacts.CasmEntryPoint;
pub const Casm = artifacts.Casm;
pub const Segment = artifacts.Segment;
pub const CompiledHashVersion = artifacts.CompiledHashVersion;
pub const ParsedSierra = artifacts.ParsedSierra;
pub const ParsedCasm = artifacts.ParsedCasm;

const IdentifierKind = enum { address, storage_key, class_hash, compiled_class_hash, transaction_hash, block_hash, nonce };

fn Identifier(comptime p: profiles.Starknet, comptime kind: IdentifierKind) type {
    return struct {
        const Self = @This();
        pub const profile = p;
        pub const role = kind;
        pub const zero: Self = .{ .value = .zero };

        value: Felt,

        pub fn fromFelt(input: Felt) error{ InvalidFelt, OutOfRange }!Self {
            _ = try Felt.fromInt(input.value);
            if ((kind == .address or kind == .storage_key) and input.value >= patricia_key_bound)
                return error.OutOfRange;
            return .{ .value = input };
        }

        pub fn fromHex(encoded: []const u8) error{ InvalidFelt, OutOfRange }!Self {
            return fromFelt(try Felt.fromHex(encoded));
        }

        pub fn fromBytes(encoded: [32]u8) error{ InvalidFelt, OutOfRange }!Self {
            return fromFelt(try Felt.fromBytes(encoded));
        }

        pub fn felt(self: Self) Felt {
            return self.value;
        }

        pub fn bytes(self: Self) [32]u8 {
            return self.value.bytes();
        }
    };
}

pub fn Network(comptime profile: profiles.Starknet) type {
    return struct {
        pub const Address = Identifier(profile, .address);
        pub const StorageKey = Identifier(profile, .storage_key);
        pub const ClassHash = Identifier(profile, .class_hash);
        pub const CompiledClassHash = Identifier(profile, .compiled_class_hash);
        pub const TransactionHash = Identifier(profile, .transaction_hash);
        pub const BlockHash = Identifier(profile, .block_hash);
        pub const Nonce = Identifier(profile, .nonce);

        /// Native address calculation. Pass the effective deployer and salt selected by the account or factory.
        pub fn contractAddress(deployer: Address, salt: Felt, class_hash: ClassHash, calldata: []const Felt) Address {
            const derived = hash.pedersenMany(&.{
                shortString("STARKNET_CONTRACT_ADDRESS") catch unreachable,
                deployer.felt().value,
                salt.value,
                class_hash.felt().value,
                pedersenArray(calldata),
            });
            return .{ .value = .{ .value = derived % address_derivation_bound } };
        }

        /// OpenZeppelin UDC address. Pass the invoking account for an origin-dependent deployment.
        pub fn udcAddress(udc: Address, caller: ?Address, salt: Felt, class_hash: ClassHash, calldata: []const Felt) Address {
            const deployer = if (caller != null) udc else Address.zero;
            const effective_salt: Felt = if (caller) |account|
                .{ .value = hash.pedersen(account.felt().value, salt.value) }
            else
                salt;
            return contractAddress(deployer, effective_salt, class_hash, calldata);
        }

        pub fn storageKey(name: []const u8, key_hashes: []const Felt) error{NonAsciiName}!StorageKey {
            if (!isAscii(name)) return error.NonAsciiName;
            var slot = nameHash(name).value;
            for (key_hashes) |key| slot = hash.pedersen(slot, key.value);
            return .{ .value = .{ .value = slot % address_derivation_bound } };
        }

        pub fn sierraClassHash(class: Sierra) !ClassHash {
            return .{ .value = try artifacts.sierraClassHash(class) };
        }

        pub fn compiledClassHash(class: Casm, version: CompiledHashVersion) !CompiledClassHash {
            return .{ .value = try artifacts.compiledClassHash(class, version) };
        }
    };
}

pub const shortString = artifacts.shortString;

fn isAscii(input: []const u8) bool {
    for (input) |byte| if (!std.ascii.isAscii(byte)) return false;
    return true;
}

pub fn nameHash(input: []const u8) Felt {
    return Felt.fromBytes(keccak.snKeccak(input)) catch unreachable;
}

pub fn selector(name: []const u8) error{NonAsciiName}!Felt {
    if (!isAscii(name)) return error.NonAsciiName;
    if (std.mem.eql(u8, name, "__default__") or std.mem.eql(u8, name, "__l1_default__")) return .zero;
    return nameHash(name);
}

fn pedersenArray(words: []const Felt) u252 {
    var state: u252 = 0;
    for (words) |word| state = hash.pedersen(state, word.value);
    return hash.pedersen(state, words.len);
}

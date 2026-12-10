const std = @import("std");
const blake = @import("blake");
const Felt = @import("primitives").Felt;
const profiles = @import("profiles");

pub const Role = enum(u8) {
    source = 1,
    compiled,
    address,
    slot,
    invoke,
    declare,
    deploy_account,
    class_handle,
    compiled_handle,
    class_index,
};

pub fn prefix(suite: profiles.Suite, role: Role) [21]u8 {
    return "PVID\x00\x01".* ++ suite.descriptor() ++ [1]u8{@backingInt(role)};
}

pub fn Hasher(comptime suite: profiles.Suite) type {
    return struct {
        const Self = @This();
        const Engine = switch (suite) {
            .blake2s => blake.Blake2s256,
            .blake3 => blake.Blake3,
        };

        engine: Engine,

        pub fn init(role: Role) Self {
            var self = initRaw();
            self.update(&prefix(suite, role));
            return self;
        }

        pub fn initRaw() Self {
            return .{ .engine = Engine.init(.{}) };
        }

        pub fn update(self: *Self, bytes: []const u8) void {
            self.engine.update(bytes);
        }

        pub fn updateInt(self: *Self, comptime T: type, value: T) void {
            var bytes: [@bitSizeOf(T) / 8]u8 = undefined;
            std.mem.writeInt(T, &bytes, value, .big);
            self.update(&bytes);
        }

        pub fn updateBlob(self: *Self, bytes: []const u8) void {
            self.updateInt(u64, bytes.len);
            self.update(bytes);
        }

        pub fn updateWords(self: *Self, words: []const Felt) void {
            self.updateInt(u64, words.len);
            for (words) |word| self.update(&word.bytes());
        }

        pub fn final(self: *Self) [32]u8 {
            var out: [32]u8 = undefined;
            self.engine.final(&out);
            return out;
        }

        pub fn hashFrame(bytes: []const u8) [32]u8 {
            var out: [32]u8 = undefined;
            Engine.hash(bytes, &out, .{});
            return out;
        }
    };
}

const Kind = enum { address, contract_address, slot, source, compiled, class_handle, compiled_handle, class_index, transaction };

pub fn Value(comptime p: profiles.Blakenet, comptime role: Kind) type {
    return struct {
        const Self = @This();
        pub const profile = p;
        pub const kind = role;
        pub const zero: Self = .{ .bytes = @splat(0) };

        bytes: [32]u8,

        pub fn fromBytes(bytes: [32]u8) error{InvalidIdentifier}!Self {
            if (isSlotWidth(role) and bytes[0] > 3) return error.InvalidIdentifier;
            if (role == .contract_address and std.mem.readInt(u256, &bytes, .big) >= (1 << 251))
                return error.InvalidIdentifier;
            return .{ .bytes = bytes };
        }

        pub fn felt(self: Self) Felt {
            if (comptime !isSlotWidth(role) and role != .contract_address) @compileError("this identifier is a full digest");
            return Felt.fromBytes(self.bytes) catch unreachable;
        }
    };
}

fn isSlotWidth(role: Kind) bool {
    return switch (role) {
        .address, .slot, .class_handle, .compiled_handle => true,
        else => false,
    };
}

pub fn Network(comptime p: profiles.Blakenet) type {
    return struct {
        const Hash = Hasher(p.suite);
        pub const Address = Value(p, .address);
        pub const ContractAddress = Value(p, .contract_address);

        pub fn contractAddress(address: Address) ContractAddress {
            return ContractAddress.fromBytes(address.bytes) catch unreachable;
        }
        pub const StorageSlot = Value(p, .slot);
        pub const SourceId = Value(p, .source);
        pub const CompiledId = Value(p, .compiled);
        pub const ClassHandle = Value(p, .class_handle);
        pub const CompiledHandle = Value(p, .compiled_handle);
        pub const ClassIndexKey = Value(p, .class_index);
        pub const TransactionId = Value(p, .transaction);

        pub const AddressInput = struct {
            deployer: Address,
            source: SourceId,
            salt: Felt,
            constructor: []const Felt,
        };

        pub fn sourceId(sierra: []const u8) SourceId {
            var hash = Hash.init(.source);
            hash.updateBlob(sierra);
            return .{ .bytes = hash.final() };
        }

        pub fn compiledId(casm: []const u8) CompiledId {
            var hash = Hash.init(.compiled);
            hash.updateBlob(casm);
            return .{ .bytes = hash.final() };
        }

        pub fn addressOf(input: AddressInput) Address {
            var hash = Hash.init(.address);
            hash.update(&input.deployer.bytes);
            hash.update(&input.source.bytes);
            hash.update(&input.salt.bytes());
            hash.updateWords(input.constructor);
            return .{ .bytes = truncate(hash.final()) };
        }

        pub fn slot(name: []const u8, keys: []const Felt) StorageSlot {
            var hash = Hash.init(.slot);
            hash.updateBlob(name);
            hash.updateWords(keys);
            return .{ .bytes = truncate(hash.final()) };
        }

        pub fn classHandle(source: SourceId) ClassHandle {
            var hash = Hash.init(.class_handle);
            hash.update(&source.bytes);
            return .{ .bytes = truncate(hash.final()) };
        }

        pub fn compiledHandle(compiled: CompiledId) CompiledHandle {
            var hash = Hash.init(.compiled_handle);
            hash.update(&compiled.bytes);
            return .{ .bytes = truncate(hash.final()) };
        }

        pub fn classIndexKey(handle: ClassHandle) ClassIndexKey {
            var hash = Hash.init(.class_index);
            hash.update(&handle.bytes);
            return .{ .bytes = hash.final() };
        }
    };
}

fn truncate(digest: [32]u8) [32]u8 {
    var out = digest;
    out[0] &= 3;
    return out;
}

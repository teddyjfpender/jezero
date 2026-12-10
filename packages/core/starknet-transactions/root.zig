const std = @import("std");
const hash = @import("starknet-hash");
const identifiers = @import("starknet-identifiers");
const Felt = @import("primitives").Felt;
const profiles = @import("profiles");

pub const ResourceBound = struct { max_amount: u64, max_price_per_unit: u128 };
pub const ResourceBounds = union(enum) {
    legacy_l1: ResourceBound,
    all: struct { l1_gas: ResourceBound, l2_gas: ResourceBound, l1_data_gas: ResourceBound },
};
pub const DataAvailability = enum(u1) { l1 = 0, l2 = 1 };
pub const Version = enum { broadcast, query };

pub fn Wire(comptime profile: profiles.Starknet) type {
    const Net = identifiers.Network(profile);
    return struct {
        pub const Common = struct {
            nonce: Net.Nonce,
            resource_bounds: ResourceBounds,
            version: Version = .broadcast,
            tip: u64 = 0,
            paymaster_data: []const Felt = &.{},
            nonce_data_availability_mode: DataAvailability = .l1,
            fee_data_availability_mode: DataAvailability = .l1,
        };

        pub const Invoke = struct {
            common: Common,
            sender_address: Net.Address,
            calldata: []const Felt,
            account_deployment_data: []const Felt = &.{},
            proof_facts: []const Felt = &.{},

            pub fn digest(self: Invoke) Net.TransactionHash {
                var state = commonHasher(
                    identifiers.shortString("invoke") catch unreachable,
                    profile.chain_id,
                    self.sender_address.felt().value,
                    self.common,
                );
                state.update(arrayHash(self.account_deployment_data));
                state.update(arrayHash(self.calldata));
                if (self.proof_facts.len != 0) state.update(arrayHash(self.proof_facts));
                return .{ .value = .{ .value = state.finalize() } };
            }

            pub fn signed(self: Invoke, allocator: std.mem.Allocator, signature: []const Felt) !Signed {
                var payload = try Signed.init(allocator, .invoke, self.digest(), self.common, signature);
                errdefer payload.deinit();
                const temp = payload.arena.allocator();
                try payload.put("sender_address", try hexWord(temp, self.sender_address.felt().value));
                try payload.put("calldata", try hexWords(temp, self.calldata));
                try payload.put("account_deployment_data", try hexWords(temp, self.account_deployment_data));
                if (self.proof_facts.len != 0) try payload.put("proof_facts", try hexWords(temp, self.proof_facts));
                return payload;
            }
        };

        /// A network digest from already-known class identifiers, including historic transactions.
        pub const Declare = struct {
            common: Common,
            sender_address: Net.Address,
            class_hash: Net.ClassHash,
            compiled_class_hash: Net.CompiledClassHash,
            account_deployment_data: []const Felt = &.{},

            pub fn digest(self: Declare) Net.TransactionHash {
                var state = commonHasher(
                    identifiers.shortString("declare") catch unreachable,
                    profile.chain_id,
                    self.sender_address.felt().value,
                    self.common,
                );
                state.update(arrayHash(self.account_deployment_data));
                state.update(self.class_hash.felt().value);
                state.update(self.compiled_class_hash.felt().value);
                return .{ .value = .{ .value = state.finalize() } };
            }

            pub fn signed(self: Declare, allocator: std.mem.Allocator, signature: []const Felt, class: identifiers.Sierra) !Signed {
                const class_hash = try Net.sierraClassHash(class);
                if (class_hash.felt().value != self.class_hash.felt().value) return error.ClassHashMismatch;
                var payload = try Signed.init(allocator, .declare, self.digest(), self.common, signature);
                errdefer payload.deinit();
                const temp = payload.arena.allocator();
                try payload.put("sender_address", try hexWord(temp, self.sender_address.felt().value));
                try payload.put("compiled_class_hash", try hexWord(temp, self.compiled_class_hash.felt().value));
                try payload.put("account_deployment_data", try hexWords(temp, self.account_deployment_data));
                try payload.put("contract_class", try sierraClass(temp, class));
                return payload;
            }
        };

        pub const DeployAccount = struct {
            common: Common,
            class_hash: Net.ClassHash,
            contract_address_salt: Felt,
            constructor_calldata: []const Felt,

            pub fn address(self: DeployAccount) Net.Address {
                return Net.contractAddress(.zero, self.contract_address_salt, self.class_hash, self.constructor_calldata);
            }

            pub fn digest(self: DeployAccount) Net.TransactionHash {
                var state = commonHasher(
                    identifiers.shortString("deploy_account") catch unreachable,
                    profile.chain_id,
                    self.address().felt().value,
                    self.common,
                );
                state.update(arrayHash(self.constructor_calldata));
                state.update(self.class_hash.felt().value);
                state.update(self.contract_address_salt.value);
                return .{ .value = .{ .value = state.finalize() } };
            }

            pub fn signed(self: DeployAccount, allocator: std.mem.Allocator, signature: []const Felt) !Signed {
                var payload = try Signed.init(allocator, .deploy_account, self.digest(), self.common, signature);
                errdefer payload.deinit();
                const temp = payload.arena.allocator();
                try payload.put("class_hash", try hexWord(temp, self.class_hash.felt().value));
                try payload.put("contract_address_salt", try hexWord(temp, self.contract_address_salt.value));
                try payload.put("constructor_calldata", try hexWords(temp, self.constructor_calldata));
                return payload;
            }
        };

        pub const Kind = enum { invoke, declare, deploy_account };

        /// An owned broadcast or query value in Starknet JSON-RPC format.
        pub const Signed = struct {
            arena: std.heap.ArenaAllocator,
            kind: Kind,
            version: Version,
            hash_value: Net.TransactionHash,
            value: std.json.Value,

            pub fn deinit(self: *Signed) void {
                self.arena.deinit();
                self.* = undefined;
            }

            fn put(self: *Signed, key: []const u8, value: std.json.Value) !void {
                try self.value.object.put(self.arena.allocator(), key, value);
            }

            fn init(allocator: std.mem.Allocator, kind: Kind, tx_hash: Net.TransactionHash, common: Common, signature: []const Felt) !Signed {
                var result: Signed = .{
                    .arena = .init(allocator),
                    .kind = kind,
                    .version = common.version,
                    .hash_value = tx_hash,
                    .value = .{ .object = .{} },
                };
                errdefer result.deinit();
                const temp = result.arena.allocator();
                try result.put("type", .{ .string = switch (kind) {
                    .invoke => "INVOKE",
                    .declare => "DECLARE",
                    .deploy_account => "DEPLOY_ACCOUNT",
                } });
                try result.put("version", try hexWord(temp, versionFelt(common.version)));
                try result.put("nonce", try hexWord(temp, common.nonce.felt().value));
                try result.put("signature", try hexWords(temp, signature));
                try result.put("tip", try hexWord(temp, common.tip));
                try result.put("paymaster_data", try hexWords(temp, common.paymaster_data));
                try result.put("resource_bounds", try resourceJson(temp, common.resource_bounds));
                try result.put("nonce_data_availability_mode", .{ .string = daName(common.nonce_data_availability_mode) });
                try result.put("fee_data_availability_mode", .{ .string = daName(common.fee_data_availability_mode) });
                return result;
            }
        };
    };
}

fn versionFelt(version: Version) u252 {
    return if (version == .query) (1 << 128) + 3 else 3;
}

fn commonHasher(tx_type: u252, chain_id: u252, sender: u252, common: anytype) hash.PoseidonSponge {
    const da = (@as(u64, @backingInt(common.nonce_data_availability_mode)) << 32) |
        @backingInt(common.fee_data_availability_mode);
    var state: hash.PoseidonSponge = .{};
    for ([_]u252{
        tx_type,
        versionFelt(common.version),
        sender,
        tipResourceHash(common.tip, common.resource_bounds),
        arrayHash(common.paymaster_data),
        chain_id,
        common.nonce.felt().value,
        da,
    }) |word| state.update(word);
    return state;
}

fn arrayHash(input: []const Felt) u252 {
    var state: hash.PoseidonSponge = .{};
    for (input) |word| state.update(word.value);
    return state.finalize();
}

const l1_resource = identifiers.shortString("L1_GAS") catch unreachable;
const l2_resource = identifiers.shortString("L2_GAS") catch unreachable;
const data_resource = identifiers.shortString("L1_DATA") catch unreachable;
const zero_bound: ResourceBound = .{ .max_amount = 0, .max_price_per_unit = 0 };

fn packedResource(resource: u252, bound: ResourceBound) u252 {
    return (resource << 192) | (@as(u252, bound.max_amount) << 128) | bound.max_price_per_unit;
}

fn tipResourceHash(tip: u64, bounds: ResourceBounds) u252 {
    var state: hash.PoseidonSponge = .{};
    state.update(tip);
    switch (bounds) {
        .legacy_l1 => |l1| {
            state.update(packedResource(l1_resource, l1));
            state.update(packedResource(l2_resource, zero_bound));
        },
        .all => |all| {
            state.update(packedResource(l1_resource, all.l1_gas));
            state.update(packedResource(l2_resource, all.l2_gas));
            state.update(packedResource(data_resource, all.l1_data_gas));
        },
    }
    return state.finalize();
}

fn daName(mode: DataAvailability) []const u8 {
    return if (mode == .l1) "L1" else "L2";
}

fn resourceJson(allocator: std.mem.Allocator, bounds: ResourceBounds) !std.json.Value {
    var resources: std.json.ObjectMap = .{};
    switch (bounds) {
        .legacy_l1 => |l1| {
            try resources.put(allocator, "l1_gas", try boundJson(allocator, l1));
            try resources.put(allocator, "l2_gas", try boundJson(allocator, zero_bound));
        },
        .all => |all| {
            try resources.put(allocator, "l1_gas", try boundJson(allocator, all.l1_gas));
            try resources.put(allocator, "l2_gas", try boundJson(allocator, all.l2_gas));
            try resources.put(allocator, "l1_data_gas", try boundJson(allocator, all.l1_data_gas));
        },
    }
    return .{ .object = resources };
}

fn boundJson(allocator: std.mem.Allocator, bound: ResourceBound) !std.json.Value {
    var result: std.json.ObjectMap = .{};
    try result.put(allocator, "max_amount", try hexWord(allocator, bound.max_amount));
    try result.put(allocator, "max_price_per_unit", try hexWord(allocator, bound.max_price_per_unit));
    return .{ .object = result };
}

fn sierraClass(allocator: std.mem.Allocator, class: identifiers.Sierra) !std.json.Value {
    var entrypoints: std.json.ObjectMap = .{};
    try entrypoints.put(allocator, "EXTERNAL", try sierraEntries(allocator, class.external));
    try entrypoints.put(allocator, "L1_HANDLER", try sierraEntries(allocator, class.l1_handler));
    try entrypoints.put(allocator, "CONSTRUCTOR", try sierraEntries(allocator, class.constructor));

    var flattened: std.json.ObjectMap = .{};
    try flattened.put(allocator, "sierra_program", try hexWords(allocator, class.bytecode));
    try flattened.put(allocator, "entry_points_by_type", .{ .object = entrypoints });
    try flattened.put(allocator, "abi", .{ .string = try allocator.dupe(u8, class.abi) });
    try flattened.put(allocator, "contract_class_version", .{ .string = try allocator.dupe(u8, class.version) });
    return .{ .object = flattened };
}

fn sierraEntries(allocator: std.mem.Allocator, points: []const identifiers.SierraEntryPoint) !std.json.Value {
    var entries: std.json.Array = try .initCapacity(allocator, points.len);
    for (points) |point| {
        var item: std.json.ObjectMap = .{};
        const function_index = std.math.cast(i64, point.function_index) orelse return error.IntegerOutOfRange;
        try item.put(allocator, "function_idx", .{ .integer = function_index });
        try item.put(allocator, "selector", try hexWord(allocator, point.selector.value));
        entries.appendAssumeCapacity(.{ .object = item });
    }
    return .{ .array = entries };
}

fn hexWord(allocator: std.mem.Allocator, value: u252) !std.json.Value {
    return .{ .string = try std.fmt.allocPrint(allocator, "0x{x}", .{value}) };
}

fn hexWords(allocator: std.mem.Allocator, words: []const Felt) !std.json.Value {
    var output: std.json.Array = try .initCapacity(allocator, words.len);
    for (words) |word| output.appendAssumeCapacity(try hexWord(allocator, word.value));
    return .{ .array = output };
}

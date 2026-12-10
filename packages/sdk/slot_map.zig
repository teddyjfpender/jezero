const std = @import("std");
const profiles = @import("profiles");
const Felt = @import("primitives").Felt;
const identifiers = @import("identifiers");
const starknet = @import("starknet-rpc");
const snKeccak = @import("keccak").snKeccak;
const hash = @import("starknet-hash");

const storage_bound = (1 << 251) - 256;
const Path = struct {
    b: []const u8,
    n: ?[]const u8 = null,
    p: []const Step = &.{},
    o: u8 = 0,
};
const Step = struct {
    k: ?[]const u8 = null,
    t: ?enum { addr, class } = null,
    mem: ?[]const u8 = null,
    n: ?[]const u8 = null,
};
const Row = struct {
    c: []const u8,
    s: []const u8,
    b: ?[]const u8 = null,
    n: ?[]const u8 = null,
    p: []const Step = &.{},
    o: u8 = 0,
    ba: ?Path = null,
    chunk: ?u64 = null,
    i: ?u8 = null,
    r: []const u8,
    m: []const u8,
};

pub fn SlotMap(comptime source: profiles.Starknet, comptime target: profiles.Blakenet) type {
    const From = starknet.Client(source).Identifiers;
    const To = identifiers.Network(target);
    return struct {
        /// An entry in the caller's audited target layout. Word values and address/class
        /// translations are determined by that layout, independently of slot derivation.
        pub const Destination = struct {
            contract: To.ContractAddress,
            member: []const u8,
            keys: []const Felt = &.{},
            offset: u8 = 0,
        };

        pub const Pair = struct {
            source_contract: From.Address,
            source_slot: From.StorageKey,
            target_contract: To.ContractAddress,
            target_base: To.StorageSlot,
            target_offset: u8,

            pub fn targetCell(self: @This()) Felt {
                return Felt.fromInt(self.target_base.felt().value + @as(u256, self.target_offset)) catch unreachable;
            }
        };

        /// Checks a named slot-map/v2 JSONL row, then derives the caller's target cell.
        /// One row proves a slot preimage. The caller verifies membership in a pinned map.
        pub fn derive(allocator: std.mem.Allocator, encoded_row: []const u8, destination: Destination) !Pair {
            if (encoded_row.len > 64 * 1024) return error.RowTooLarge;
            const decoded = try std.json.parseFromSlice(Row, allocator, encoded_row, .{});
            defer decoded.deinit();
            const row = decoded.value;
            const contract = try From.Address.fromHex(row.c);
            if (contract.felt().value <= 2) return error.UnsupportedSystemContract;
            const slot = try From.StorageKey.fromHex(row.s);
            const original = try rowSlot(row);
            if (slot.felt().value != original.slot) return error.SlotDoesNotMatch;
            if (destination.member.len == 0 or destination.keys.len != original.keys)
                return error.InvalidDestinationLayout;
            _ = try To.ContractAddress.fromBytes(destination.contract.bytes);
            for (destination.keys) |key| _ = try Felt.fromInt(key.value);
            return .{
                .source_contract = contract,
                .source_slot = slot,
                .target_contract = destination.contract,
                .target_base = To.slot(destination.member, destination.keys),
                .target_offset = destination.offset,
            };
        }
    };
}

const PathSlot = struct { slot: u252, keys: usize };

fn rowSlot(row: Row) !PathSlot {
    if (row.ba) |path| {
        if (row.b != null or row.n != null or row.p.len != 0 or row.o != 0) return error.MixedDerivation;
        const chunk = row.chunk orelse return error.InvalidByteArray;
        const offset = row.i orelse return error.InvalidByteArray;
        var base = try pathSlot(path);
        const tag = 0x427974654172726179;
        base.slot = hash.hades(.{ base.slot, chunk, tag })[0] % storage_bound + offset;
        return base;
    }
    if (row.chunk != null or row.i != null) return error.InvalidByteArray;
    return pathSlot(.{ .b = row.b orelse return error.MissingBase, .n = row.n, .p = row.p, .o = row.o });
}

fn pathSlot(path: Path) !PathSlot {
    var address = try named(path.b, path.n);
    var keys: usize = 0;
    if (path.p.len > 64) return error.TooManySteps;
    for (path.p) |step| {
        const operand = if (step.k) |key| operand: {
            if (step.mem != null or step.n != null) return error.MixedDerivation;
            keys += 1;
            break :operand (try Felt.fromHex(key)).value;
        } else operand: {
            if (step.t != null) return error.MixedDerivation;
            break :operand try named(step.mem orelse return error.MissingMember, step.n);
        };
        address = hash.pedersen(address, operand);
    }
    return .{ .slot = address % storage_bound + path.o, .keys = keys };
}

fn named(encoded: []const u8, name: ?[]const u8) !u252 {
    const text = name orelse return error.UnnamedDerivation;
    const expected = try Felt.fromBytes(snKeccak(text));
    const provided = try Felt.fromHex(encoded);
    if (provided.value != expected.value) return error.NameDoesNotMatch;
    return provided.value;
}

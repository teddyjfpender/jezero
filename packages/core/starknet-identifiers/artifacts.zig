const std = @import("std");
const hash = @import("starknet-hash");
const keccak = @import("keccak");
const Felt = @import("primitives").Felt;

pub const SierraEntryPoint = struct { selector: Felt, function_index: u64 };
pub const Sierra = struct {
    version: []const u8,
    external: []const SierraEntryPoint,
    l1_handler: []const SierraEntryPoint,
    constructor: []const SierraEntryPoint,
    abi: []const u8,
    bytecode: []const Felt,
};
pub const CasmEntryPoint = struct { selector: Felt, offset: u64, builtins: []const []const u8 };
pub const Segment = union(enum) { leaf: usize, branch: []const Segment };
pub const Casm = struct {
    external: []const CasmEntryPoint,
    l1_handler: []const CasmEntryPoint,
    constructor: []const CasmEntryPoint,
    bytecode: []const Felt,
    segments: ?Segment = null,
};
pub const CompiledHashVersion = enum { poseidon_v1, blake2s_v2 };

const sierra_tag: u252 = 0x434f4e54524143545f434c4153535f56302e312e30;
const casm_tag: u252 = 0x434f4d50494c45445f434c4153535f5631;
pub const address_derivation_bound: u252 = (1 << 251) - 256;
const segment_depth_limit = 64;

pub fn sierraClassHash(input: Sierra) !Felt {
    if (!std.mem.eql(u8, input.version, "0.1.0")) return error.UnsupportedSierraClassVersion;
    var program = Sponge.init(.poseidon_v1);
    for (input.bytecode) |word| program.update(word.value);
    const abi = Felt.fromBytes(keccak.snKeccak(input.abi)) catch unreachable;
    const digest = hash.poseidonMany(&.{
        sierra_tag,
        sierraEntryPointHash(input.external),
        sierraEntryPointHash(input.l1_handler),
        sierraEntryPointHash(input.constructor),
        abi.value,
        program.finalize(),
    });
    return .{ .value = digest % address_derivation_bound };
}

fn sierraEntryPointHash(points: []const SierraEntryPoint) u252 {
    var state: hash.PoseidonSponge = .{};
    for (points) |point| {
        state.update(point.selector.value);
        state.update(point.function_index);
    }
    return state.finalize();
}

pub fn compiledClassHash(input: Casm, version: CompiledHashVersion) !Felt {
    var offset: usize = 0;
    const segment = input.segments orelse Segment{ .leaf = input.bytecode.len };
    const program = try bytecodeHash(input.bytecode, segment, version, &offset, 0);
    if (offset != input.bytecode.len) return error.InvalidSegmentLength;

    var state = Sponge.init(version);
    state.update(casm_tag);
    state.update(try casmEntryPointHash(input.external, version));
    state.update(try casmEntryPointHash(input.l1_handler, version));
    state.update(try casmEntryPointHash(input.constructor, version));
    state.update(program);
    return .{ .value = state.finalize() };
}

fn casmEntryPointHash(points: []const CasmEntryPoint, version: CompiledHashVersion) !u252 {
    var state = Sponge.init(version);
    for (points) |point| {
        var builtins = Sponge.init(version);
        for (point.builtins) |name| builtins.update(try shortString(name));
        state.update(point.selector.value);
        state.update(point.offset);
        state.update(builtins.finalize());
    }
    return state.finalize();
}

fn bytecodeHash(
    bytecode: []const Felt,
    segment: Segment,
    version: CompiledHashVersion,
    offset: *usize,
    depth: usize,
) error{ InvalidSegmentLength, SegmentTreeTooDeep }!u252 {
    if (depth >= segment_depth_limit) return error.SegmentTreeTooDeep;
    var state = Sponge.init(version);
    switch (segment) {
        .leaf => |length| {
            if (length > bytecode.len - offset.*) return error.InvalidSegmentLength;
            for (bytecode[offset.*..][0..length]) |word| state.update(word.value);
            offset.* += length;
            return state.finalize();
        },
        .branch => |children| {
            for (children) |child| {
                const start = offset.*;
                const digest = try bytecodeHash(bytecode, child, version, offset, depth + 1);
                state.update(offset.* - start);
                state.update(digest);
            }
            const plus_one: u256 = @as(u256, state.finalize()) + 1;
            return @intCast(if (plus_one == Felt.prime) 0 else plus_one);
        },
    }
}

const Sponge = union(CompiledHashVersion) {
    poseidon_v1: hash.PoseidonSponge,
    blake2s_v2: hash.Blake2Felt,

    fn init(version: CompiledHashVersion) Sponge {
        return switch (version) {
            .poseidon_v1 => .{ .poseidon_v1 = .{} },
            .blake2s_v2 => .{ .blake2s_v2 = .init() },
        };
    }

    fn update(self: *Sponge, value: u252) void {
        switch (self.*) {
            inline else => |*sponge| sponge.update(value),
        }
    }

    fn finalize(self: Sponge) u252 {
        return switch (self) {
            inline else => |sponge| sponge.finalize(),
        };
    }
};

pub const ParsedSierra = struct {
    arena: std.heap.ArenaAllocator,
    value: Sierra,

    /// Preserve a flattened ABI string. Flatten a structured Scarb ABI with the
    /// field order and whitespace used by the Starknet class hash tooling.
    pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) !ParsedSierra {
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const temp = arena.allocator();
        const root = try std.json.parseFromSliceLeaky(std.json.Value, temp, bytes, .{ .allocate = .alloc_always });
        const entrypoints = try field(root, "entry_points_by_type");
        const abi_value = try field(root, "abi");
        const abi = switch (abi_value) {
            .string => |serialized| serialized,
            .array => try flattenAbi(temp, abi_value),
            else => return error.InvalidArtifact,
        };
        const value: Sierra = .{
            .version = try jsonString(try field(root, "contract_class_version")),
            .external = try parseEntries(SierraEntryPoint, temp, try field(entrypoints, "EXTERNAL")),
            .l1_handler = try parseEntries(SierraEntryPoint, temp, try field(entrypoints, "L1_HANDLER")),
            .constructor = try parseEntries(SierraEntryPoint, temp, try field(entrypoints, "CONSTRUCTOR")),
            .abi = abi,
            .bytecode = try parseWords(temp, try field(root, "sierra_program")),
        };
        return .{ .arena = arena, .value = value };
    }

    pub fn deinit(self: *ParsedSierra) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

fn flattenAbi(allocator: std.mem.Allocator, value: std.json.Value) ![]const u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    errdefer output.deinit();
    try writeAbiEntries(&output.writer, value, 0);
    return output.toOwnedSlice();
}

fn writeAbiEntries(writer: *std.Io.Writer, value: std.json.Value, depth: usize) error{ InvalidArtifact, WriteFailed }!void {
    if (value != .array or depth >= 64) return error.InvalidArtifact;
    try writer.writeByte('[');
    for (value.array.items, 0..) |entry, index| {
        if (index != 0) try writer.writeAll(", ");
        try writer.writeAll("{\"type\": ");
        const kind = try jsonString(try field(entry, "type"));
        const entry_kind = std.meta.stringToEnum(AbiKind, kind) orelse return error.InvalidArtifact;
        try writeAbiString(writer, kind);
        try writeAbiStringField(writer, entry, "name");
        switch (entry_kind) {
            .function, .l1_handler => {
                try writeAbiMembers(writer, entry, "inputs", &.{ "name", "type" });
                try writeAbiMembers(writer, entry, "outputs", &.{"type"});
                try writeAbiStringField(writer, entry, "state_mutability");
            },
            .event => {
                if (entry.object.get("kind")) |event_kind| {
                    const kind_name = try jsonString(event_kind);
                    try writeAbiStringField(writer, entry, "kind");
                    const members = if (std.mem.eql(u8, kind_name, "struct")) "members" else if (std.mem.eql(u8, kind_name, "enum")) "variants" else return error.InvalidArtifact;
                    try writeAbiMembers(writer, entry, members, &.{ "name", "type", "kind" });
                } else {
                    try writeAbiMembers(writer, entry, "inputs", &.{ "name", "type" });
                }
            },
            .@"struct" => try writeAbiMembers(writer, entry, "members", &.{ "name", "type" }),
            .@"enum" => try writeAbiMembers(writer, entry, "variants", &.{ "name", "type" }),
            .constructor => try writeAbiMembers(writer, entry, "inputs", &.{ "name", "type" }),
            .impl => try writeAbiStringField(writer, entry, "interface_name"),
            .interface => {
                try writer.writeAll(", \"items\": ");
                try writeAbiEntries(writer, try field(entry, "items"), depth + 1);
            },
        }
        try writer.writeByte('}');
    }
    try writer.writeByte(']');
}

const AbiKind = enum { function, l1_handler, event, @"struct", @"enum", constructor, impl, interface };

fn writeAbiMembers(writer: *std.Io.Writer, entry: std.json.Value, name: []const u8, fields: []const []const u8) !void {
    const members = try field(entry, name);
    if (members != .array) return error.InvalidArtifact;
    try writer.print(", \"{s}\": [", .{name});
    for (members.array.items, 0..) |member, index| {
        if (index != 0) try writer.writeAll(", ");
        try writer.writeByte('{');
        for (fields, 0..) |field_name, field_index| {
            if (field_index != 0) try writer.writeAll(", ");
            try writer.print("\"{s}\": ", .{field_name});
            try writeAbiString(writer, try jsonString(try field(member, field_name)));
        }
        try writer.writeByte('}');
    }
    try writer.writeByte(']');
}

fn writeAbiStringField(writer: *std.Io.Writer, entry: std.json.Value, name: []const u8) !void {
    try writer.print(", \"{s}\": ", .{name});
    try writeAbiString(writer, try jsonString(try field(entry, name)));
}

fn writeAbiString(writer: *std.Io.Writer, string: []const u8) !void {
    try std.json.Stringify.value(string, .{ .escape_unicode = true }, writer);
}

test "structured Scarb ABI uses Starknet field order and separators" {
    const json =
        \\[ {"items":[{"outputs":[{"type":"felt252"}],"name":"get","type":"function","state_mutability":"view","inputs":[]}],"name":"I","type":"interface"},
        \\  {"kind":"struct","members":[{"kind":"data","type":"felt252","name":"value"}],"type":"event","name":"Incremented"} ]
    ;
    const allocator = std.testing.allocator;
    const abi = try std.json.parseFromSlice(std.json.Value, allocator, json, .{});
    defer abi.deinit();
    const flattened = try flattenAbi(allocator, abi.value);
    defer allocator.free(flattened);
    try std.testing.expectEqualStrings(
        \\[{"type": "interface", "name": "I", "items": [{"type": "function", "name": "get", "inputs": [], "outputs": [{"type": "felt252"}], "state_mutability": "view"}]}, {"type": "event", "name": "Incremented", "kind": "struct", "members": [{"name": "value", "type": "felt252", "kind": "data"}]}]
    , flattened);
}

pub const ParsedCasm = struct {
    arena: std.heap.ArenaAllocator,
    value: Casm,

    pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) !ParsedCasm {
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const temp = arena.allocator();
        const root = try std.json.parseFromSliceLeaky(std.json.Value, temp, bytes, .{ .allocate = .alloc_always });
        const entrypoints = try field(root, "entry_points_by_type");
        const segments = root.object.get("bytecode_segment_lengths") orelse .null;
        const value: Casm = .{
            .external = try parseEntries(CasmEntryPoint, temp, try field(entrypoints, "EXTERNAL")),
            .l1_handler = try parseEntries(CasmEntryPoint, temp, try field(entrypoints, "L1_HANDLER")),
            .constructor = try parseEntries(CasmEntryPoint, temp, try field(entrypoints, "CONSTRUCTOR")),
            .bytecode = try parseWords(temp, try field(root, "bytecode")),
            .segments = if (segments != .null) try parseSegment(temp, segments, 0) else null,
        };
        return .{ .arena = arena, .value = value };
    }

    pub fn deinit(self: *ParsedCasm) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

fn parseEntries(comptime T: type, alloc: std.mem.Allocator, raw: std.json.Value) ![]const T {
    if (raw != .array) return error.InvalidArtifact;
    const entries = try alloc.alloc(T, raw.array.items.len);
    for (raw.array.items, entries) |entry, *out| {
        const selector = try Felt.fromHex(try jsonString(try field(entry, "selector")));
        out.* = if (T == SierraEntryPoint)
            .{
                .selector = selector,
                .function_index = try jsonUInt(u64, try field(entry, "function_idx")),
            }
        else
            .{
                .selector = selector,
                .offset = try jsonUInt(u64, try field(entry, "offset")),
                .builtins = try parseBuiltins(alloc, try field(entry, "builtins")),
            };
    }
    return entries;
}

fn parseWords(alloc: std.mem.Allocator, value: std.json.Value) ![]const Felt {
    if (value != .array) return error.InvalidArtifact;
    const words = try alloc.alloc(Felt, value.array.items.len);
    for (value.array.items, words) |word, *out| out.* = try Felt.fromHex(try jsonString(word));
    return words;
}

fn parseBuiltins(alloc: std.mem.Allocator, value: std.json.Value) ![]const []const u8 {
    if (value != .array) return error.InvalidArtifact;
    const names = try alloc.alloc([]const u8, value.array.items.len);
    for (value.array.items, names) |name, *out| out.* = try jsonString(name);
    return names;
}

fn parseSegment(alloc: std.mem.Allocator, value: std.json.Value, depth: usize) !Segment {
    if (depth >= segment_depth_limit) return error.SegmentTreeTooDeep;
    if (value != .array) return .{ .leaf = try jsonUInt(usize, value) };
    const children = try alloc.alloc(Segment, value.array.items.len);
    for (value.array.items, children) |child, *out| out.* = try parseSegment(alloc, child, depth + 1);
    return .{ .branch = children };
}

fn field(object: std.json.Value, name: []const u8) error{InvalidArtifact}!std.json.Value {
    if (object != .object) return error.InvalidArtifact;
    return object.object.get(name) orelse error.InvalidArtifact;
}

fn jsonString(value: std.json.Value) error{InvalidArtifact}![]const u8 {
    return if (value == .string) value.string else error.InvalidArtifact;
}

fn jsonUInt(comptime T: type, value: std.json.Value) error{InvalidArtifact}!T {
    if (value == .integer) return std.math.cast(T, value.integer) orelse error.InvalidArtifact;
    if (value != .number_string) return error.InvalidArtifact;
    for (value.number_string) |digit| if (!std.ascii.isDigit(digit)) return error.InvalidArtifact;
    return std.fmt.parseInt(T, value.number_string, 10) catch error.InvalidArtifact;
}

pub fn shortString(input: []const u8) error{InvalidShortString}!u252 {
    if (input.len > 31 or !ascii(input)) return error.InvalidShortString;
    var word: u252 = 0;
    for (input) |byte| word = (word << 8) | byte;
    return word;
}

fn ascii(input: []const u8) bool {
    for (input) |byte| if (!std.ascii.isAscii(byte)) return false;
    return true;
}

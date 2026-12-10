//! Cairo ABI calldata for Sierra artifacts and flattened RPC classes.
const std = @import("std");
const json = std.json;
const Value = json.Value;
const Allocator = std.mem.Allocator;
const Felt = @import("primitives").Felt;
const snKeccak = @import("keccak").snKeccak;

pub const Limits = struct {
    max_input_bytes: usize = 4 * 1024 * 1024,
    max_words: usize = 1 << 20,
    max_depth: usize = 64,
};

pub const Abi = struct {
    arena: std.heap.ArenaAllocator,
    functions: std.StringHashMapUnmanaged(Function) = .empty,
    events: std.StringHashMapUnmanaged(Value) = .empty,
    types: std.StringHashMapUnmanaged(Value) = .empty,
    limits: Limits,

    const Function = struct { inputs: []const Value, outputs: []const Value };

    /// Accept a whole Sierra artifact, a flattened Sierra artifact or the ABI array.
    pub fn parse(gpa: Allocator, bytes: []const u8, limits: Limits) !Abi {
        if (bytes.len > limits.max_input_bytes or limits.max_depth == 0) return error.AbiLimit;
        var result: Abi = .{ .arena = std.heap.ArenaAllocator.init(gpa), .limits = limits };
        errdefer result.deinit();
        const gpa_arena = result.arena.allocator();
        var entries = try json.parseFromSliceLeaky(Value, gpa_arena, bytes, .{ .allocate = .alloc_always });
        if (entries == .object) entries = try get(entries, "abi");
        if (entries == .string) entries = try json.parseFromSliceLeaky(Value, gpa_arena, entries.string, .{});
        try result.index(gpa_arena, try array(entries), false);
        return result;
    }

    pub fn deinit(self: *Abi) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn index(self: *Abi, allocator: Allocator, entries: []const Value, in_interface: bool) !void {
        for (entries) |entry| {
            const kind = try text(try get(entry, "type"));
            if (eq(kind, "function") or eq(kind, "constructor")) {
                const name = try text(try get(entry, "name"));
                const inputs = try array(try get(entry, "inputs"));
                const existing = try self.functions.getOrPut(allocator, name);
                if (existing.found_existing) return error.DuplicateFunction;
                existing.value_ptr.* = .{
                    .inputs = inputs,
                    .outputs = if (entry.object.get("outputs")) |outputs| try array(outputs) else &.{},
                };
            } else if (eq(kind, "interface")) {
                if (in_interface) return error.InvalidAbi;
                try self.index(allocator, try array(try get(entry, "items")), true);
            } else if (eq(kind, "event")) {
                const name = try text(try get(entry, "name"));
                const existing = try self.events.getOrPut(allocator, name);
                if (existing.found_existing) return error.DuplicateEvent;
                existing.value_ptr.* = entry;
            } else if (eq(kind, "enum") or eq(kind, "struct")) {
                const name = try text(try get(entry, "name"));
                const existing = try self.types.getOrPut(allocator, name);
                if (existing.found_existing) return error.DuplicateType;
                existing.value_ptr.* = entry;
            }
        }
    }

    /// Named object or ordered list of values. Numbers requiring more than the
    /// JSON safe-integer range may be represented by decimal or hexadecimal strings.
    pub fn encode(self: *const Abi, gpa: Allocator, name: []const u8, args: []const u8) ![]Felt {
        if (args.len > self.limits.max_input_bytes) return error.AbiLimit;
        const function = self.functions.get(name) orelse return error.UnknownFunction;
        var temp = std.heap.ArenaAllocator.init(gpa);
        defer temp.deinit();
        const values = try json.parseFromSliceLeaky(Value, temp.allocator(), args, .{ .parse_numbers = false });
        var encoder: Encoder = .{ .abi = self, .allocator = gpa };
        defer encoder.words.deinit(gpa);
        try encoder.fields(function.inputs, values, 0);
        return encoder.words.toOwnedSlice(gpa);
    }

    /// Decode returndata to a JSON array, preserving integers as decimal strings.
    pub fn decode(self: *const Abi, gpa: Allocator, name: []const u8, words: []const Felt) ![]u8 {
        const function = self.functions.get(name) orelse return error.UnknownFunction;
        if (words.len > self.limits.max_words) return error.AbiLimit;
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var decoder: Decoder = .{ .abi = self, .allocator = arena.allocator(), .remaining = self.limits.max_words };
        var cursor: WordCursor = .{ .rest = words };
        const output = try decoder.outputs(function.outputs, &cursor);
        if (cursor.rest.len != 0) return error.UnusedAbiWords;
        return json.Stringify.valueAlloc(gpa, output, .{});
    }

    /// Decode a log beneath the named event root. Nested variants preserve their names.
    pub fn decodeEvent(self: *const Abi, gpa: Allocator, name: []const u8, keys: []const Felt, data: []const Felt) ![]u8 {
        if (keys.len > self.limits.max_words or data.len > self.limits.max_words - keys.len) return error.AbiLimit;
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var decoder: Decoder = .{ .abi = self, .allocator = arena.allocator(), .remaining = self.limits.max_words };
        var log: EventCursor = .{ .keys = .{ .rest = keys }, .data = .{ .rest = data } };
        const result = try decoder.event(name, &log, 0);
        if (log.keys.rest.len != 0 or log.data.rest.len != 0) return error.UnusedAbiWords;
        return json.Stringify.valueAlloc(gpa, result, .{});
    }
};

const Encoder = struct {
    abi: *const Abi,
    allocator: Allocator,
    words: std.ArrayList(Felt) = .empty,

    fn fields(self: *Encoder, members: []const Value, values: Value, depth: usize) anyerror!void {
        const count = switch (values) {
            .array => values.array.items.len,
            .object => values.object.count(),
            else => return error.InvalidArgument,
        };
        if (members.len != count) return error.IncorrectArity;
        for (members, 0..) |member, i| {
            const argument = if (values == .array) values.array.items[i] else values.object.get(try text(try get(member, "name"))) orelse return error.MissingArgument;
            try self.value(try text(try get(member, "type")), argument, depth + 1);
        }
    }

    fn push(self: *Encoder, field: Felt) !void {
        if (self.words.items.len >= self.abi.limits.max_words) return error.AbiLimit;
        try self.words.append(self.allocator, field);
    }

    fn value(self: *Encoder, kind: []const u8, input: Value, depth: usize) anyerror!void {
        if (depth >= self.abi.limits.max_depth) return error.AbiLimit;
        if (builtinInteger(kind)) |integer| return self.int(integer, input);
        if (eq(kind, "core::bool")) {
            if (input != .bool) return error.InvalidArgument;
            return self.push(Felt.fromSmall(@intFromBool(input.bool)));
        }
        if (eq(kind, "core::byte_array::ByteArray")) return self.byteArray(input);
        if (eq(kind, "()")) {
            if (input != .null and (input != .array or input.array.items.len != 0)) return error.InvalidArgument;
            return;
        }
        for ([_][]const u8{ "core::array::Array::<", "core::array::Span::<", "core::box::Box::<" }) |prefix| {
            if (std.mem.startsWith(u8, kind, prefix) and std.mem.endsWith(u8, kind, ">")) {
                const element = kind[prefix.len .. kind.len - 1];
                if (eq(prefix, "core::box::Box::<")) return self.value(element, input, depth + 1);
                const items = try array(input);
                try self.push(Felt.fromSmall(items.len));
                for (items) |item| try self.value(element, item, depth + 1);
                return;
            }
        }
        if (kind.len > 2 and kind[0] == '(' and kind[kind.len - 1] == ')')
            return self.tuple(kind[1 .. kind.len - 1], try array(input), depth);
        const definition = self.abi.types.get(kind) orelse return error.UnsupportedAbiType;
        if (eq(try text(try get(definition, "type")), "struct"))
            return self.fields(try array(try get(definition, "members")), input, depth);
        return self.variant(try array(try get(definition, "variants")), input, depth);
    }

    fn tuple(self: *Encoder, tuple_type: []const u8, values: []const Value, depth: usize) anyerror!void {
        var nesting: usize = 0;
        var start: usize = 0;
        var index: usize = 0;
        for (tuple_type, 0..) |byte, offset| switch (byte) {
            '(', '<', '[' => nesting += 1,
            ')', '>', ']' => {
                if (nesting == 0) return error.UnsupportedAbiType;
                nesting -= 1;
            },
            ',' => if (nesting == 0) {
                if (index == values.len) return error.IncorrectArity;
                try self.value(std.mem.trim(u8, tuple_type[start..offset], " "), values[index], depth + 1);
                start = offset + 1;
                index += 1;
            },
            else => {},
        };
        if (nesting != 0) return error.UnsupportedAbiType;
        const component = std.mem.trim(u8, tuple_type[start..], " ");
        if (component.len != 0) {
            if (index == values.len) return error.IncorrectArity;
            try self.value(component, values[index], depth + 1);
            index += 1;
        }
        if (index != values.len) return error.IncorrectArity;
    }

    fn variant(self: *Encoder, variants: []const Value, input: Value, depth: usize) anyerror!void {
        if (input != .object or input.object.count() != 1) return error.InvalidEnum;
        const selected = input.object.keys()[0];
        for (variants, 0..) |item, index| {
            if (!eq(try text(try get(item, "name")), selected)) continue;
            try self.push(Felt.fromSmall(index));
            return self.value(try text(try get(item, "type")), input.object.values()[0], depth + 1);
        }
        return error.InvalidEnum;
    }

    fn int(self: *Encoder, shape: Integer, input: Value) !void {
        const number = try parseInteger(input);
        if (shape == .felt) {
            if (number < 0 or number >= Felt.prime) return error.InvalidArgument;
            return self.push(try Felt.fromInt(@intCast(number)));
        }
        const bits = @backingInt(shape);
        if (bits < 0) {
            const bound = @as(i257, 1) << @as(u9, @intCast(-bits - 1));
            if (number < -bound or number >= bound) return error.InvalidArgument;
            return self.push(try Felt.fromInt(@intCast(if (number < 0) number + Felt.prime else number)));
        }
        if (number < 0 or @as(u257, @intCast(number)) >= (@as(u257, 1) << @as(u9, @intCast(bits))))
            return error.InvalidArgument;
        if (shape == .u256) {
            const limbs = @import("primitives").U256.fromInt(@intCast(number)).calldata();
            for (limbs) |limb| try self.push(limb);
        } else try self.push(try Felt.fromInt(@intCast(number)));
    }

    fn byteArray(self: *Encoder, input: Value) !void {
        const bytes = try text(input);
        const full = bytes.len / 31;
        try self.push(Felt.fromSmall(full));
        for (0..full) |i| try self.push(shortWord(bytes[i * 31 ..][0..31]));
        try self.push(shortWord(bytes[full * 31 ..]));
        try self.push(Felt.fromSmall(bytes.len % 31));
    }
};

const Integer = enum(i16) {
    felt = 0,
    u8 = 8,
    u16 = 16,
    u32 = 32,
    u64 = 64,
    u96 = 96,
    u128 = 128,
    u160 = 160,
    bytes31 = 248,
    path_felt = 251,
    u256 = 256,
    i8 = -8,
    i16 = -16,
    i32 = -32,
    i64 = -64,
    i128 = -128,
};

fn builtinInteger(kind: []const u8) ?Integer {
    if (eq(kind, "core::felt252")) return .felt;
    if (eq(kind, "core::bytes_31::bytes31")) return .bytes31;
    if (eq(kind, "core::starknet::class_hash::ClassHash") or
        eq(kind, "core::starknet::class_hash::CompiledClassHash")) return .felt;
    if (eq(kind, "core::starknet::contract_address::ContractAddress") or
        eq(kind, "core::starknet::storage_access::StorageAddress") or
        eq(kind, "core::starknet::storage_access::StorageBaseAddress")) return .path_felt;
    if (eq(kind, "core::starknet::eth_address::EthAddress")) return .u160;
    const prefix = "core::integer::";
    if (!std.mem.startsWith(u8, kind, prefix)) return null;
    const name = kind[prefix.len..];
    if (eq(name, "usize")) return .u32;
    if (eq(name, "path_felt") or eq(name, "felt")) return null;
    return std.meta.stringToEnum(Integer, name);
}

fn parseInteger(value: Value) !i257 {
    const source = switch (value) {
        .integer => return value.integer,
        .number_string => value.number_string,
        .string => value.string,
        else => return error.InvalidArgument,
    };
    const offset: usize = @intFromBool(std.mem.startsWith(u8, source, "-"));
    const is_hex = std.mem.startsWith(u8, source[offset..], "0x");
    const body = source[offset + 2 * @as(usize, @intFromBool(is_hex)) ..];
    if (body.len == 0 or body.len > 78) return error.InvalidArgument;
    for (body) |digit| {
        if (!(if (is_hex) std.ascii.isHex(digit) else std.ascii.isDigit(digit))) return error.InvalidArgument;
    }
    const number = std.fmt.parseInt(i257, body, if (is_hex) 16 else 10) catch return error.InvalidArgument;
    return if (offset == 1) -number else number;
}

fn shortWord(bytes: []const u8) Felt {
    var padded: [32]u8 = @splat(0);
    @memcpy(padded[32 - bytes.len ..], bytes);
    return Felt.fromBytes(padded) catch unreachable;
}

fn eq(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn get(value: Value, key: []const u8) !Value {
    if (value != .object) return error.InvalidAbi;
    return value.object.get(key) orelse error.InvalidAbi;
}

fn text(value: Value) ![]const u8 {
    return if (value == .string) value.string else error.InvalidArgument;
}

fn array(value: Value) ![]const Value {
    return if (value == .array) value.array.items else error.InvalidArgument;
}

const WordCursor = struct {
    rest: []const Felt,

    fn take(self: *WordCursor) !Felt {
        if (self.rest.len == 0) return error.TruncatedAbiWords;
        const word = self.rest[0];
        _ = try Felt.fromInt(word.value);
        self.rest = self.rest[1..];
        return word;
    }

    fn size(self: *WordCursor) !usize {
        return std.math.cast(usize, (try self.take()).value) orelse error.AbiLimit;
    }
};

const EventCursor = struct { keys: WordCursor, data: WordCursor };

const Decoder = struct {
    abi: *const Abi,
    allocator: Allocator,
    remaining: usize,

    fn step(self: *Decoder, depth: usize) !void {
        if (depth >= self.abi.limits.max_depth or self.remaining == 0) return error.AbiLimit;
        self.remaining -= 1;
    }

    fn outputs(self: *Decoder, definitions: []const Value, cursor: *WordCursor) !Value {
        var result: json.Array = .init(self.allocator);
        for (definitions) |definition| try result.append(try self.value(try text(try get(definition, "type")), cursor, 0));
        return .{ .array = result };
    }

    fn value(self: *Decoder, kind: []const u8, cursor: *WordCursor, depth: usize) anyerror!Value {
        try self.step(depth);
        if (builtinInteger(kind)) |shape| return self.integer(shape, cursor);
        if (eq(kind, "()")) return .null;
        if (eq(kind, "core::bool")) {
            const word = (try cursor.take()).value;
            if (word > 1) return error.InvalidArgument;
            return .{ .bool = word == 1 };
        }
        if (eq(kind, "core::byte_array::ByteArray")) return self.byteArray(cursor);
        for ([_][]const u8{ "core::array::Array::<", "core::array::Span::<", "core::box::Box::<" }) |prefix| {
            if (std.mem.startsWith(u8, kind, prefix) and std.mem.endsWith(u8, kind, ">")) {
                const inner = kind[prefix.len .. kind.len - 1];
                if (eq(prefix, "core::box::Box::<")) return self.value(inner, cursor, depth + 1);
                const size = try cursor.size();
                if (size > self.remaining) return error.AbiLimit;
                var elements: json.Array = .init(self.allocator);
                for (0..size) |_| try elements.append(try self.value(inner, cursor, depth + 1));
                return .{ .array = elements };
            }
        }
        if (kind.len > 2 and kind[0] == '(' and kind[kind.len - 1] == ')')
            return self.tuple(kind[1 .. kind.len - 1], cursor, depth);
        const definition = self.abi.types.get(kind) orelse return error.UnsupportedAbiType;
        var values: json.ObjectMap = .{};
        if (eq(try text(try get(definition, "type")), "struct")) {
            for (try array(try get(definition, "members"))) |member| {
                const name = try text(try get(member, "name"));
                try values.put(self.allocator, name, try self.value(try text(try get(member, "type")), cursor, depth + 1));
            }
        } else {
            const variants = try array(try get(definition, "variants"));
            const index = try cursor.size();
            if (index >= variants.len) return error.InvalidEnum;
            const variant = variants[index];
            try values.put(self.allocator, try text(try get(variant, "name")), try self.value(try text(try get(variant, "type")), cursor, depth + 1));
        }
        return .{ .object = values };
    }

    fn tuple(self: *Decoder, kind: []const u8, cursor: *WordCursor, depth: usize) anyerror!Value {
        var result: json.Array = .init(self.allocator);
        var nesting: usize = 0;
        var start: usize = 0;
        for (kind, 0..) |byte, i| switch (byte) {
            '<', '(', '[' => nesting += 1,
            '>', ')', ']' => {
                if (nesting == 0) return error.UnsupportedAbiType;
                nesting -= 1;
            },
            ',' => if (nesting == 0) {
                try result.append(try self.value(std.mem.trim(u8, kind[start..i], " "), cursor, depth + 1));
                start = i + 1;
            },
            else => {},
        };
        if (nesting != 0) return error.UnsupportedAbiType;
        const last = std.mem.trim(u8, kind[start..], " ");
        if (last.len != 0) try result.append(try self.value(last, cursor, depth + 1));
        return .{ .array = result };
    }

    fn integer(self: *Decoder, kind: Integer, cursor: *WordCursor) !Value {
        const low = (try cursor.take()).value;
        if (kind == .felt) return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}", .{low}) };
        const width = @backingInt(kind);
        if (width < 0) {
            const limit: u256 = @as(u256, 1) << @as(u8, @intCast(-width - 1));
            const decoded = if (low < limit) @as(i257, low) else negative: {
                if (low < Felt.prime - limit) return error.InvalidArgument;
                break :negative @as(i257, low) - Felt.prime;
            };
            return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}", .{decoded}) };
        }
        if (kind == .u256) {
            const high = (try cursor.take()).value;
            if (low > std.math.maxInt(u128) or high > std.math.maxInt(u128)) return error.InvalidArgument;
            const value_wide = @as(u256, high) << 128 | low;
            return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}", .{value_wide}) };
        }
        if (@as(u256, low) >= @as(u256, 1) << @as(u8, @intCast(width))) return error.InvalidArgument;
        return .{ .string = try std.fmt.allocPrint(self.allocator, "{d}", .{low}) };
    }

    fn byteArray(self: *Decoder, cursor: *WordCursor) !Value {
        const count = try cursor.size();
        if (count > self.abi.limits.max_input_bytes / 31 or count > cursor.rest.len) return error.AbiLimit;
        const result = try self.allocator.alloc(u8, count * 31 + 30);
        for (0..count) |i| {
            const word = (try cursor.take()).bytes();
            if (word[0] != 0) return error.InvalidArgument;
            @memcpy(result[i * 31 ..][0..31], word[1..]);
        }
        const pending = (try cursor.take()).bytes();
        const size = try cursor.size();
        if (size > 30 or !std.mem.allEqual(u8, pending[0 .. pending.len - size], 0)) return error.InvalidArgument;
        @memcpy(result[count * 31 ..][0..size], pending[pending.len - size ..]);
        const bytes = result[0 .. count * 31 + size];
        if (std.unicode.utf8ValidateSlice(bytes)) return .{ .string = bytes };
        return .{ .string = try std.fmt.allocPrint(self.allocator, "0x{x}", .{bytes}) };
    }

    fn event(self: *Decoder, name: []const u8, log: *EventCursor, depth: usize) anyerror!Value {
        try self.step(depth);
        const definition = self.abi.events.get(name) orelse return error.UnknownEvent;
        if (eq(try text(try get(definition, "kind")), "enum")) {
            return self.eventVariant(try array(try get(definition, "variants")), log, depth);
        }
        var fields: json.ObjectMap = .{};
        for (try array(try get(definition, "members"))) |field| {
            const key = try text(try get(field, "name"));
            const kind = try text(try get(field, "kind"));
            const field_type = try text(try get(field, "type"));
            const data = if (eq(kind, "key"))
                try self.value(field_type, &log.keys, depth + 1)
            else if (eq(kind, "data"))
                try self.value(field_type, &log.data, depth + 1)
            else if (eq(kind, "nested") or eq(kind, "flat"))
                try self.event(field_type, log, depth + 1)
            else
                return error.InvalidAbi;
            try fields.put(self.allocator, key, data);
        }
        return .{ .object = fields };
    }

    fn eventVariant(self: *Decoder, variants: []const Value, log: *EventCursor, depth: usize) anyerror!Value {
        var match: ?struct { name: []const u8, data: Value, cursor: EventCursor } = null;
        for (variants) |variant| {
            try self.step(depth);
            const kind = try text(try get(variant, "kind"));
            const member = try text(try get(variant, "name"));
            var candidate = log.*;
            if (eq(kind, "nested")) {
                if (candidate.keys.rest.len == 0 or
                    !std.mem.eql(u8, &candidate.keys.rest[0].bytes(), &snKeccak(member)))
                    continue;
                _ = try candidate.keys.take();
            } else if (!eq(kind, "flat")) return error.InvalidAbi;
            const data = self.event(try text(try get(variant, "type")), &candidate, depth + 1) catch |err| switch (err) {
                error.UnknownEventSelector => if (eq(kind, "flat")) continue else return err,
                else => return err,
            };
            if (match != null) return error.AmbiguousEventSelector;
            match = .{ .name = member, .data = data, .cursor = candidate };
        }
        const selected = match orelse return error.UnknownEventSelector;
        var object: json.ObjectMap = .{};
        try object.put(self.allocator, selected.name, selected.data);
        log.* = selected.cursor;
        return .{ .object = object };
    }
};

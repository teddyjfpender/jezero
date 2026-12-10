//! Structural preflight for the pinned strict Blakenet declared-call CASM image.
const std = @import("std");
const Felt = @import("primitives").Felt;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

const max_casm_bytes = 64 * 1024;
const max_words = 1024;
const max_segments = 64;
const max_hints = 128;
const max_entries = 64;
const prime_text = "0x800000000000011000000000000000000000000000000000000000000000001";

pub const Error = Allocator.Error || error{
    CasmTextBound,
    BytecodeWordBound,
    SegmentTableBound,
    HintTableBound,
    EntrypointTableBound,
    InvalidCasm,
    NonCanonicalCasm,
    UnsupportedCompiler,
    InvalidBytecodeWord,
    InvalidSegmentTable,
    InvalidHintTable,
    UnsupportedHint,
    UnsupportedHintOperand,
    HintMirrorMismatch,
    InvalidEntrypoint,
    UnsupportedEntrypoint,
    UnsupportedBuiltin,
    MissingEntrypoint,
};

pub const Image = struct {
    entry_offset: u16,
    bytecode_words: u16,
    has_syscall_hints: bool,
};

/// Check the selected external entry and the bytecode, segment, entry and hint tables.
/// Call execution, state, gas and proof checks remain with the validator.
pub fn check(allocator: Allocator, casm: []const u8, selector: Felt) Error!Image {
    if (casm.len > max_casm_bytes) return error.CasmTextBound;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const temp = arena.allocator();
    const root = std.json.parseFromSliceLeaky(Value, temp, casm, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidCasm,
    };
    if (root != .object) return error.InvalidCasm;
    if (!keys(root, &.{ "prime", "compiler_version", "bytecode", "bytecode_segment_lengths", "hints", "pythonic_hints", "entry_points_by_type" }))
        return error.NonCanonicalCasm;
    if (!isString(field(root, "prime"), prime_text) or !isString(field(root, "compiler_version"), "2.19.5"))
        return error.UnsupportedCompiler;

    const words = array(field(root, "bytecode")) orelse return error.InvalidCasm;
    if (words.len == 0 or words.len > max_words) return error.BytecodeWordBound;
    for (words) |word| {
        _ = hexFelt(word) orelse return error.InvalidBytecodeWord;
    }
    try checkSegments(field(root, "bytecode_segment_lengths"), words.len);
    const has_syscall_hints = try checkHints(field(root, "hints"), field(root, "pythonic_hints"), words.len);
    const offset = try checkEntries(field(root, "entry_points_by_type"), selector, words.len);

    const canonical = try std.json.Stringify.valueAlloc(temp, root, .{});
    if (!std.mem.eql(u8, canonical, casm)) return error.NonCanonicalCasm;
    return .{ .entry_offset = @intCast(offset), .bytecode_words = @intCast(words.len), .has_syscall_hints = has_syscall_hints };
}

fn checkSegments(value: Value, word_count: usize) Error!void {
    const segments = array(value) orelse return error.InvalidSegmentTable;
    if (segments.len > max_segments) return error.SegmentTableBound;
    var remaining = word_count;
    for (segments) |item| {
        const segment = pos(item) orelse return error.InvalidSegmentTable;
        if (segment == 0 or segment > remaining) return error.InvalidSegmentTable;
        remaining -= segment;
    }
    if (remaining != 0) return error.InvalidSegmentTable;
}

fn checkEntries(value: Value, selector: Felt, word_count: usize) Error!usize {
    if (!keys(value, &.{ "EXTERNAL", "L1_HANDLER", "CONSTRUCTOR" })) return error.InvalidEntrypoint;
    const entry_points = array(field(value, "EXTERNAL")) orelse return error.InvalidEntrypoint;
    if (entry_points.len > max_entries) return error.EntrypointTableBound;
    for ([_][]const u8{ "L1_HANDLER", "CONSTRUCTOR" }) |kind| {
        const table = array(field(value, kind)) orelse return error.InvalidEntrypoint;
        if (table.len != 0) return error.UnsupportedEntrypoint;
    }
    var previous: u252 = 0;
    var selected: ?usize = null;
    for (entry_points) |entry| {
        if (!keys(entry, &.{ "selector", "offset", "builtins" })) return error.InvalidEntrypoint;
        const id = hexFelt(field(entry, "selector")) orelse return error.InvalidEntrypoint;
        const offset = pos(field(entry, "offset")) orelse return error.InvalidEntrypoint;
        if (id.value <= previous or offset >= word_count) return error.InvalidEntrypoint;
        previous = id.value;
        const builtins = array(field(entry, "builtins")) orelse return error.InvalidEntrypoint;
        if (builtins.len != 1 or !isString(builtins[0], "range_check")) return error.UnsupportedBuiltin;
        if (id.value == selector.value) selected = offset;
    }
    return selected orelse error.MissingEntrypoint;
}

fn checkHints(typed_value: Value, pythonic_value: Value, word_count: usize) Error!bool {
    const typed = array(typed_value) orelse return error.InvalidHintTable;
    const pythonic = array(pythonic_value) orelse return error.HintMirrorMismatch;
    if (typed.len > max_hints or pythonic.len > max_hints) return error.HintTableBound;
    if (typed.len != pythonic.len) return error.HintMirrorMismatch;
    var first_pc: usize = 0;
    var has_syscall_hints = false;
    for (typed, pythonic) |typed_row, python_row| {
        const row = array(typed_row) orelse return error.InvalidHintTable;
        if (row.len != 2) return error.InvalidHintTable;
        const pc = pos(row[0]) orelse return error.InvalidHintTable;
        if (pc < first_pc or pc >= word_count) return error.InvalidHintTable;
        first_pc = pc + 1;
        const group = array(row[1]) orelse return error.InvalidHintTable;
        if (group.len != 1) return error.InvalidHintTable;
        const hint = try decodeHint(group[0]);
        has_syscall_hints = has_syscall_hints or hint == .syscall;

        const mirror = array(python_row) orelse return error.HintMirrorMismatch;
        if (mirror.len != 2 or pos(mirror[0]) != pc) return error.HintMirrorMismatch;
        const strings = array(mirror[1]) orelse return error.HintMirrorMismatch;
        if (strings.len != 1) return error.HintMirrorMismatch;
        var buffer: [112]u8 = undefined;
        if (!isString(strings[0], hint.python(&buffer))) return error.HintMirrorMismatch;
    }
    return has_syscall_hints;
}

const Hint = union(enum) {
    alloc,
    gas: u32,
    syscall: u32,

    fn python(self: Hint, buffer: []u8) []const u8 {
        return switch (self) {
            .alloc => "memory[ap + 0] = segments.add()",
            .gas => |gas| std.fmt.bufPrint(buffer, "memory[ap + 0] = {d} <= memory[fp + -6]", .{gas}) catch unreachable,
            .syscall => |displacement| if (displacement == 0)
                "syscall_handler.syscall(syscall_ptr=memory[fp + -5])"
            else
                std.fmt.bufPrint(buffer, "syscall_handler.syscall(syscall_ptr=memory[fp + -5] + {d})", .{displacement}) catch unreachable,
        };
    }
};

fn decodeHint(value: Value) Error!Hint {
    if (keys(value, &.{"AllocSegment"})) {
        const alloc = field(value, "AllocSegment");
        if (!keys(alloc, &.{"dst"}) or !cell(field(alloc, "dst"), "AP", 0)) return error.UnsupportedHintOperand;
        return .alloc;
    }
    if (keys(value, &.{"TestLessThanOrEqual"})) {
        const gas = field(value, "TestLessThanOrEqual");
        if (!keys(gas, &.{ "lhs", "rhs", "dst" }) or !keys(field(gas, "lhs"), &.{"Immediate"}) or
            !deref(field(gas, "rhs"), "FP", -6) or !cell(field(gas, "dst"), "AP", 0)) return error.UnsupportedHintOperand;
        return .{ .gas = operand(field(field(gas, "lhs"), "Immediate")) orelse return error.UnsupportedHintOperand };
    }
    if (keys(value, &.{"SystemCall"})) {
        const syscall = field(value, "SystemCall");
        if (!keys(syscall, &.{"system"})) return error.UnsupportedHintOperand;
        const pointer = field(syscall, "system");
        if (deref(pointer, "FP", -5)) return .{ .syscall = 0 };
        const add = field(pointer, "BinOp");
        if (!keys(pointer, &.{"BinOp"}) or !keys(add, &.{ "op", "a", "b" }) or !isString(field(add, "op"), "Add") or
            !cell(field(add, "a"), "FP", -5) or !keys(field(add, "b"), &.{"Immediate"})) return error.UnsupportedHintOperand;
        const displacement = operand(field(field(add, "b"), "Immediate")) orelse return error.UnsupportedHintOperand;
        if (displacement == 0) return error.UnsupportedHintOperand;
        return .{ .syscall = displacement };
    }
    return error.UnsupportedHint;
}

fn deref(value: Value, register: []const u8, offset: i64) bool {
    return keys(value, &.{"Deref"}) and cell(field(value, "Deref"), register, offset);
}

fn cell(value: Value, register: []const u8, offset: i64) bool {
    if (!keys(value, &.{ "register", "offset" }) or !isString(field(value, "register"), register)) return false;
    const index = field(value, "offset");
    return index == .integer and index.integer == offset;
}

fn keys(value: Value, expected: []const []const u8) bool {
    if (value != .object or value.object.count() != expected.len) return false;
    for (value.object.keys(), expected) |key, name| {
        if (!std.mem.eql(u8, key, name)) return false;
    }
    return true;
}

fn field(value: Value, name: []const u8) Value {
    return if (value == .object) value.object.get(name) orelse .null else .null;
}

fn array(value: Value) ?[]const Value {
    return if (value == .array) value.array.items else null;
}

fn isString(value: Value, wanted: []const u8) bool {
    return value == .string and std.mem.eql(u8, value.string, wanted);
}

fn pos(value: Value) ?usize {
    return if (value == .integer) std.math.cast(usize, value.integer) else null;
}

fn hexFelt(value: Value) ?Felt {
    if (value != .string or value.string.len < 3) return null;
    const digits = value.string[2..];
    if (digits.len > 1 and digits[0] == '0') return null;
    for (digits) |digit| {
        if (digit >= 'A' and digit <= 'F') return null;
    }
    return Felt.fromHex(value.string) catch null;
}

fn operand(value: Value) ?u32 {
    return std.math.cast(u32, (hexFelt(value) orelse return null).value);
}

const fixture = "{\"prime\":\"" ++ prime_text ++ "\",\"compiler_version\":\"2.19.5\"," ++
    "\"bytecode\":[\"0x0\",\"0x1\",\"0x2\",\"0x3\"],\"bytecode_segment_lengths\":[2,2]," ++
    "\"hints\":[[0,[{\"AllocSegment\":{\"dst\":{\"register\":\"AP\",\"offset\":0}}}]]," ++
    "[1,[{\"TestLessThanOrEqual\":{\"lhs\":{\"Immediate\":\"0x8\"},\"rhs\":{\"Deref\":{\"register\":\"FP\",\"offset\":-6}},\"dst\":{\"register\":\"AP\",\"offset\":0}}}]]," ++
    "[2,[{\"SystemCall\":{\"system\":{\"Deref\":{\"register\":\"FP\",\"offset\":-5}}}}]]," ++
    "[3,[{\"SystemCall\":{\"system\":{\"BinOp\":{\"op\":\"Add\",\"a\":{\"register\":\"FP\",\"offset\":-5},\"b\":{\"Immediate\":\"0x7\"}}}}}]]]," ++
    "\"pythonic_hints\":[[0,[\"memory[ap + 0] = segments.add()\"]],[1,[\"memory[ap + 0] = 8 <= memory[fp + -6]\"]]," ++
    "[2,[\"syscall_handler.syscall(syscall_ptr=memory[fp + -5])\"]],[3,[\"syscall_handler.syscall(syscall_ptr=memory[fp + -5] + 7)\"]]]," ++
    "\"entry_points_by_type\":{\"EXTERNAL\":[{\"selector\":\"0x1\",\"offset\":1,\"builtins\":[\"range_check\"]}],\"L1_HANDLER\":[],\"CONSTRUCTOR\":[]}}";

test "strict executable image accepts native hint shapes and selects an external entry" {
    const info = try check(std.testing.allocator, fixture, Felt.fromSmall(1));
    try std.testing.expectEqual(Image{ .entry_offset = 1, .bytecode_words = 4, .has_syscall_hints = true }, info);
    try std.testing.expectError(error.MissingEntrypoint, check(std.testing.allocator, fixture, Felt.fromSmall(2)));
}

test "strict executable image applies the pinned text and table bounds" {
    const allocator = std.testing.allocator;
    const too_large = try allocator.alloc(u8, max_casm_bytes + 1);
    defer allocator.free(too_large);
    @memset(too_large, ' ');
    try std.testing.expectError(error.CasmTextBound, check(allocator, too_large, Felt.fromSmall(1)));
    inline for (.{
        .{ "\"0x0\",\"0x1\",\"0x2\",\"0x3\"", "\"0x0\"", max_words, error.BytecodeWordBound },
        .{ "2,2", "1", max_segments, error.SegmentTableBound },
        .{ "[0,[{\"AllocSegment\":{\"dst\":{\"register\":\"AP\",\"offset\":0}}}]]", "[0,[]]", max_hints, error.HintTableBound },
        .{ "{\"selector\":\"0x1\",\"offset\":1,\"builtins\":[\"range_check\"]}", "{}", max_entries, error.EntrypointTableBound },
    }) |case| {
        const copies: [case[2] + 1][]const u8 = @splat(case[1]);
        const entries = try std.mem.join(allocator, ",", &copies);
        defer allocator.free(entries);
        const casm = try std.mem.replaceOwned(u8, allocator, fixture, case[0], entries);
        defer allocator.free(casm);
        try std.testing.expectError(case[3], check(allocator, casm, Felt.fromSmall(1)));
    }
}

test "strict executable image reports unsupported hints separately from malformed tables" {
    const allocator = std.testing.allocator;
    for ([_]struct { []const u8, []const u8, Error }{
        .{ "2.19.5", "2.19.0", error.UnsupportedCompiler },
        .{ "\"0x3\"", "\"0x03\"", error.InvalidBytecodeWord },
        .{ "2,2", "2,0,2", error.InvalidSegmentTable },
        .{ "2,2", "1,2", error.InvalidSegmentTable },
        .{ "[1,[{\"TestLessThanOrEqual\"", "[0,[{\"TestLessThanOrEqual\"", error.InvalidHintTable },
        .{ "TestLessThanOrEqual", "TestLessThan", error.UnsupportedHint },
        .{ "\"lhs\":{\"Immediate\":\"0x8\"}", "\"lhs\":{\"Deref\":{\"register\":\"AP\",\"offset\":-1}}", error.UnsupportedHintOperand },
        .{ "\"lhs\":{\"Immediate\":\"0x8\"}", "\"lhs\":{\"Immediate\":\"0x100000000\"}", error.UnsupportedHintOperand },
        .{ "\"b\":{\"Immediate\":\"0x7\"}", "\"b\":{\"Immediate\":\"0x0\"}", error.UnsupportedHintOperand },
        .{ "segments.add()", "segments.add(0)", error.HintMirrorMismatch },
        .{ "\"selector\":\"0x1\"", "\"selector\":\"0x0\"", error.InvalidEntrypoint },
        .{ "\"offset\":1,\"builtins\"", "\"offset\":4,\"builtins\"", error.InvalidEntrypoint },
        .{ "[\"range_check\"]", "[\"range_check\",\"bitwise\"]", error.UnsupportedBuiltin },
        .{ "\"CONSTRUCTOR\":[]", "\"CONSTRUCTOR\":[{}]", error.UnsupportedEntrypoint },
        .{ "\"prime\":", "\"prime\": ", error.NonCanonicalCasm },
    }) |case| {
        const casm = try std.mem.replaceOwned(u8, allocator, fixture, case[0], case[1]);
        defer allocator.free(casm);
        try std.testing.expectError(case[2], check(allocator, casm, Felt.fromSmall(1)));
    }
}

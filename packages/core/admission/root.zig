const std = @import("std");
const Felt = @import("primitives").Felt;
const Allocator = std.mem.Allocator;

const executable = @import("executable.zig");
pub const ExecutableError = executable.Error;
pub const ExecutableImage = executable.Image;
pub const checkExecutable = executable.check;

test {
    _ = executable;
}

pub const Limits = struct {
    class_bytes: usize,
    sierra_words: usize,
    bytecode_words: usize,
};

/// Preflight checks the compiled artifact shape and the Sierra declaration prefix.
/// The node recompiles Sierra and checks the supplied compiled identity.
pub fn check(allocator: Allocator, sierra: []const u8, casm: []const u8, limits: Limits) !void {
    if (sierra.len > limits.class_bytes or casm.len > limits.class_bytes - sierra.len) return error.ClassTooLarge;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const temp = arena.allocator();
    const source = try std.json.parseFromSliceLeaky(std.json.Value, temp, sierra, .{});
    const program = try array(try get(source, "sierra_program"));
    if (program.len > limits.sierra_words) return error.TooManySierraWords;
    try checkSierra(program);

    const compiled = try std.json.parseFromSliceLeaky(std.json.Value, temp, casm, .{});
    const bytecode = try array(try get(compiled, "bytecode"));
    if (bytecode.len > limits.bytecode_words) return error.TooManyBytecodeWords;
    const entry_points = try get(compiled, "entry_points_by_type");
    for ([_][]const u8{ "EXTERNAL", "CONSTRUCTOR", "L1_HANDLER" }) |kind| {
        for (try array(try get(entry_points, kind))) |entry| {
            for (try array(try get(entry, "builtins"))) |name| {
                if (name != .string) return error.InvalidArtifact;
                if (std.mem.eql(u8, name.string, "pedersen") or std.mem.eql(u8, name.string, "poseidon"))
                    return error.ForbiddenBuiltin;
            }
        }
    }
}

fn checkSierra(program: []const std.json.Value) !void {
    if (program.len < 9) return error.InvalidSierra;
    const major = try number(program[0]);
    const minor = try number(program[1]);
    const patch = try number(program[2]);
    if (major != 1 or minor > 9 or (minor == 9 and patch > 4)) return error.UnsupportedSierra;

    var cursor = try SierraCursor.init(program[6..]);
    const types = try cursor.small();
    if (types > cursor.remaining / 2) return error.InvalidSierra;
    for (0..types) |_| {
        _ = try cursor.next();
        const flags_and_len = try cursor.next();
        if (flags_and_len >> 192 != 0) return error.InvalidSierra;
        try cursor.args(std.math.cast(usize, @as(u128, @truncate(flags_and_len))) orelse return error.InvalidSierra);
    }
    const libfuncs = try cursor.small();
    if (libfuncs > cursor.remaining / 2) return error.InvalidSierra;
    for (0..libfuncs) |_| {
        const id = try cursor.next();
        if (id == ascii("pedersen") or id == ascii("hades_permutation")) return error.ForbiddenLibfunc;
        try cursor.args(try cursor.small());
    }
}

const SierraCursor = struct {
    code: []const std.json.Value,
    encoded_words: []const std.json.Value,
    current: u256 = 0,
    remaining: usize,
    in_current: usize = 0,
    words_per_felt: usize,
    mask: usize,
    bits: u8,

    fn init(compressed: []const std.json.Value) !SierraCursor {
        const code_size = std.math.cast(usize, try number(compressed[0])) orelse return error.InvalidSierra;
        const padding = std.math.cast(usize, try number(compressed[1])) orelse return error.InvalidSierra;
        if (code_size == 0 or code_size > compressed.len - 3) return error.InvalidSierra;
        const padded = std.math.add(usize, code_size, padding) catch return error.InvalidSierra;
        if (padded < 256 or !std.math.isPowerOfTwo(padded)) return error.InvalidSierra;
        const bits: u8 = @intCast(@ctz(padded));
        const per_felt = 251 / @as(usize, bits);
        const encoded = compressed[3 + code_size ..];
        const remaining = std.math.cast(usize, try number(compressed[2 + code_size])) orelse return error.InvalidSierra;
        if (std.math.divCeil(usize, remaining, per_felt) catch unreachable != encoded.len)
            return error.InvalidSierra;
        return .{
            .code = compressed[2..][0..code_size],
            .encoded_words = encoded,
            .remaining = remaining,
            .words_per_felt = per_felt,
            .mask = padded - 1,
            .bits = bits,
        };
    }

    fn next(self: *SierraCursor) !u256 {
        if (self.remaining == 0) return error.InvalidSierra;
        if (self.in_current == 0) {
            self.current = try number(self.encoded_words[0]);
            self.encoded_words = self.encoded_words[1..];
            self.in_current = @min(self.words_per_felt, self.remaining);
        }
        const index = @as(usize, @truncate(self.current)) & self.mask;
        self.current >>= self.bits;
        self.remaining -= 1;
        self.in_current -= 1;
        if (index >= self.code.len or (self.in_current == 0 and self.current != 0))
            return error.InvalidSierra;
        return number(self.code[index]);
    }

    fn small(self: *SierraCursor) !usize {
        return std.math.cast(usize, try self.next()) orelse error.InvalidSierra;
    }

    fn args(self: *SierraCursor, count: usize) !void {
        if (count > self.remaining / 2) return error.InvalidSierra;
        for (0..count) |_| {
            if (try self.next() > 5) return error.InvalidSierra;
            _ = try self.next();
        }
    }
};

fn get(value: std.json.Value, name: []const u8) !std.json.Value {
    if (value != .object) return error.InvalidArtifact;
    return value.object.get(name) orelse error.InvalidArtifact;
}

fn array(value: std.json.Value) ![]const std.json.Value {
    return if (value == .array) value.array.items else error.InvalidArtifact;
}

fn number(value: std.json.Value) !u256 {
    if (value != .string) return error.InvalidSierra;
    return (Felt.fromHex(value.string) catch return error.InvalidSierra).value;
}

fn ascii(comptime text: []const u8) u256 {
    var bytes: [32]u8 = @splat(0);
    @memcpy(bytes[32 - text.len ..], text);
    return std.mem.readInt(u256, &bytes, .big);
}

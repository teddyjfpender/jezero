const std = @import("std");

pub const Felt = struct {
    const Self = @This();
    pub const prime: u256 = (1 << 251) + (17 << 192) + 1;
    pub const zero: Self = .{ .value = 0 };

    // u252 keeps the representation compact. Use the constructors at trust boundaries.
    value: u252,

    pub fn fromInt(value: u256) error{InvalidFelt}!Self {
        if (value >= prime) return error.InvalidFelt;
        return .{ .value = @intCast(value) };
    }

    pub fn fromSmall(value: u128) Self {
        return .{ .value = value };
    }

    pub fn fromBytes(encoded: [32]u8) error{InvalidFelt}!Self {
        return fromInt(std.mem.readInt(u256, &encoded, .big));
    }

    pub fn fromHex(input: []const u8) error{InvalidFelt}!Self {
        if (!std.mem.startsWith(u8, input, "0x") or input.len < 3 or input.len > 66) return error.InvalidFelt;
        const digits = input[2..];
        for (digits) |digit| if (!std.ascii.isHex(digit)) return error.InvalidFelt;
        return fromInt(std.fmt.parseInt(u256, digits, 16) catch return error.InvalidFelt);
    }

    pub fn bytes(self: Self) [32]u8 {
        var out: [32]u8 = undefined;
        std.mem.writeInt(u256, &out, self.value, .big);
        return out;
    }
};

pub const U256 = struct {
    low: u128,
    high: u128,

    pub fn fromInt(value: u256) U256 {
        return .{ .low = @truncate(value), .high = @truncate(value >> 128) };
    }

    pub fn calldata(self: U256) [2]Felt {
        return .{ Felt.fromSmall(self.low), Felt.fromSmall(self.high) };
    }
};

test "canonical felt boundaries" {
    try std.testing.expectError(error.InvalidFelt, Felt.fromInt(Felt.prime));
    try std.testing.expectError(error.InvalidFelt, Felt.fromHex("0x1_0"));
    try std.testing.expectEqual(Felt.prime - 1, (try Felt.fromInt(Felt.prime - 1)).value);
    try std.testing.expectEqual(Felt.zero, try Felt.fromBytes(@splat(0)));
}

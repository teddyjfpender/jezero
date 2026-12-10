const std = @import("std");
const field = @import("field.zig");
const poseidon_impl = @import("poseidon.zig");
const pedersen_impl = @import("pedersen.zig");

pub const modulus = field.modulus;
pub const Field = field.Field;
pub const Montgomery = field.Montgomery;
pub const PublicCurve = @import("curve.zig");
pub const hades = poseidon_impl.hades;
pub const poseidon = poseidon_impl.hash;
pub const poseidonSingle = poseidon_impl.hashSingle;
pub const poseidonMany = poseidon_impl.hashMany;
pub const PoseidonSponge = poseidon_impl.Sponge;
pub const pedersen = pedersen_impl.hash;
pub const pedersenPortable = pedersen_impl.hashPortable;
pub const pedersenMany = pedersen_impl.hashMany;

pub const Blake2Felt = struct {
    state: std.crypto.hash.blake2.Blake2s256,

    pub fn init() Blake2Felt {
        return .{ .state = .init(.{}) };
    }

    pub fn update(self: *Blake2Felt, value: u252) void {
        var encoded: [32]u8 = undefined;
        var marked: u256 = value;
        const length: usize = if (value < 1 << 63) 8 else 32;
        if (length == 32) marked |= @as(u256, 1) << 255;
        for (0..length / 4) |index| {
            const shift: u8 = @intCast((length - 4 * (index + 1)) * 8);
            std.mem.writeInt(u32, encoded[4 * index ..][0..4], @truncate(marked >> shift), .little);
        }
        self.state.update(encoded[0..length]);
    }

    pub fn finalize(self: Blake2Felt) u252 {
        var state = self.state;
        var digest: [32]u8 = undefined;
        state.final(&digest);
        return @intCast(std.mem.readInt(u256, &digest, .little) % modulus);
    }
};

pub fn blake2FeltMany(values: []const u252) u252 {
    var state: Blake2Felt = .init();
    for (values) |value| state.update(value);
    return state.finalize();
}

test "Pedersen window table and portable path agree for every window and digit" {
    // Compare a word that populates every table index at least once per field input.
    for (1..16) |digit| {
        const repeated: u252 = @as(u252, @intCast(digit)) * ((@as(u252, 1) << 248) - 1) / 15;
        const top_bits: u252 = (@as(u252, @intCast(digit & 7)) << 248);
        const a = repeated | top_bits;
        const b = a ^ 0x1234;
        try std.testing.expectEqual(pedersenPortable(a, b), pedersen(a, b));
    }
    try std.testing.expectEqual(pedersenPortable(@intCast(modulus - 1), @intCast(modulus - 1)), pedersen(@intCast(modulus - 1), @intCast(modulus - 1)));
}

test "Montgomery conversion and arithmetic match wide integer reductions" {
    const a: u252 = @intCast(modulus - 1);
    const b: u252 = @intCast(modulus - 2);
    const f = field.Field.fromCanonical(a);
    const g = field.Field.fromCanonical(b);
    try std.testing.expectEqual(a, f.canonical());
    try std.testing.expectEqual(@as(u252, 2), f.mul(g).canonical());
    try std.testing.expectEqual(a, g.sub(f).canonical());
    try std.testing.expectEqual(@as(u252, @intCast(modulus - 3)), f.add(g).canonical());
    try std.testing.expectEqual(@as(u252, 1), g.mul(g.inverse()).canonical());
}

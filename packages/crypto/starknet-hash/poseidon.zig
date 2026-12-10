const std = @import("std");
const field = @import("field.zig");
const Field = field.Field;

const full_rounds = 8;
const partial_rounds = 83;
const rounds = full_rounds + partial_rounds;
const constants = buildConstants();

fn buildConstants() [rounds][3]Field {
    @setEvalBranchQuota(2_000_000);
    var keys: [rounds][3]Field = undefined;
    for (&keys, 0..) |*round, i| {
        for (round, 0..) |*key, j| {
            var name: [16]u8 = undefined;
            const preimage = std.fmt.bufPrint(&name, "Hades{d}", .{3 * i + j}) catch unreachable;
            var output: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(preimage, &output, .{});
            key.* = .fromCanonical(@intCast(std.mem.readInt(u256, &output, .big) % field.modulus));
        }
    }
    return keys;
}

fn permutation(state: *[3]Field) void {
    for (constants, 0..) |keys, round| {
        state[0] = state[0].add(keys[0]);
        state[1] = state[1].add(keys[1]);
        state[2] = state[2].add(keys[2]).cube();

        if (round < full_rounds / 2 or round >= full_rounds / 2 + partial_rounds) {
            state[0] = state[0].cube();
            state[1] = state[1].cube();
        }

        const sum = state[0].add(state[1]).add(state[2]);
        state.* = .{
            sum.add(state[0].add(state[0])),
            sum.sub(state[1].add(state[1])),
            sum.sub(state[2].add(state[2]).add(state[2])),
        };
    }
}

pub fn hades(input: [3]u252) [3]u252 {
    var state = [3]Field{
        .fromCanonical(input[0]),
        .fromCanonical(input[1]),
        .fromCanonical(input[2]),
    };
    permutation(&state);
    return .{ state[0].canonical(), state[1].canonical(), state[2].canonical() };
}

pub fn hash(left: u252, right: u252) u252 {
    return hades(.{ left, right, 2 })[0];
}

pub fn hashSingle(value: u252) u252 {
    return hades(.{ value, 0, 1 })[0];
}

/// A Starknet Poseidon array hash. finalize is repeatable and leaves the sponge unchanged.
pub const Sponge = struct {
    state: [3]Field = @splat(.zero),
    pending: ?Field = null,

    pub fn update(self: *Sponge, value: u252) void {
        if (self.pending) |left| {
            self.state[0] = self.state[0].add(left);
            self.state[1] = self.state[1].add(.fromCanonical(value));
            permutation(&self.state);
            self.pending = null;
        } else self.pending = .fromCanonical(value);
    }

    pub fn finalize(self: Sponge) u252 {
        var state = self.state;
        if (self.pending) |last| {
            state[0] = state[0].add(last);
            state[1] = state[1].add(.one);
        } else state[0] = state[0].add(.one);
        permutation(&state);
        return state[0].canonical();
    }
};

pub fn hashMany(values: []const u252) u252 {
    var sponge: Sponge = .{};
    for (values) |value| sponge.update(value);
    return sponge.finalize();
}

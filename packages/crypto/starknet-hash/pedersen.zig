const std = @import("std");
const Field = @import("field.zig").Field;

const curve = @import("curve.zig");
const Affine = curve.Affine;
const Jacobian = curve.Jacobian;

const shift = Affine.fromCanonical(
    0x049ee3eba8c1600700ee1b87eb599f16716b0b1022947733551fde4050ca6804,
    0x03ca0cfe4b3bc6ddf346d49d06ea0ed34e621062c0e056c1d0405d266e10268a,
);

const bases = [4]Affine{
    .fromCanonical(0x0234287dcbaffe7f969c748655fca9e58fa8120b6d56eb0c1080d17957ebe47b, 0x03b056f100f96fb21e889527d41f4e39940135dd7a6c94cc6ed0268ee89e5615),
    .fromCanonical(0x04fa56f376c83db33f9dab2656558f3399099ec1de5e3018b7a6932dba8aa378, 0x03fa0984c931c9e38113e0c0e47e4401562761f92a7a23b45168f4e80ff5b54d),
    .fromCanonical(0x04ba4cc166be8dec764910f75b45f74b40c690c74709e90f3aa372f0bd2d6997, 0x0040301cf5c1751f4b971e46c4ede85fcac5c59a5ce5ae7c48151f27b24b219c),
    .fromCanonical(0x054302dcb0e6cc1c6e44cca8f61a63bb2ca65048d53fb325d36ff12c49a58202, 0x01b77b3e37d13504b348046268d8ae25ce98ad783c25561a879dcc77e99c2426),
};

const limbs_per_input = 63;
const table = @embedFile("assets/pedersen-window4.bin");
const point_size = 64;
const window_size = 15 * point_size;

comptime {
    std.debug.assert(table.len == 2 * limbs_per_input * window_size);
}

/// Starknet Pedersen on public field elements.
pub fn hash(left: u252, right: u252) u252 {
    var state: Jacobian = .fromAffine(shift);
    absorb(&state, left, 0);
    absorb(&state, right, limbs_per_input);
    return state.affine().x.canonical();
}

fn absorb(state: *Jacobian, scalar: u252, window_base: usize) void {
    var remaining = scalar;
    for (0..limbs_per_input) |window| {
        const nibble: u4 = @truncate(remaining);
        if (nibble != 0) {
            const offset = (window_base + window) * window_size + (@as(usize, nibble) - 1) * point_size;
            const point = table[offset..][0..point_size];
            state.* = state.addAffine(.{
                .x = .{ .limbs = std.mem.readInt(u256, point[0..32], .big) },
                .y = .{ .limbs = std.mem.readInt(u256, point[32..64], .big) },
            });
        }
        remaining >>= 4;
    }
}

/// Portable bit-at-a-time Pedersen. This path also operates on public field elements.
pub fn hashPortable(left: u252, right: u252) u252 {
    var state: Jacobian = .fromAffine(shift);
    const chunks = [4]u252{
        @as(u248, @truncate(left)),
        left >> 248,
        @as(u248, @truncate(right)),
        right >> 248,
    };
    for (chunks, bases, [_]usize{ 248, 4, 248, 4 }) |scalar, base, bits| {
        var multiple: Jacobian = .identity;
        var bit = bits;
        while (bit != 0) {
            bit -= 1;
            multiple = multiple.double();
            if (scalar >> @as(u8, @intCast(bit)) & 1 != 0) multiple = multiple.addAffine(base);
        }
        if (multiple.z.limbs != 0) state = state.addAffine(multiple.affine());
    }
    return state.affine().x.canonical();
}

pub fn hashMany(values: []const u252) u252 {
    var state: u252 = 0;
    for (values) |value| state = hash(state, value);
    return hash(state, values.len);
}

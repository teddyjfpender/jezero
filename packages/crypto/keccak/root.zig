const std = @import("std");

pub const Keccak256 = std.crypto.hash.sha3.Keccak256;
pub const Sha3_256 = std.crypto.hash.sha3.Sha3_256;
pub const Sha3_384 = std.crypto.hash.sha3.Sha3_384;
pub const Sha3_512 = std.crypto.hash.sha3.Sha3_512;
pub const Shake128 = std.crypto.hash.sha3.Shake128;
pub const Shake256 = std.crypto.hash.sha3.Shake256;

pub fn snKeccak(input: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Keccak256.hash(input, &out, .{});
    out[0] &= 3;
    return out;
}

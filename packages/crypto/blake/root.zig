const std = @import("std");

pub const Blake2s256 = std.crypto.hash.blake2.Blake2s256;
pub const Blake2b = std.crypto.hash.blake2.Blake2b;
pub const Blake3 = std.crypto.hash.Blake3;

test "BLAKE2s and BLAKE3 empty input" {
    var out: [32]u8 = undefined;
    Blake2s256.hash("", &out, .{});
    try std.testing.expectEqualStrings("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9", &std.fmt.bytesToHex(out, .lower));
    Blake3.hash("", &out, .{});
    try std.testing.expectEqualStrings("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", &std.fmt.bytesToHex(out, .lower));
}

pub fn blake2sWords(words: []const u32) [8]u32 {
    var state = Blake2s256.init(.{});
    for (words) |word| {
        var encoded: [4]u8 = undefined;
        std.mem.writeInt(u32, &encoded, word, .little);
        state.update(&encoded);
    }
    var digest: [32]u8 = undefined;
    state.final(&digest);
    var out: [8]u32 = undefined;
    for (&out, 0..) |*word, i| word.* = std.mem.readInt(u32, digest[i * 4 ..][0..4], .little);
    return out;
}

pub fn blake2sMany(inputs: []const []const u8, outputs: [][32]u8) error{OutputSize}!void {
    if (inputs.len != outputs.len) return error.OutputSize;
    for (inputs, outputs) |input, *output| Blake2s256.hash(input, output, .{});
}

pub fn blake3Many(inputs: []const []const u8, outputs: [][32]u8) error{OutputSize}!void {
    if (inputs.len != outputs.len) return error.OutputSize;
    for (inputs, outputs) |input, *output| Blake3.hash(input, output, .{});
}

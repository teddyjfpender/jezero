const vectors = @import("test-vectors");
const std = @import("std");
const blake = @import("blake");
const sha2 = @import("sha2");
const keccak = @import("keccak");
const allocator = std.testing.allocator;

test "NIST byte-oriented SHA-2, SHA-3 and SHAKE official vectors" {
    const hashes = [_]type{ sha2.Sha224, sha2.Sha256, sha2.Sha384, sha2.Sha512, keccak.Sha3_256, keccak.Sha3_384, keccak.Sha3_512, keccak.Shake128, keccak.Shake256 };
    const names = .{ "SHA224", "SHA256", "SHA384", "SHA512", "SHA3_256", "SHA3_384", "SHA3_512", "SHAKE128", "SHAKE256" };
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, vectors.embed("hashes/nist.json"), .{});
    defer parsed.deinit();
    inline for (hashes, names, 0..) |Hash, name, index| {
        const entries = parsed.value.object.get(name).?.array.items;
        try std.testing.expect(entries.len > 4);
        for (entries) |entry| {
            const fields = entry.object;
            const message = try bytes(fields.get("input").?.string);
            defer allocator.free(message);
            const expected = try bytes(fields.get("output").?.string);
            defer allocator.free(expected);
            var digest: [64]u8 = undefined;
            Hash.hash(message, if (index < 7) digest[0..Hash.digest_length] else digest[0..expected.len], .{});
            try std.testing.expectEqualSlices(u8, expected, digest[0..expected.len]);
            var stream = Hash.init(.{});
            const midpoint = message.len / 2;
            stream.update(message[0..midpoint]);
            stream.update(message[midpoint..]);
            stream.final(if (index < 7) digest[0..Hash.digest_length] else digest[0..expected.len]);
            try std.testing.expectEqualSlices(u8, expected, digest[0..expected.len]);
        }
    }
}

test "BLAKE3 official keyed, unkeyed, KDF and seekable XOF vectors" {
    const file = try std.json.parseFromSlice(std.json.Value, allocator, vectors.embed("hashes/blake3.json"), .{});
    defer file.deinit();
    const root = file.value.object;
    const key = root.get("key").?.string[0..32].*;
    const context = root.get("context_string").?.string;
    for (root.get("cases").?.array.items) |record| {
        const row = record.object;
        const message = try allocator.alloc(u8, @intCast(row.get("input_len").?.integer));
        defer allocator.free(message);
        for (message, 0..) |*byte, i| byte.* = @intCast(i % 251);
        var normal = blake.Blake3.init(.{});
        var keyed = blake.Blake3.init(.{ .key = key });
        var derive = blake.Blake3.initKdf(context, .{});
        for ([_]*blake.Blake3{ &normal, &keyed, &derive }, [_][]const u8{ "hash", "keyed_hash", "derive_key" }) |state, mode| {
            state.update(message);
            const expected = try bytes(row.get(mode).?.string);
            defer allocator.free(expected);
            var result: [131]u8 = undefined;
            try std.testing.expectEqual(result.len, expected.len);
            state.final(&result);
            try std.testing.expectEqualSlices(u8, expected, &result);
            state.finalizeSeek(63, result[0..68]);
            try std.testing.expectEqualSlices(u8, expected[63..], result[0..68]);
        }
    }
}

test "RFC 7693 BLAKE2b and BLAKE2s examples and BLAKE2s word interface" {
    const file = try std.json.parseFromSlice(std.json.Value, allocator, vectors.embed("hashes/rfc7693.json"), .{});
    defer file.deinit();
    inline for (.{ blake.Blake2b(512), blake.Blake2s256 }, .{ "blake2b", "blake2s" }) |Hash, name| {
        var digest: [Hash.digest_length]u8 = undefined;
        Hash.hash("abc", &digest, .{});
        const expected = try bytes(file.value.object.get(name).?.string);
        defer allocator.free(expected);
        try std.testing.expectEqualSlices(u8, expected, &digest);
    }
    var parallel: [2][32]u8 = undefined;
    try blake.blake2sMany(&.{ "abcd", "abc" }, &parallel);
    const cairo_words = blake.blake2sWords(&.{0x64636261});
    for (cairo_words, 0..) |word, i| try std.testing.expectEqual(std.mem.readInt(u32, parallel[0][i * 4 ..][0..4], .little), word);
    try std.testing.expectError(error.OutputSize, blake.blake3Many(&.{}, &parallel));
}

fn bytes(hex: []const u8) ![]u8 {
    const output = try allocator.alloc(u8, hex.len / 2);
    errdefer allocator.free(output);
    _ = try std.fmt.hexToBytes(output, hex);
    return output;
}

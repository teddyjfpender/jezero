const vectors = @import("test-vectors");
const std = @import("std");
const falcon = @import("falcon");

const testing = std.testing;

test "strict Falcon-512 accepts both full-width Perseverance digest fixtures" {
    const Fixture = struct {
        public_key: [falcon.packed_words][]const u8,
        vectors: [2]struct { digest: []const u8, signature: []const u8 },
    };
    const fixture = try std.json.parseFromSlice(Fixture, testing.allocator, vectors.embed("perseverance/falcon-native.json"), .{ .ignore_unknown_fields = true });
    defer fixture.deinit();
    const words = try hexWords(falcon.packed_words, &fixture.value.public_key);
    const key = try falcon.PublicKey.fromPacked(&words);
    const calldata = key.constructor();
    try testing.expectEqual(falcon.packed_words, std.mem.readInt(u256, &calldata[0], .big));
    try testing.expectEqual(words, calldata[1..].*);

    const stark_prime: u256 = (1 << 251) + (17 << 192) + 1;
    for (fixture.value.vectors) |row| {
        var digest: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&digest, row.digest);
        try testing.expect(digest[0] >= 128);
        var wire: [falcon.wire_bytes]u8 = undefined;
        wire[0..falcon.tag.len].* = falcon.tag.*;
        _ = try std.fmt.hexToBytes(wire[falcon.tag.len..], row.signature);
        const signature = try falcon.Signature.decode(&wire);
        try testing.expectEqual(wire, signature.encode());
        try falcon.verify(&key, digest, &signature, .blake2s);

        var reduced: [32]u8 = undefined;
        std.mem.writeInt(u256, &reduced, std.mem.readInt(u256, &digest, .big) % stark_prime, .big);
        try testing.expectError(error.InvalidSignature, falcon.verify(&key, reduced, &signature, .blake2s));
        var swapped = digest;
        std.mem.reverse(u8, &swapped);
        try testing.expectError(error.InvalidSignature, falcon.verify(&key, swapped, &signature, .blake2s));
        try testing.expectError(error.InvalidSignature, falcon.verify(&key, digest, &signature, .shake256));

        for ([_]usize{ 0, 29, 30, 31, 59 }) |index| {
            var changed = signature;
            changed.words[index][31] ^= 1;
            try testing.expectError(error.InvalidSignature, falcon.verify(&key, digest, &changed, .blake2s));
        }
        var changed_key = key;
        changed_key.words[0][31] ^= 1;
        try testing.expectError(error.InvalidSignature, falcon.verify(&changed_key, digest, &signature, .blake2s));
    }
}

test "strict Falcon signatures authenticate the source and compiled IDs of declarations" {
    const Row = struct { frame: []const u8, public_key: [falcon.packed_words][]const u8 };
    const Fixture = struct { blake2s: Row, blake3: Row };
    const fixture = try std.json.parseFromSlice(Fixture, testing.allocator, vectors.embed("perseverance/declare.json"), .{});
    defer fixture.deinit();
    inline for (.{ "blake2s", "blake3" }) |suite| {
        const row = @field(fixture.value, suite);
        const Hasher = if (comptime std.mem.eql(u8, suite, "blake2s")) std.crypto.hash.blake2.Blake2s256 else std.crypto.hash.Blake3;
        const bytes = try testing.allocator.alloc(u8, row.frame.len / 2);
        defer testing.allocator.free(bytes);
        _ = try std.fmt.hexToBytes(bytes, row.frame);
        const record = bytes[10..][0..std.mem.readInt(u32, bytes[6..10], .big)];
        const unsigned = record[0 .. record.len - 8 - falcon.wire_bytes];
        const words = try hexWords(falcon.packed_words, &row.public_key);
        const key = try falcon.PublicKey.fromPacked(&words);
        const signature = try falcon.Signature.decode(record[record.len - falcon.wire_bytes ..]);
        var digest: [32]u8 = undefined;
        Hasher.hash(unsigned, &digest, .{});
        try falcon.verify(&key, digest, &signature, .blake2s);
        for ([_]usize{ 1, 33 }) |offset| {
            const changed = &unsigned[unsigned.len - offset];
            changed.* ^= 1;
            Hasher.hash(unsigned, &digest, .{});
            try testing.expectError(error.InvalidSignature, falcon.verify(&key, digest, &signature, .blake2s));
            changed.* ^= 1;
        }
    }
}

test "OpenZeppelin SHAKE hint known answer verifies only with SHAKE" {
    const fixture = vectors.embed("falcon/shake.cairo");
    const key = try falcon.PublicKey.fromPacked(&(try cairoWords(falcon.packed_words, fixture, "pub fn public_key()")));
    const signature = try falcon.Signature.fromWords(&(try cairoWords(falcon.signature_words, fixture, "pub fn signature()")));
    const digest = @as([32 - "BENCH_MSG".len]u8, @splat(0)) ++ "BENCH_MSG".*;
    try falcon.verify(&key, digest, &signature, .shake256);
    try testing.expectError(error.InvalidSignature, falcon.verify(&key, digest, &signature, .blake2s));
}

test "standard 897-byte Falcon key imports to the OpenZeppelin packed constructor" {
    const Fixture = struct {
        h: falcon.Polynomial,
        public_key: [falcon.packed_words][]const u8,
    };
    const fixture = try std.json.parseFromSlice(Fixture, testing.allocator, vectors.embed("falcon/demo-key.public.json"), .{ .ignore_unknown_fields = true });
    defer fixture.deinit();
    var bytes: [falcon.public_key_bytes]u8 = @splat(0);
    bytes[0] = 0x09;
    for (fixture.value.h, 0..) |coefficient, index| {
        for (0..14) |bit| {
            const dst = 14 * index + bit;
            const value: u8 = @intCast((coefficient >> @as(u4, @intCast(13 - bit))) & 1);
            bytes[1 + dst / 8] |= value << @as(u3, @intCast(7 - dst % 8));
        }
    }
    const key = try falcon.PublicKey.fromEncoded(&bytes);
    try testing.expectEqual(try hexWords(falcon.packed_words, &fixture.value.public_key), key.words);
    try testing.expectError(error.InvalidPublicKey, falcon.PublicKey.fromEncoded(bytes[0 .. bytes.len - 1]));
    bytes[0] = 0x0a;
    try testing.expectError(error.InvalidPublicKey, falcon.PublicKey.fromEncoded(&bytes));
    bytes[0] = 0x09;
    bytes[1] = 0xff;
    try testing.expectError(error.InvalidPublicKey, falcon.PublicKey.fromEncoded(&bytes));
}

test "Falcon decoders reject noncanonical coefficients, salt and wire format" {
    var coefficients: falcon.Polynomial = undefined;
    for (&coefficients, 0..) |*coefficient, index| coefficient.* = @intCast((index * 7919 + 3) % falcon.modulus);
    const words = try falcon.pack(&coefficients);
    try testing.expectEqual(coefficients, try falcon.unpack(&words));
    coefficients[511] = falcon.modulus;
    try testing.expectError(error.InvalidPolynomial, falcon.pack(&coefficients));

    const q8 = comptime std.math.pow(u128, falcon.modulus, 8);
    const q9 = q8 * falcon.modulus;
    for ([_]usize{ 0, 16 }) |offset| {
        var bad = words;
        std.mem.writeInt(u128, bad[0][offset..][0..16], q9, .big);
        try testing.expectError(error.InvalidPolynomial, falcon.PublicKey.fromPacked(&bad));
    }
    var bad = words;
    std.mem.writeInt(u128, bad[28][16..32], q8, .big);
    try testing.expectError(error.InvalidPolynomial, falcon.PublicKey.fromPacked(&bad));
    bad = words;
    bad[28][15] = 1;
    try testing.expectError(error.InvalidPolynomial, falcon.PublicKey.fromPacked(&bad));

    const fixture = vectors.embed("falcon/shake.cairo");
    var signature = try falcon.Signature.fromWords(&(try cairoWords(falcon.signature_words, fixture, "pub fn signature()")));
    for ([_]usize{ 29, 30 }) |index| {
        signature.words[index][11] = 1;
        try testing.expectError(error.InvalidSalt, falcon.Signature.fromWords(&signature.words));
        signature.words[index][11] = 0;
    }
    var wire = signature.encode();
    try testing.expectError(error.InvalidSignature, falcon.Signature.decode(wire[0 .. wire.len - 1]));
    try testing.expectError(error.InvalidSignature, falcon.Signature.decode(&(wire ++ [1]u8{0})));
    wire[falcon.tag.len - 1] ^= 1;
    try testing.expectError(error.InvalidSignature, falcon.Signature.decode(&wire));
}

fn hexWords(comptime count: usize, strings: *const [count][]const u8) ![count]falcon.Word {
    var words: [count]falcon.Word = undefined;
    for (&words, strings) |*word, string| {
        std.mem.writeInt(u256, word, try std.fmt.parseInt(u256, string, 0), .big);
    }
    return words;
}

fn cairoWords(comptime count: usize, fixture: []const u8, declaration: []const u8) ![count]falcon.Word {
    const start = std.mem.find(u8, fixture, declaration) orelse return error.InvalidFixture;
    const open = std.mem.findScalarPos(u8, fixture, start, '[') orelse return error.InvalidFixture;
    const close = std.mem.findScalarPos(u8, fixture, open + 1, ']') orelse return error.InvalidFixture;
    var tokens = std.mem.tokenizeAny(u8, fixture[open + 1 .. close], " \r\n\t,");
    var items: [count][]const u8 = undefined;
    for (&items) |*item| item.* = tokens.next() orelse return error.InvalidFixture;
    if (tokens.next() != null) return error.InvalidFixture;
    return hexWords(count, &items);
}

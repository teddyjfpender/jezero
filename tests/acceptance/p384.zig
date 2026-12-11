const vectors = @import("test-vectors");
const std = @import("std");
const p384 = @import("p384");
const Sha384 = std.crypto.hash.sha2.Sha384;

const Cursor = struct {
    bytes: []const u8,

    fn take(self: *Cursor, n: usize) ![]const u8 {
        if (n > self.bytes.len) return error.InvalidFixture;
        defer self.bytes = self.bytes[n..];
        return self.bytes[0..n];
    }
};

fn digest(message: []const u8) p384.Digest {
    var hash: p384.Digest = undefined;
    Sha384.hash(message, &hash, .{});
    return hash;
}

test "P-384 reproduces both RFC 6979 and eleven NIST deterministic signatures" {
    var cursor: Cursor = .{ .bytes = vectors.embed("p384/deterministic.kat") };
    var high_s: usize = 0;
    for (0..13) |_| {
        const id = std.mem.readInt(u16, (try cursor.take(2))[0..2], .big);
        errdefer std.debug.print("P-384 deterministic vector {d}\n", .{id});
        const len = std.mem.readInt(u16, (try cursor.take(2))[0..2], .big);
        const secret = (try cursor.take(48))[0..48].*;
        const public = try cursor.take(97);
        const expected = try cursor.take(96);
        const message = try cursor.take(len);
        var key = try p384.Key.fromSecret(secret);
        defer key.deinit();
        try std.testing.expectEqualSlices(u8, public, &key.publicKey().toUncompressedSec1());
        const compressed = key.publicKey().toCompressedSec1();
        const decoded = try p384.PublicKey.fromSec1(&compressed);
        try std.testing.expectEqualSlices(u8, public, &decoded.toUncompressedSec1());
        const sig = try key.signDeterministic(digest(message));
        try std.testing.expectEqualSlices(u8, expected, &sig.toBytes());
        if (std.mem.readInt(u384, &sig.s, .big) > p384.order / 2) high_s += 1;
        try p384.verify(decoded, digest(message), try p384.Signature.fromBytes(expected));
    }
    try std.testing.expectEqual(@as(usize, 0), cursor.bytes.len);
    try std.testing.expect(high_s > 0);
}

fn verifyBytes(key: []const u8, signature: []const u8, hash: p384.Digest) p384.VerifyError!void {
    return p384.verify(try p384.PublicKey.fromSec1(key), hash, try p384.Signature.fromBytes(signature));
}

test "P-384 matches all 15 NIST CAVP SHA-384 verification verdicts" {
    var cursor: Cursor = .{ .bytes = vectors.embed("p384/verify.kat") };
    for (0..15) |index| {
        errdefer std.debug.print("P-384 CAVP vector {d}\n", .{index});
        const valid = (try cursor.take(1))[0] == 1;
        const len = std.mem.readInt(u16, (try cursor.take(2))[0..2], .big);
        const public = try cursor.take(97);
        const signature = try cursor.take(96);
        const message = try cursor.take(len);
        if (verifyBytes(public, signature, digest(message))) |_| {
            try std.testing.expect(valid);
        } else |_| {
            try std.testing.expect(!valid);
        }
    }
    try std.testing.expectEqual(@as(usize, 0), cursor.bytes.len);
}

test "P-384 hedging and zero reduced digest match independent OpenSSL verification" {
    var cursor: Cursor = .{ .bytes = vectors.embed("p384/edge.kat") };
    var key = try p384.Key.fromSecret((try cursor.take(48))[0..48].*);
    defer key.deinit();
    const hash = (try cursor.take(48))[0..48].*;
    const entropy = (try cursor.take(48))[0..48].*;
    const hedged = try cursor.take(96);
    const public = try cursor.take(97);
    const signature = try cursor.take(96);
    try std.testing.expectEqualSlices(u8, hedged, &(try key.signWithEntropy(hash, entropy)).toBytes());
    const random = try key.sign(std.testing.io, hash);
    try p384.verify(key.publicKey(), hash, random);
    try std.testing.expect(!std.mem.eql(u8, hedged, &random.toBytes()));
    try std.testing.expect(!std.mem.eql(u8, hedged, &(try key.signDeterministic(hash)).toBytes()));

    const zero: p384.Digest = @splat(0);
    var order: p384.Digest = undefined;
    std.mem.writeInt(u384, &order, p384.order, .big);
    try verifyBytes(public, signature, zero);
    try verifyBytes(public, signature, order);
    try std.testing.expectError(error.InvalidSignature, verifyBytes(public, signature, hash));
    const sig = try key.signDeterministic(zero);
    try p384.verify(key.publicKey(), zero, sig);
    try p384.verify(key.publicKey(), order, sig);
    try std.testing.expectEqual(@as(usize, 0), cursor.bytes.len);
}

test "P-384 rejects noncanonical encodings and supports the largest private scalar" {
    var order: p384.Digest = undefined;
    std.mem.writeInt(u384, &order, p384.order, .big);
    const zero: p384.Digest = @splat(0);
    try std.testing.expectError(error.InvalidSecretKey, p384.Key.fromSecret(zero));
    try std.testing.expectError(error.InvalidSecretKey, p384.Key.fromSecret(order));
    try std.testing.expectError(error.InvalidPublicKey, p384.PublicKey.fromSec1(&.{0}));
    try std.testing.expectError(error.InvalidPublicKey, p384.PublicKey.fromSec1(&(.{4} ++ @as([96]u8, @splat(0)))));

    var max: p384.Digest = undefined;
    std.mem.writeInt(u384, &max, p384.order - 1, .big);
    var key = try p384.Key.fromSecret(max);
    defer key.deinit();
    const hash = digest("valid largest scalar");
    const sig = try key.signDeterministic(hash);
    try p384.verify(key.publicKey(), hash, sig);
    try std.testing.expectError(error.InvalidSignature, p384.Signature.fromBytes(&(zero ++ sig.s)));
    try std.testing.expectError(error.InvalidSignature, p384.Signature.fromBytes(&(sig.r ++ order)));
    try std.testing.expectError(error.InvalidSignature, p384.Signature.fromBytes(&sig.r));
    try std.testing.expectError(error.InvalidSignature, p384.verify(key.publicKey(), hash, .{ .r = order, .s = sig.s }));

    var generated = try p384.keyGen(std.testing.io);
    defer generated.deinit();
    try p384.verify(generated.publicKey(), hash, try generated.sign(std.testing.io, hash));
}

const TestEntropy = struct {
    fn fail(_: ?*anyopaque, _: []u8) std.Io.RandomSecureError!void {
        return error.EntropyUnavailable;
    }

    fn fill(context: ?*anyopaque, out: []u8) std.Io.RandomSecureError!void {
        const last: *const u8 = @ptrCast(@alignCast(context.?));
        @memset(out, 0);
        out[out.len - 1] = last.*;
    }
};

test "P-384 propagates entropy errors and only admits canonical random scalars" {
    var io = std.testing.io;
    var vtable = io.vtable.*;
    io.vtable = &vtable;
    vtable.randomSecure = TestEntropy.fail;
    var secret: p384.Digest = @splat(0);
    secret[47] = 1;
    var key = try p384.Key.fromSecret(secret);
    defer key.deinit();
    try std.testing.expectError(error.EntropyUnavailable, key.sign(io, digest("entropy failure")));
    try std.testing.expectError(error.EntropyUnavailable, p384.keyGen(io));

    vtable.randomSecure = TestEntropy.fill;
    var last: u8 = 0;
    io.userdata = &last;
    try std.testing.expectError(error.ScalarExhausted, p384.keyGen(io));
    last = 1;
    var generated = try p384.keyGen(io);
    defer generated.deinit();
    try std.testing.expectEqual(key.publicKey().toUncompressedSec1(), generated.publicKey().toUncompressedSec1());
}

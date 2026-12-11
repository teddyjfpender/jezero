const vectors = @import("test-vectors");
const std = @import("std");
const slh = @import("slh-dsa");
const blake3 = slh.experimental_blake3;

const Cursor = struct {
    bytes: []const u8,

    fn take(self: *Cursor, count: usize) ![]const u8 {
        if (count > self.bytes.len) return error.TruncatedFixture;
        defer self.bytes = self.bytes[count..];
        return self.bytes[0..count];
    }
};

fn fixture(comptime variant: blake3.Variant) []const u8 {
    const path = comptime "slh-dsa/blake3/" ++ variant.name() ++ ".kat";
    return vectors.embed(path);
}

fn check(comptime variant: blake3.Variant) !void {
    const Scheme = blake3.Scheme(variant);
    var input: Cursor = .{ .bytes = fixture(variant) };
    const key_case = try input.take(3);
    errdefer std.debug.print("PQC Suite B {s} key tcId {d}\n", .{ variant.name(), std.mem.readInt(u16, key_case[0..2], .big) });
    const expected_secret = try input.take(Scheme.secret_key_bytes);
    const expected_public = try input.take(Scheme.public_key_bytes);
    const n = Scheme.seed_bytes;
    var pair: Scheme.KeyPair = undefined;
    Scheme.keyGenFromSeed(&.{
        .secret_seed = expected_secret[0..n].*,
        .secret_prf = expected_secret[n .. 2 * n].*,
        .public_seed = expected_secret[2 * n .. 3 * n].*,
    }, &pair);
    try std.testing.expectEqualSlices(u8, expected_secret, &pair.secret_key.bytes);
    try std.testing.expectEqualSlices(u8, expected_public, &pair.public_key.bytes);
    try std.testing.expectEqual(@as(u8, 3), key_case[2]);
    for (0..key_case[2]) |_| try checkSignature(Scheme, &input);
    try std.testing.expectEqual(@as(usize, 0), input.bytes.len);
}

fn checkSignature(comptime Scheme: type, input: *Cursor) !void {
    const header = try input.take(6);
    const n = Scheme.seed_bytes;
    const hedged = header[0] & 1 != 0;
    const pure = header[0] & 2 != 0;
    const expected_secret = try input.take(Scheme.secret_key_bytes);
    const secret: Scheme.SecretKey = .{ .bytes = expected_secret[0..Scheme.secret_key_bytes].* };
    const randomness = if (hedged) (try input.take(n))[0..n] else null;
    const expected_signature = try input.take(Scheme.signature_bytes);
    const context = try input.take(header[1]);
    const message = try input.take(std.mem.readInt(u16, header[4..6], .big));
    errdefer std.debug.print("PQC Suite B {s} mode {d} signature tcId {d}\n", .{
        Scheme.parameter_set.name(), header[0], std.mem.readInt(u16, header[2..4], .big),
    });
    const public = Scheme.publicKeyFromSecretKey(&secret);
    var signature: Scheme.Signature = undefined;
    if (pure) {
        if (randomness) |entropy| {
            try Scheme.sign(&secret, message, context, entropy, &signature);
        } else {
            try Scheme.signDeterministic(&secret, message, context, &signature);
        }
        try std.testing.expect(try Scheme.verify(&public, message, context, &signature));
        try std.testing.expect(!try Scheme.verify(&public, message, "", &signature));
    } else {
        try Scheme.vectors.sign(&secret, message, randomness, &signature);
        try std.testing.expect(Scheme.vectors.verify(&public, message, &signature));
        try std.testing.expect(!try Scheme.verify(&public, message, context, &signature));
    }
    try std.testing.expectEqualSlices(u8, expected_signature, &signature.bytes);
    signature.bytes[32] ^= 1;
    if (pure) {
        try std.testing.expect(!try Scheme.verify(&public, message, context, &signature));
    } else {
        try std.testing.expect(!Scheme.vectors.verify(&public, message, &signature));
    }
}

test "six PQC Suite B parameter sets match frozen key generation and signing bytes" {
    inline for (std.enums.values(blake3.Variant)) |variant| try check(variant);
}

test "experimental BLAKE3 encoding, context limit, and SHAKE separation" {
    const Scheme = blake3.Scheme(.blake3_128f);
    const Shake = slh.Fips205(.shake_128f);
    const test_key = fixture(.blake3_128f)[3..][0..Scheme.secret_key_bytes];
    const secret = try Scheme.secretKeyFromBytes(test_key);
    const public = try Scheme.publicKeyFromBytes(test_key[2 * Scheme.seed_bytes ..]);
    try std.testing.expectError(error.KeyLength, Scheme.secretKeyFromBytes(test_key[1..]));
    var altered = test_key.*;
    altered[altered.len - 1] ^= 1;
    try std.testing.expectError(error.KeyInconsistent, Scheme.secretKeyFromBytes(&altered));
    const long_context: [slh.context_bytes_max + 1]u8 = @splat(0);
    const max_context = long_context[0..slh.context_bytes_max];
    var signature: Scheme.Signature = undefined;
    try Scheme.signDeterministic(&secret, "limits", max_context, &signature);
    try std.testing.expect(try Scheme.verify(&public, "limits", max_context, &signature));
    try std.testing.expect(!try Shake.verify(&public.bytes, "limits", max_context, &signature.bytes));
    try std.testing.expectError(error.SignatureLength, Scheme.signatureFromBytes(signature.bytes[1..]));
    try std.testing.expectError(error.ContextTooLong, Scheme.verify(&public, "limits", &long_context, &signature));
    try std.testing.expectError(error.ContextTooLong, Scheme.signDeterministic(&secret, "limits", &long_context, &signature));
}

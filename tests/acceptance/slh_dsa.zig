const vectors = @import("test-vectors");
const std = @import("std");
const slh = @import("slh-dsa");

const Cursor = struct {
    bytes: []const u8,

    fn take(self: *Cursor, n: usize) []const u8 {
        defer self.bytes = self.bytes[n..];
        return self.bytes[0..n];
    }
};

fn checkAcvp(comptime variant: slh.Variant) !void {
    const Scheme = slh.Fips205(variant);
    const fixture_path = comptime "slh-dsa/acvp/" ++ variant.name() ++ ".kat";
    var cursor: Cursor = .{ .bytes = vectors.embed(fixture_path) };
    const key_case = std.mem.readInt(u16, cursor.take(2)[0..2], .big);
    const signature_cases = cursor.take(1)[0];
    const secret = cursor.take(Scheme.secret_key_bytes);
    const public = cursor.take(Scheme.public_key_bytes);
    const n = Scheme.seed_bytes;
    var keys: Scheme.KeyPair = undefined;
    errdefer std.debug.print("ACVP {s} keyGen tcId {d}\n", .{ variant.name(), key_case });
    Scheme.keyGenFromSeed(&.{
        .secret_seed = secret[0..n].*,
        .secret_prf = secret[n .. 2 * n].*,
        .public_seed = secret[2 * n .. 3 * n].*,
    }, &keys);
    try std.testing.expectEqualSlices(u8, secret, &keys.secret_key);
    try std.testing.expectEqualSlices(u8, public, &keys.public_key);
    for (0..signature_cases) |_| try checkSignature(Scheme, &cursor);
    try std.testing.expectEqual(@as(usize, 0), cursor.bytes.len);
}

fn checkSignature(comptime Scheme: type, cursor: *Cursor) !void {
    const header = cursor.take(8);
    const test_id = std.mem.readInt(u16, header[0..2], .big);
    const hedged = header[2] & 1 != 0;
    const prehashed = header[2] & 2 != 0;
    const context_length = std.mem.readInt(u16, header[4..6], .big);
    const message_length = std.mem.readInt(u16, header[6..8], .big);
    const secret = cursor.take(Scheme.secret_key_bytes)[0..Scheme.secret_key_bytes];
    const public = cursor.take(Scheme.public_key_bytes)[0..Scheme.public_key_bytes];
    const random = if (hedged) cursor.take(Scheme.seed_bytes)[0..Scheme.seed_bytes] else null;
    const expected = cursor.take(Scheme.signature_bytes);
    const context = cursor.take(context_length);
    const message = cursor.take(message_length);
    errdefer std.debug.print("ACVP {s} sigGen tcId {d}\n", .{ Scheme.parameter_set.name(), test_id });

    var signature: Scheme.Signature = undefined;
    if (prehashed) {
        const alg = std.enums.fromInt(slh.PreHash, header[3]) orelse return error.InvalidAcvpPrehash;
        if (random) |seed| {
            try Scheme.signPrehash(secret, message, context, alg, seed, &signature);
        } else {
            try Scheme.signPrehashDeterministic(secret, message, context, alg, &signature);
        }
        try std.testing.expect(try Scheme.verifyPrehash(public, message, context, alg, &signature));
        try std.testing.expect(!try Scheme.verify(public, message, context, &signature));
    } else {
        if (random) |seed| {
            try Scheme.sign(secret, message, context, seed, &signature);
        } else {
            try Scheme.signDeterministic(secret, message, context, &signature);
        }
        try std.testing.expect(try Scheme.verify(public, message, context, &signature));
    }
    try std.testing.expectEqualSlices(u8, expected, &signature);
}

test "NIST ACVP key generation and pure and prehash signing across all 12 FIPS 205 variants" {
    inline for (std.enums.values(slh.Variant)) |variant| try checkAcvp(variant);
}

test "Perseverance pure SHA2-128s raw account fixture and invalid inputs" {
    const Scheme = slh.Fips205(.sha2_128s);
    const base = "slh-dsa/perseverance/";
    const public = try Scheme.publicKeyFromBytes(vectors.embed(base ++ "public.bin"));
    const signature = vectors.embed(base ++ "signature.bin");
    const digest = vectors.embed(base ++ "message.bin");
    try std.testing.expect(try Scheme.verify(&public, digest, "", signature));
    try std.testing.expect(!try Scheme.verify(&public, digest, "wrong context", signature));
    try std.testing.expect(!try Scheme.verifyPrehash(&public, digest, "", .sha2_256, signature));

    var altered = digest.*;
    altered[0] ^= 1;
    try std.testing.expect(!try Scheme.verify(&public, &altered, "", signature));
    try std.testing.expectError(error.SignatureLength, Scheme.verify(&public, digest, "", signature[1..]));
    try std.testing.expectError(error.ContextTooLong, Scheme.verify(&public, digest, &@as([256]u8, @splat(0)), signature));
    try std.testing.expectError(error.KeyLength, Scheme.publicKeyFromBytes(public[1..]));
}

const KeyGenRandom = struct {
    bytes: []const u8,

    fn fill(self: *KeyGenRandom, out: []u8) void {
        @memcpy(out, self.bytes[0..out.len]);
        self.bytes = self.bytes[out.len..];
    }
};

test "key generation draws source bytes and import checks the secret key root" {
    const Scheme = slh.Fips205(.sha2_128f);
    const fixture = vectors.embed("slh-dsa/acvp/SLH-DSA-SHA2-128f.kat");
    const secret = fixture[3..][0..Scheme.secret_key_bytes];
    const public = fixture[3 + Scheme.secret_key_bytes ..][0..Scheme.public_key_bytes];
    var source: KeyGenRandom = .{ .bytes = secret[0 .. 3 * Scheme.seed_bytes] };
    var keys: Scheme.KeyPair = undefined;
    Scheme.keyGen(std.Random.init(&source, KeyGenRandom.fill), &keys);
    try std.testing.expectEqual(@as(usize, 0), source.bytes.len);
    try std.testing.expectEqualSlices(u8, public, &keys.public_key);
    try std.testing.expectEqualSlices(u8, secret, &keys.secret_key);
    try std.testing.expectEqual(secret.*, try Scheme.secretKeyFromBytes(secret));
    try std.testing.expectEqual(public.*, Scheme.publicKeyFromSecretKey(secret));
    keys.secret_key[Scheme.secret_key_bytes - 1] ^= 1;
    try std.testing.expectError(error.KeyInconsistent, Scheme.secretKeyFromBytes(&keys.secret_key));
}

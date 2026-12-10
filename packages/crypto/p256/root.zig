const std = @import("std");
const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const Scalar = Ecdsa.Curve.scalar.Scalar;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

pub const PublicKey = Ecdsa.PublicKey;
pub const Signature = Ecdsa.Signature;
pub const order = Ecdsa.Curve.scalar.field_order;

pub const Key = struct {
    pair: Ecdsa.KeyPair,

    pub fn fromSecret(secret: [32]u8) !Key {
        if ((try Scalar.fromBytes(secret, .big)).isZero()) return error.InvalidSecretKey;
        return .{ .pair = try Ecdsa.KeyPair.fromSecretKey(try Ecdsa.SecretKey.fromBytes(secret)) };
    }

    pub fn publicKey(self: *const Key) PublicKey {
        return self.pair.public_key;
    }

    pub fn deinit(self: *Key) void {
        std.crypto.secureZero(u8, &self.pair.secret_key.bytes);
        self.* = undefined;
    }

    /// Hedged signing with an independently verified, normalized output.
    pub fn sign(self: *const Key, io: std.Io, digest: [32]u8) !Signature {
        var noise: [Ecdsa.noise_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &noise);
        try io.randomSecure(&noise);
        return self.signWithEntropy(digest, noise);
    }

    /// A host binding supplies fresh CSPRNG output for every signature.
    pub fn signWithEntropy(self: *const Key, digest: [32]u8, entropy: [Ecdsa.noise_length]u8) !Signature {
        const signature = normalize(try self.pair.signPrehashed(digest, entropy));
        try verify(self.publicKey(), digest, signature);
        return signature;
    }

    /// RFC 6979 compatibility path for reproducible records and known-answer tests.
    /// The RFC retry loop is data-dependent and this path omits hedging and the fault check.
    pub fn signDeterministicUnhardened(self: *const Key, digest: [32]u8) !Signature {
        const h = reduce(digest);
        var nonce = Nonce.init(self.pair.secret_key.bytes, h.toBytes(.big));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&nonce));
        const d = try Scalar.fromBytes(self.pair.secret_key.bytes, .big);
        for (0..16) |_| {
            const k = nonce.next() catch continue;
            if (k.isZero()) continue;
            const point = try Ecdsa.Curve.basePoint.mul(k.toBytes(.big), .big);
            const affine = point.affineCoordinates();
            const r = reduce(affine.x.toBytes(.big));
            const s = k.invert().mul(h.add(r.mul(d)));
            if (r.isZero() or s.isZero()) continue;
            return normalize(.{ .r = r.toBytes(.big), .s = s.toBytes(.big) });
        }
        return error.NonceExhausted;
    }
};

pub fn verify(public_key: PublicKey, digest: [32]u8, signature: Signature) !void {
    const r = std.mem.readInt(u256, &signature.r, .big);
    const s = std.mem.readInt(u256, &signature.s, .big);
    if (r == 0 or r >= order or s == 0 or s > order / 2) return error.InvalidSignature;
    try signature.verifyPrehashed(digest, public_key);
}

fn normalize(signature: Signature) Signature {
    const s = std.mem.readInt(u256, &signature.s, .big);
    const half: u256 = order / 2;
    const greater: u256 = @truncate((@as(u257, half) -% s) >> 256);
    const mask = @as(u256, 0) -% greater;
    const low = (s & ~mask) | ((order -% s) & mask);
    var out = signature;
    std.mem.writeInt(u256, &out.s, low, .big);
    return out;
}

fn reduce(digest: [32]u8) Scalar {
    return Scalar.fromBytes48(@as([16]u8, @splat(0)) ++ digest, .big);
}

const Nonce = struct {
    k: [32]u8 = @splat(0),
    v: [32]u8 = @splat(1),

    fn init(secret: [32]u8, hash: [32]u8) Nonce {
        var self: Nonce = .{};
        self.mix(0, &secret, &hash);
        self.mix(1, &secret, &hash);
        return self;
    }

    fn mix(self: *Nonce, tag: u8, secret: []const u8, hash: []const u8) void {
        var mac = Hmac.init(&self.k);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&mac));
        mac.update(&self.v);
        mac.update(&.{tag});
        mac.update(secret);
        mac.update(hash);
        mac.final(&self.k);
        Hmac.create(&self.v, &self.v, &self.k);
    }

    fn next(self: *Nonce) !Scalar {
        Hmac.create(&self.v, &self.v, &self.k);
        const result = Scalar.fromBytes(self.v, .big);
        // Advance the rejection state before returning, so a zero r or s also retries correctly.
        self.mix(0, "", "");
        return result;
    }
};

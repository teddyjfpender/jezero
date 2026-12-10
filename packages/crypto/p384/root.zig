//! Allocation-free ECDSA P-384 over an SHA-384 digest.

const std = @import("std");
const Curve = std.crypto.ecc.P384;
const Scalar = Curve.scalar.Scalar;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha384;
const timing = std.crypto.timing_safe;

pub const security_bits = 192;
pub const scalar_bytes = 48;
pub const digest_bytes = 48;
pub const signature_bytes = 2 * scalar_bytes;
pub const nonce_entropy_bytes = 48;
pub const order = Curve.scalar.field_order;

pub const Digest = [digest_bytes]u8;
pub const Entropy = [nonce_entropy_bytes]u8;
const EncodedScalar = [scalar_bytes]u8;
pub const VerifyError = error{ InvalidPublicKey, InvalidSignature };
pub const SignError = error{ NonceExhausted, FaultDetected };
pub const RandomSignError = SignError || std.Io.RandomSecureError;
pub const KeyGenError = std.Io.RandomSecureError || error{ ScalarExhausted, FaultDetected };

pub const PublicKey = struct {
    point: Curve,

    pub fn fromSec1(encoded: []const u8) error{InvalidPublicKey}!PublicKey {
        const point = Curve.fromSec1(encoded) catch return error.InvalidPublicKey;
        point.rejectIdentity() catch return error.InvalidPublicKey;
        return .{ .point = point };
    }

    pub fn toCompressedSec1(self: PublicKey) [49]u8 {
        return self.point.toCompressedSec1();
    }

    pub fn toUncompressedSec1(self: PublicKey) [97]u8 {
        return self.point.toUncompressedSec1();
    }
};

/// IEEE P1363, fixed-width big-endian r || s.
pub const Signature = struct {
    r: EncodedScalar,
    s: EncodedScalar,

    pub fn fromBytes(encoded: []const u8) error{InvalidSignature}!Signature {
        if (encoded.len != signature_bytes) return error.InvalidSignature;
        const r = encoded[0..scalar_bytes].*;
        const s = encoded[scalar_bytes..][0..scalar_bytes].*;
        if (validMask(read(r)) == 0 or validMask(read(s)) == 0) return error.InvalidSignature;
        return .{ .r = r, .s = s };
    }

    pub fn toBytes(self: Signature) [signature_bytes]u8 {
        return self.r ++ self.s;
    }
};

pub const Key = struct {
    secret: EncodedScalar,
    public_key: PublicKey,

    pub fn fromSecret(secret: EncodedScalar) error{InvalidSecretKey}!Key {
        if (validMask(read(secret)) == 0) return error.InvalidSecretKey;
        const multiple = Curve.basePoint.mul(secret, .big) catch return error.InvalidSecretKey;
        var affine = multiple.affineCoordinates();
        timing.declassify(&affine);
        const public = Curve.fromAffineCoordinates(affine) catch return error.InvalidSecretKey;
        return .{ .secret = secret, .public_key = .{ .point = public } };
    }

    pub fn publicKey(self: *const Key) PublicKey {
        return self.public_key;
    }

    pub fn deinit(self: *Key) void {
        std.crypto.secureZero(u8, &self.secret);
        self.* = undefined;
    }

    /// Hedged signing with fresh entropy from the standard-library random source.
    pub fn sign(self: *const Key, io: std.Io, digest: Digest) RandomSignError!Signature {
        var entropy: Entropy = undefined;
        defer std.crypto.secureZero(u8, &entropy);
        try io.randomSecure(&entropy);
        return self.signMode(digest, &entropy);
    }

    /// Host bindings supply fresh CSPRNG bytes for every signature.
    pub fn signWithEntropy(self: *const Key, digest: Digest, entropy: Entropy) SignError!Signature {
        return self.signMode(digest, &entropy);
    }

    /// RFC 6979 deterministic mode. Uses the same fixed two-candidate budget
    /// and release verification as hedged signing.
    pub fn signDeterministic(self: *const Key, digest: Digest) SignError!Signature {
        return self.signMode(digest, null);
    }

    fn signMode(self: *const Key, digest: Digest, entropy: ?*const Entropy) SignError!Signature {
        const z = reduce(digest);
        const secret = reduce(self.secret);
        var nonce = Nonce.init(&self.secret, z.toBytes(.big), entropy);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&nonce));
        var r: u384 = 0;
        var s: u384 = 0;
        var accepted: u384 = 0;
        for (0..2) |_| {
            const candidate = try signCandidate(secret, z, nonce.next());
            const keep = candidate.mask & ~accepted;
            r |= candidate.r & keep;
            s |= candidate.s & keep;
            accepted |= candidate.mask;
        }
        timing.declassify(&accepted);
        if (accepted == 0) return error.NonceExhausted;
        var signature: Signature = .{ .r = encode(r), .s = encode(s) };
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(&signature));
        timing.declassify(&signature);
        verify(self.public_key, digest, signature) catch return error.FaultDetected;
        return signature;
    }
};

pub fn keyGen(io: std.Io) KeyGenError!Key {
    var candidates: [2]EncodedScalar = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&candidates));
    try io.randomSecure(std.mem.asBytes(&candidates));
    var secret: u384 = 0;
    var accepted: u384 = 0;
    for (&candidates) |*candidate| {
        const raw = read(candidate.*);
        const valid = validMask(raw);
        secret |= raw & valid & ~accepted;
        accepted |= valid;
    }
    timing.declassify(&accepted);
    if (accepted == 0) return error.ScalarExhausted;
    var bytes = encode(secret);
    defer std.crypto.secureZero(u8, &bytes);
    return Key.fromSecret(bytes) catch error.FaultDetected;
}

/// FIPS ECDSA verification accepts both canonical high and low s values.
pub fn verify(public_key: PublicKey, digest: Digest, signature: Signature) VerifyError!void {
    public_key.point.rejectIdentity() catch return error.InvalidPublicKey;
    const r = Scalar.fromBytes(signature.r, .big) catch return error.InvalidSignature;
    const s = Scalar.fromBytes(signature.s, .big) catch return error.InvalidSignature;
    if (r.isZero() or s.isZero()) return error.InvalidSignature;
    const s_inv = s.invert();
    const base_scalar = reduce(digest).mul(s_inv).toBytes(.big);
    const key_scalar = r.mul(s_inv).toBytes(.big);
    const point = Curve.mulDoubleBasePublic(Curve.basePoint, base_scalar, public_key.point, key_scalar, .big) catch
        return error.InvalidSignature;
    const x = reduce(point.affineCoordinates().x.toBytes(.big));
    if (!x.equivalent(r)) return error.InvalidSignature;
}

const Candidate = struct { r: u384, s: u384, mask: u384 };

fn signCandidate(secret: Scalar, z: Scalar, nonce: EncodedScalar) SignError!Candidate {
    const raw = read(nonce);
    const valid_nonce = validMask(raw);
    // Evaluate both candidates even when a nonce is outside the scalar range.
    const safe = encode((raw & valid_nonce) | (1 & ~valid_nonce));
    const k = reduce(safe);
    const point = Curve.basePoint.mul(safe, .big) catch return error.FaultDetected;
    const r = reduce(point.affineCoordinates().x.toBytes(.big));
    const s = k.invert().mul(z.add(r.mul(secret)));
    const ri = read(r.toBytes(.big));
    const si = read(s.toBytes(.big));
    return .{ .r = ri, .s = si, .mask = valid_nonce & nonzeroMask(ri) & nonzeroMask(si) };
}

fn reduce(bytes: EncodedScalar) Scalar {
    return Scalar.fromBytes64(@as([16]u8, @splat(0)) ++ bytes, .big);
}

fn read(bytes: EncodedScalar) u384 {
    return std.mem.readInt(u384, &bytes, .big);
}

fn encode(value: u384) EncodedScalar {
    var bytes: EncodedScalar = undefined;
    std.mem.writeInt(u384, &bytes, value, .big);
    return bytes;
}

fn nonzeroMask(value: u384) u384 {
    const bit: u384 = @truncate((@as(u385, 0) -% value) >> 384);
    return 0 -% bit;
}

fn validMask(value: u384) u384 {
    const below_order: u384 = @truncate((@as(u385, value) -% order) >> 384);
    return (0 -% below_order) & nonzeroMask(value);
}

const Nonce = struct {
    k: Digest = @splat(0),
    v: Digest = @splat(1),

    fn init(secret: *const EncodedScalar, digest: Digest, entropy: ?*const Entropy) Nonce {
        var self: Nonce = .{};
        const extra: []const u8 = if (entropy) |bytes| bytes else "";
        self.mix(0, secret, &digest, extra);
        self.mix(1, secret, &digest, extra);
        return self;
    }

    fn mix(self: *Nonce, tag: u8, secret: []const u8, digest: []const u8, extra: []const u8) void {
        var mac = Hmac.init(&self.k);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&mac));
        mac.update(&self.v);
        mac.update(&.{tag});
        mac.update(secret);
        mac.update(digest);
        mac.update(extra);
        mac.final(&self.k);
        Hmac.create(&self.v, &self.v, &self.k);
    }

    fn next(self: *Nonce) EncodedScalar {
        Hmac.create(&self.v, &self.v, &self.k);
        const candidate = self.v;
        self.mix(0, "", "", "");
        return candidate;
    }
};

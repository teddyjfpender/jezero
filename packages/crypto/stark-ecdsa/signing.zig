const std = @import("std");
const public = @import("root.zig");
const math = @import("starknet-hash");
const Field = math.Field;
const Scalar = math.Montgomery(public.order);
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const timing_safe = std.crypto.timing_safe;

const generator = math.PublicCurve.Affine.fromCanonical(
    0x01ef15c18599971b7beced415a40f0c7deacfd9b0d1819e03d723d8bc943cfca,
    0x005668060aa49730b7be4801df46ec62de53ecd11abe43a32873000c36e8dc1f,
);
const upper_bound: u252 = 1 << 251;
const candidate_count = 128;

pub const Key = struct {
    secret: [32]u8,
    public_key: u252,

    pub fn fromSecret(secret: [32]u8) error{InvalidPrivateKey}!Key {
        var protected = secret;
        defer erase(&protected);
        timing_safe.classify(&protected);
        var raw = std.mem.readInt(u256, &protected, .big);
        defer erase(&raw);
        var valid = allowed(raw, public.order);
        timing_safe.declassify(&valid);
        if (valid == 0) return error.InvalidPrivateKey;
        var point = multiplyGenerator(@truncate(raw));
        defer erase(&point);
        timing_safe.declassify(&point.x);
        return .{ .secret = protected, .public_key = point.x };
    }

    pub fn publicKey(self: *const Key) u252 {
        return self.public_key;
    }

    /// Sign with fresh host CSPRNG input and verify the resulting signature before returning it.
    pub fn sign(self: *const Key, io: std.Io, message: u252) !public.Signature {
        var entropy: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &entropy);
        try io.randomSecure(&entropy);
        return self.signWithEntropy(message, entropy);
    }

    /// A language binding or wallet supplies 32 fresh CSPRNG bytes for this call.
    pub fn signWithEntropy(self: *const Key, message: u252, entropy: [32]u8) !public.Signature {
        var additional = entropy ++ [1]u8{0};
        defer std.crypto.secureZero(u8, &additional);
        var protected_entropy = entropy;
        defer erase(&protected_entropy);
        timing_safe.classify(&protected_entropy);
        timing_safe.classify(&additional);
        return self.signInner(message, &additional, &protected_entropy);
    }

    /// Generate a byte-reproducible Starknet signature using the RFC 6979 convention.
    /// The signer independently verifies the completed signature.
    pub fn signDeterministic(self: *const Key, message: u252) !public.Signature {
        // Rust/Cairo Starknet wallets restart the nonce generator with seed = 1 when
        // the first valid nonce yields an inadmissible signature.
        return self.signInner(message, &.{}, &.{1});
    }

    pub fn deinit(self: *Key) void {
        std.crypto.secureZero(u8, &self.secret);
        self.* = undefined;
    }

    fn signInner(self: *const Key, message: u252, personal: []const u8, retry: []const u8) !public.Signature {
        if (message >= upper_bound) return error.InvalidMessageHash;
        const result = try self.signCoreUnhardened(message, personal, retry);
        if (!(public.verify(self.public_key, message, result) catch return error.SignatureCheckFailed))
            return error.SignatureCheckFailed;
        return result;
    }

    fn signCoreUnhardened(self: *const Key, message: u252, personal: []const u8, retry: []const u8) !public.Signature {
        var encoded_message: [32]u8 = undefined;
        std.mem.writeInt(u256, &encoded_message, message, .big);

        var protected = self.secret;
        defer erase(&protected);
        timing_safe.classify(&protected);
        var first = deterministicNonce(&protected, &encoded_message, personal);
        defer erase(&first);
        var second = deterministicNonce(&protected, &encoded_message, retry);
        defer erase(&second);
        var secret = Scalar.fromCanonical(@truncate(std.mem.readInt(u256, &protected, .big)));
        defer erase(&secret);
        const a = signCandidate(secret, message, first);
        const b = signCandidate(secret, message, second);
        var usable = a.valid | b.valid;
        const choose_a = a.valid;
        var result: public.Signature = .{
            .r = @truncate(choose(b.signature.r, a.signature.r, choose_a)),
            .s = @truncate(choose(b.signature.s, a.signature.s, choose_a)),
            .parity = @fromBackingInt(@intCast(choose(b.parity, a.parity, choose_a))),
        };

        // This failure bit is declassified only after both fixed-operation candidates.
        timing_safe.declassify(&usable);
        if (usable == 0) return error.SigningRetryRequired;
        timing_safe.declassify(&result);
        return result;
    }
};

/// Measure the fixed-work secret phase separately from public output verification.
pub fn sampleSecretSigningForAudit(key: *const Key) !void {
    const result = try key.signCoreUnhardened(1, &.{}, &.{1});
    std.mem.doNotOptimizeAway(result);
}

fn erase(value: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(value));
}

const Candidate = struct {
    signature: public.Signature,
    parity: u1,
    valid: u1,
};

fn signCandidate(secret: Scalar, message: u252, nonce: Nonce) Candidate {
    var scalar = Scalar.fromCanonical(nonce.value);
    defer erase(&scalar);
    const point = multiplyGenerator(nonce.value);
    const r_valid = allowed(point.x, upper_bound);
    const message_scalar = Scalar.fromCanonical(message);
    const r = Scalar.fromCanonical(point.x);
    const s = message_scalar.add(r.mul(secret)).mul(scalar.inverse());
    const inverse_s = s.inverse().canonical();
    const canonical_s = s.canonical();
    const s_valid = allowed(canonical_s, upper_bound) & allowed(inverse_s, upper_bound);
    return .{
        .signature = .{ .r = point.x, .s = canonical_s },
        .parity = point.parity,
        .valid = nonce.valid & r_valid & s_valid,
    };
}

const Nonce = struct { value: u252, valid: u1 };

fn deterministicNonce(secret: *const [32]u8, message: *const [32]u8, personal: []const u8) Nonce {
    var k: [32]u8 = @splat(0);
    var v: [32]u8 = @splat(1);
    defer erase(&k);
    defer erase(&v);
    for (0..2) |tag| {
        updateKey(&k, &v, @intCast(tag), secret, message, personal);
        HmacSha256.create(&v, &v, &k);
    }
    // Half of the 252-bit candidate range is usable. Select the same earliest
    // acceptable nonce as rejection sampling using a fixed number of DRBG rounds.
    var selected: u256 = 1;
    var found: u1 = 0;
    for (0..candidate_count) |_| {
        HmacSha256.create(&v, &v, &k);
        const candidate = std.mem.readInt(u256, &v, .big) >> 4;
        const ok = allowed(candidate, public.order);
        selected = choose(selected, candidate, ok & (found ^ 1));
        found |= ok;
        updateKey(&k, &v, 0, &.{}, &.{}, &.{});
        HmacSha256.create(&v, &v, &k);
    }
    return .{ .value = @truncate(selected), .valid = found };
}

fn updateKey(k: *[32]u8, v: *const [32]u8, tag: u8, secret: []const u8, message: []const u8, personal: []const u8) void {
    var mac = HmacSha256.init(k);
    defer erase(&mac);
    mac.update(v);
    mac.update(&.{tag});
    mac.update(secret);
    mac.update(message);
    mac.update(personal);
    mac.final(k);
}

const Point = struct {
    x: Field,
    y: Field,
    z: Field,

    const identity: Point = .{ .x = .zero, .y = .one, .z = .zero };
    const base: Point = .{ .x = generator.x, .y = generator.y, .z = .one };

    fn double(point: Point) Point {
        const xx = point.x.square();
        const yy = point.y.square();
        const yyyy = yy.square();
        const xy = point.x.mul(yy);
        const s2 = xy.add(xy);
        const s4 = s2.add(s2);
        const m = xx.add(xx).add(xx).add(point.z.square().square());
        const x = m.square().sub(s4.add(s4));
        const yyyy2 = yyyy.add(yyyy);
        const yyyy4 = yyyy2.add(yyyy2);
        return .{
            .x = x,
            .y = m.mul(s4.sub(x)).sub(yyyy4.add(yyyy4)),
            .z = point.y.add(point.y).mul(point.z),
        };
    }

    fn addGenerator(point: Point) Point {
        const zz = point.z.square();
        const u = base.x.mul(zz);
        const s = base.y.mul(zz).mul(point.z);
        const h = u.sub(point.x);
        const r = s.sub(point.y);
        const h2 = h.square();
        const h3 = h2.mul(h);
        const xh2 = point.x.mul(h2);
        const x = r.square().sub(h3).sub(xh2.add(xh2));
        const generic: Point = .{
            .x = x,
            .y = r.mul(xh2.sub(x)).sub(point.y.mul(h3)),
            .z = point.z.mul(h),
        };
        const same_point = (nonzero(h.limbs) | nonzero(r.limbs)) ^ 1;
        const is_identity = nonzero(point.z.limbs) ^ 1;
        return select(select(generic, point.double(), same_point), base, is_identity);
    }

    fn select(old: Point, new: Point, flag: u1) Point {
        return .{
            .x = .{ .limbs = choose(old.x.limbs, new.x.limbs, flag) },
            .y = .{ .limbs = choose(old.y.limbs, new.y.limbs, flag) },
            .z = .{ .limbs = choose(old.z.limbs, new.z.limbs, flag) },
        };
    }
};

fn multiplyGenerator(scalar: u252) struct { x: u252, parity: u1 } {
    var point: Point = .identity;
    var bits: u252 = scalar;
    defer erase(&point);
    defer erase(&bits);
    for (0..252) |_| {
        const doubled = point.double();
        point = Point.select(doubled, doubled.addGenerator(), @truncate(bits >> 251));
        bits <<= 1;
    }
    const inverse = point.z.inverse();
    const inverse_square = inverse.square();
    return .{
        .x = point.x.mul(inverse_square).canonical(),
        .parity = @truncate(point.y.mul(inverse_square.mul(inverse)).canonical()),
    };
}

fn choose(old: u256, new: u256, flag: u1) u256 {
    const mask = 0 -% @as(u256, flag);
    return old ^ ((old ^ new) & mask);
}

fn nonzero(word: u256) u1 {
    return @truncate((word | (0 -% word)) >> 255);
}

fn allowed(value: u256, bound: u256) u1 {
    return nonzero(value) & @subWithOverflow(value, bound)[1];
}

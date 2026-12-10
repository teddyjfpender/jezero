//! Falcon-512 public verification and Perseverance account encodings.
//! This module operates on public data only and never receives secret keys.

const std = @import("std");
const Blake2s256 = std.crypto.hash.blake2.Blake2s256;
const Shake256 = std.crypto.hash.sha3.Shake256;

pub const dimension = 512;
pub const modulus = 12_289;
pub const norm_bound = 34_034_726;
pub const packed_words = 29;
pub const signature_words = 60;
pub const public_key_bytes = 897;
pub const tag = "PVS1\x00\x02";
pub const wire_bytes = tag.len + signature_words * 32;

pub const Word = [32]u8;
pub const Polynomial = [dimension]u16;
pub const PackedPolynomial = [packed_words]Word;
pub const Words = [signature_words]Word;

pub const PublicKey = struct {
    words: PackedPolynomial,

    /// Reads the account's packed NTT-domain key.
    pub fn fromPacked(words: *const PackedPolynomial) error{InvalidPolynomial}!PublicKey {
        _ = try unpack(words);
        return .{ .words = words.* };
    }

    /// Reads a standard Falcon-512 public key and converts it to the account's ordering.
    pub fn fromEncoded(bytes: []const u8) error{InvalidPublicKey}!PublicKey {
        if (bytes.len != public_key_bytes or bytes[0] != 0x09) return error.InvalidPublicKey;
        var coefficients: Polynomial = undefined;
        var accumulator: u32 = 0;
        var bits: u5 = 0;
        var index: usize = 0;
        for (bytes[1..]) |byte| {
            accumulator = (accumulator << 8) | byte;
            bits += 8;
            if (bits < 14) continue;
            bits -= 14;
            const coefficient = (accumulator >> bits) & 0x3fff;
            if (coefficient >= modulus) return error.InvalidPublicKey;
            coefficients[index] = @intCast(coefficient);
            index += 1;
        }
        var transformed: Polynomial = undefined;
        for (&transformed, roots) |*value, root| value.* = evaluate(&coefficients, root);
        return .{ .words = pack(&transformed) catch unreachable };
    }

    /// The account constructor consumes a Cairo array of 29 felts.
    pub fn constructor(self: *const PublicKey) [1 + packed_words]Word {
        const count = @as([31]u8, @splat(0)) ++ [1]u8{packed_words};
        return [1]Word{count} ++ self.words;
    }
};

pub const Signature = struct {
    words: Words,

    pub fn fromWords(words: *const Words) error{ InvalidPolynomial, InvalidSalt }!Signature {
        _ = try unpack(words[0..packed_words]);
        _ = try saltFromWords(words[packed_words..][0..2]);
        _ = try unpack(words[packed_words + 2 ..][0..packed_words]);
        return .{ .words = words.* };
    }

    /// Reads the native PVS1 envelope and checks canonical coefficient and salt encodings.
    pub fn decode(wire: []const u8) error{ InvalidSignature, InvalidPolynomial, InvalidSalt }!Signature {
        if (wire.len != wire_bytes or !std.mem.startsWith(u8, wire, tag)) return error.InvalidSignature;
        const words: Words = @bitCast(wire[tag.len..][0 .. signature_words * 32].*);
        return fromWords(&words);
    }

    /// Emit the native Blakenet envelope after verification with BLAKE2s.
    pub fn encode(self: *const Signature) [wire_bytes]u8 {
        const body: [signature_words * 32]u8 = @bitCast(self.words);
        return tag.* ++ body;
    }
};

pub const HashToPoint = enum { blake2s, shake256 };

/// Derive the account's message point. The full big-endian input digest is put on
/// the hash input little-endian. The salt has two little-endian 20-byte limbs.
pub fn hashToPoint(hash: HashToPoint, digest: [32]u8, salt: [40]u8) error{MessagePointExhausted}!Polynomial {
    var prefix = salt ++ digest;
    std.mem.reverse(u8, prefix[salt.len..]);
    var point: Polynomial = undefined;
    var count: usize = 0;
    switch (hash) {
        .blake2s => {
            var state = Blake2s256.init(.{});
            state.update(&prefix);
            var counter: u32 = 0;
            while (true) {
                var block = state;
                var input: [4]u8 = undefined;
                std.mem.writeInt(u32, &input, counter, .little);
                block.update(&input);
                const output = block.finalResult();
                collect(&point, &count, &output, .little);
                if (count == dimension) break;
                counter = std.math.add(u32, counter, 1) catch return error.MessagePointExhausted;
            }
        },
        .shake256 => {
            var state = Shake256.init(.{});
            state.update(&prefix);
            while (count < dimension) {
                var output: [Shake256.block_length]u8 = undefined;
                state.squeeze(&output);
                collect(&point, &count, &output, .big);
            }
        },
    }
    return point;
}

fn collect(out: *Polynomial, count: *usize, bytes: []const u8, endian: std.builtin.Endian) void {
    var pairs = std.mem.window(u8, bytes, 2, 2);
    while (pairs.next()) |pair| {
        const candidate = std.mem.readInt(u16, pair[0..2], endian);
        if (candidate >= 5 * modulus) continue;
        out[count.*] = candidate % modulus;
        count.* += 1;
        if (count.* == dimension) return;
    }
}

/// Verify a 60-word hint signature for the chosen account hash. Both the hint
/// multiplication in the Falcon ring and the joint squared norm must hold.
pub fn verify(
    public_key: *const PublicKey,
    digest: [32]u8,
    signature: *const Signature,
    hash: HashToPoint,
) error{ InvalidPolynomial, InvalidSalt, InvalidSignature, MessagePointExhausted }!void {
    const key = try unpack(&public_key.words);
    const s1 = try unpack(signature.words[0..packed_words]);
    const salt = try saltFromWords(signature.words[packed_words..][0..2]);
    const hint = try unpack(signature.words[packed_words + 2 ..][0..packed_words]);
    const point = try hashToPoint(hash, digest, salt);

    var norm: u64 = 0;
    for (point, hint, s1) |message, product, coefficient| {
        norm += centeredSquare((message + modulus - product) % modulus);
        norm += centeredSquare(coefficient);
    }
    if (norm > norm_bound) return error.InvalidSignature;

    for (roots, key) |root, h| {
        const product = @as(u32, evaluate(&s1, root)) * h % modulus;
        if (product != evaluate(&hint, root)) return error.InvalidSignature;
    }
}

pub fn pack(coefficients: *const Polynomial) error{InvalidPolynomial}!PackedPolynomial {
    var words: PackedPolynomial = @splat(@splat(0));
    for (0..packed_words - 1) |index| {
        const start = 18 * index;
        const word = &words[index];
        std.mem.writeInt(u128, word[16..32], try baseQ(coefficients[start..][0..9]), .big);
        std.mem.writeInt(u128, word[0..16], try baseQ(coefficients[start + 9 ..][0..9]), .big);
    }
    std.mem.writeInt(u128, words[packed_words - 1][16..32], try baseQ(coefficients[504..]), .big);
    return words;
}

pub fn unpack(words: *const PackedPolynomial) error{InvalidPolynomial}!Polynomial {
    var coefficients: Polynomial = undefined;
    for (words[0 .. packed_words - 1], 0..) |word, index| {
        const start = 18 * index;
        try baseQDigits(std.mem.readInt(u128, word[16..32], .big), coefficients[start..][0..9]);
        try baseQDigits(std.mem.readInt(u128, word[0..16], .big), coefficients[start + 9 ..][0..9]);
    }
    const last = words[packed_words - 1];
    if (std.mem.readInt(u128, last[0..16], .big) != 0) return error.InvalidPolynomial;
    try baseQDigits(std.mem.readInt(u128, last[16..32], .big), coefficients[504..]);
    return coefficients;
}

fn baseQ(coefficients: []const u16) error{InvalidPolynomial}!u128 {
    var acc: u128 = 0;
    var iter = std.mem.reverseIterator(coefficients);
    while (iter.next()) |coefficient| {
        if (coefficient >= modulus) return error.InvalidPolynomial;
        acc = acc * modulus + coefficient;
    }
    return acc;
}

fn baseQDigits(value: u128, out: []u16) error{InvalidPolynomial}!void {
    var remaining = value;
    for (out) |*coefficient| {
        coefficient.* = @intCast(remaining % modulus);
        remaining /= modulus;
    }
    if (remaining != 0) return error.InvalidPolynomial;
}

fn saltFromWords(words: *const [2]Word) error{InvalidSalt}![40]u8 {
    var salt: [40]u8 = undefined;
    for (words, 0..) |word, index| {
        if (std.mem.readInt(u96, word[0..12], .big) != 0) return error.InvalidSalt;
        const half = salt[20 * index ..][0..20];
        half.* = word[12..32].*;
        std.mem.reverse(u8, half);
    }
    return salt;
}

fn centeredSquare(value: u16) u32 {
    const reduced: u32 = @min(value, modulus - value);
    return reduced * reduced;
}

fn evaluate(poly: *const Polynomial, root: u16) u16 {
    var acc: u32 = 0;
    var iter = std.mem.reverseIterator(poly[0..]);
    while (iter.next()) |coefficient| acc = (acc * root + coefficient) % modulus;
    return @intCast(acc);
}

// Each root doubles into its smaller square root and that root's negation.
const roots = blk: {
    @setEvalBranchQuota(80_000);
    var smaller: [modulus]u16 = @splat(0);
    for (1..modulus / 2 + 1) |candidate| smaller[(candidate * candidate) % modulus] = @intCast(candidate);
    var out: [dimension]u16 = undefined;
    out[0] = 1479;
    out[1] = modulus - 1479;
    var level_size: usize = 2;
    while (level_size < dimension) : (level_size *= 2) {
        var index = level_size;
        while (index != 0) {
            index -= 1;
            const root = smaller[out[index]];
            out[index * 2] = root;
            out[index * 2 + 1] = modulus - root;
        }
    }
    break :blk out;
};

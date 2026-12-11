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
        const transformed = evaluateAtRoots(&coefficients);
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

    const signature_values = evaluateAtRoots(&s1);
    const hint_values = evaluateAtRoots(&hint);
    for (signature_values, key, hint_values) |coefficient, h, expected| {
        if (multiplyModulo(coefficient, h) != expected) return error.InvalidSignature;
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
    const radix = modulus * modulus * modulus;
    var remaining = value;
    inline for (0..2) |chunk| {
        const quotient = remaining / radix;
        const digit_group: u64 = @intCast(remaining - quotient * radix);
        _ = baseQChunk(digit_group, out[chunk * 3 ..][0..3]);
        remaining = quotient;
    }
    // Every u128 input divided by q^6 fits a u64, including malformed words.
    if (baseQChunk(@intCast(remaining), out[6..]) != 0) return error.InvalidPolynomial;
}

fn baseQChunk(value: u64, out: []u16) u64 {
    var remaining = value;
    for (out) |*coefficient| {
        coefficient.* = @intCast(remaining % modulus);
        remaining /= modulus;
    }
    return remaining;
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

fn multiplyModulo(left: u16, right: u16) u16 {
    return @intCast(@as(u32, left) * right % modulus);
}

/// The even and odd sub-polynomials are evaluated at each parent root w.
/// The two child evaluations are E(w) ± sqrt(w) O(w), in the account's root order.
fn evaluateAtRoots(polynomial: *const Polynomial) Polynomial {
    var input: Polynomial = undefined;
    var output: Polynomial = undefined;
    for (polynomial, 0..) |coefficient, index| {
        input[@bitReverse(@as(u9, @intCast(index)))] = coefficient;
    }
    var from = &input;
    var to = &output;
    var half: usize = 1;
    while (half < dimension) : (half *= 2) {
        const width = half * 2;
        const twiddles = root_table.twiddles[half..][0..half];
        var offset: usize = 0;
        while (offset < dimension) : (offset += width) {
            const even_values = from[offset..][0..half];
            const odd_values = from[offset + half ..][0..half];
            const children = to[offset..][0..width];
            for (even_values, odd_values, twiddles, 0..) |even, odd, twiddle, index| {
                const product = multiplyModulo(odd, twiddle);
                const sum = even + product;
                const difference = even + modulus - product;
                children[2 * index] = if (sum >= modulus) sum - modulus else sum;
                children[2 * index + 1] = if (difference >= modulus) difference - modulus else difference;
            }
        }
        std.mem.swap(*Polynomial, &from, &to);
    }
    return from.*;
}

fn evaluate(poly: *const Polynomial, root: u16) u16 {
    var acc: u32 = 0;
    var iter = std.mem.reverseIterator(poly[0..]);
    while (iter.next()) |coefficient| acc = (acc * root + coefficient) % modulus;
    return @intCast(acc);
}

// Each root doubles into its smaller square root and that root's negation.
const root_table: struct { roots: Polynomial, twiddles: Polynomial } = blk: {
    @setEvalBranchQuota(80_000);
    var smaller: [modulus]u16 = @splat(0);
    for (1..modulus / 2 + 1) |candidate| smaller[(candidate * candidate) % modulus] = @intCast(candidate);
    var out: [dimension]u16 = undefined;
    var twiddles: [dimension]u16 = undefined;
    twiddles[0] = 0;
    twiddles[1] = 1479;
    out[0] = 1479;
    out[1] = modulus - 1479;
    var level_size: usize = 2;
    while (level_size < dimension) : (level_size *= 2) {
        var index = level_size;
        while (index != 0) {
            index -= 1;
            const root = smaller[out[index]];
            twiddles[level_size + index] = root;
            out[index * 2] = root;
            out[index * 2 + 1] = modulus - root;
        }
    }
    break :blk .{ .roots = out, .twiddles = twiddles };
};

test "Falcon transform preserves every monomial in the account root ordering" {
    var powers: Polynomial = @splat(1);
    var basis: Polynomial = @splat(0);
    for (0..dimension) |degree| {
        basis[degree] = 1;
        try std.testing.expectEqual(powers, evaluateAtRoots(&basis));
        basis[degree] = 0;
        for (&powers, root_table.roots) |*power, root| power.* = multiplyModulo(power.*, root);
    }
}

test "Falcon transform matches portable Horner evaluation at every root" {
    var polynomial: Polynomial = undefined;
    for ([_]u32{ 1, 11, 229 }) |seed| {
        var state = seed;
        for (&polynomial) |*coefficient| {
            state = state *% 1_664_525 +% 1_013_904_223;
            coefficient.* = @intCast(state % modulus);
        }
        const actual = evaluateAtRoots(&polynomial);
        for (actual, root_table.roots) |value, root| {
            try std.testing.expectEqual(evaluate(&polynomial, root), value);
        }
    }
}

test "Falcon grouped radix decoding matches wide arithmetic and rejects overflowing digits" {
    inline for (.{ 8, 9 }) |size| {
        const limit = comptime std.math.pow(u128, modulus, size);
        const cases = [_]u128{ 0, 1, modulus - 1, modulus, limit - 1 };
        for (cases) |value| {
            var actual: [size]u16 = undefined;
            try baseQDigits(value, &actual);
            var portable = value;
            for (actual) |digit| {
                try std.testing.expectEqual(portable % modulus, digit);
                portable /= modulus;
            }
        }
        var prng = std.Random.DefaultPrng.init(size);
        for (0..128) |_| {
            const value = prng.random().int(u128) % limit;
            var actual: [size]u16 = undefined;
            try baseQDigits(value, &actual);
            var portable = value;
            for (actual) |digit| {
                try std.testing.expectEqual(portable % modulus, digit);
                portable /= modulus;
            }
        }
        for ([_]u128{ limit, limit + 1, std.math.maxInt(u128) }) |value| {
            var actual: [size]u16 = undefined;
            try std.testing.expectError(error.InvalidPolynomial, baseQDigits(value, &actual));
        }
    }
}

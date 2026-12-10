//! RFC 8391 domain-separated SHA-256 and address-based key and mask derivation.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Word = [32]u8;
pub const Address = struct {
    words: [8]u32,

    const Kind = enum(u32) { ots, ltree, merkle };

    pub fn init(kind: Kind, leaf: u32) Address {
        return .{ .words = .{ 0, 0, 0, @backingInt(kind), leaf, 0, 0, 0 } };
    }

    fn bytes(self: Address) Word {
        var out: Word = undefined;
        for (self.words, 0..) |word, i| std.mem.writeInt(u32, out[i * 4 ..][0..4], word, .big);
        return out;
    }

    fn withMask(self: Address, mask: u32) Word {
        var address = self;
        address.words[7] = mask;
        return address.bytes();
    }
};

const Domain = enum(u8) { chain, node, message, prf, keygen };

fn prefix(domain: Domain) Word {
    return @as([31]u8, @splat(0)) ++ [1]u8{@backingInt(domain)};
}

pub fn indexWord(index: u32) Word {
    var word: Word = @splat(0);
    std.mem.writeInt(u32, word[28..32], index, .big);
    return word;
}

fn digest(comptime len: usize, bytes: *const [len]u8) Word {
    var out: Word = undefined;
    Sha256.hash(bytes, &out, .{});
    return out;
}

fn prf(seed: *const Word, input: Word) Word {
    return digest(96, &(prefix(.prf) ++ seed.* ++ input));
}

pub fn keygen(secret_seed: *const Word, public_seed: *const Word, address: Address) Word {
    return digest(128, &(prefix(.keygen) ++ secret_seed.* ++ public_seed.* ++ address.withMask(0)));
}

pub fn randomizer(secret_prf: *const Word, index: u32) Word {
    return prf(secret_prf, indexWord(index));
}

pub fn messageDigest(random: *const Word, root: *const Word, index: u32, message: []const u8) Word {
    var hash = Sha256.init(.{});
    hash.update(&(prefix(.message) ++ random.* ++ root.* ++ indexWord(index)));
    hash.update(message);
    return hash.finalResult();
}

fn masked(value: Word, mask: Word) Word {
    const V = @Vector(@sizeOf(Word), u8);
    return @bitCast(@as(V, @bitCast(value)) ^ @as(V, @bitCast(mask)));
}

pub fn chain(value: Word, seed: *const Word, address: Address) Word {
    const key = prf(seed, address.withMask(0));
    const input = masked(value, prf(seed, address.withMask(1)));
    return digest(96, &(prefix(.chain) ++ key ++ input));
}

pub fn node(left: Word, right: Word, seed: *const Word, address: Address) Word {
    const key = prf(seed, address.withMask(0));
    const l = masked(left, prf(seed, address.withMask(1)));
    const r = masked(right, prf(seed, address.withMask(2)));
    return digest(128, &(prefix(.node) ++ key ++ l ++ r));
}

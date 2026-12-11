//! WOTS+ with w=16, n=32, and RFC 8391 address domains.

const hash = @import("hash.zig");
const Address = hash.Address;
const Word = hash.Word;
const PublicPrf = hash.PublicPrf;

pub const len = 67;
pub const Chains = [len]Word;
const chain_steps = 15;

fn lengths(message: Word) [len]u8 {
    var digits: [len]u8 = undefined;
    var checksum: u16 = 0;
    for (message, 0..) |byte, i| {
        const high = byte >> 4;
        const low = byte & 15;
        digits[2 * i] = high;
        digits[2 * i + 1] = low;
        checksum += 2 * chain_steps - @as(u16, high) - low;
    }
    digits[len - 3] = @truncate(checksum >> 8);
    digits[len - 2] = @as(u8, @truncate(checksum >> 4)) & 15;
    digits[len - 1] = @as(u8, @truncate(checksum)) & 15;
    return digits;
}

fn equalMask(x: u8, y: u8) u8 {
    const equal: u8 = @intCast((@as(u9, x ^ y) -% 1) >> 8);
    return 0 -% equal;
}

/// Every signing chain runs to its endpoint and selects the requested digit
/// with a mask. The public-key path requests all endpoints.
fn generate(secret: *const Word, seed: *const Word, public_prf: *const PublicPrf, leaf_index: u32, digits: *const [len]u8, out: *Chains) void {
    var address = Address.init(.ots, leaf_index);
    for (out, digits, 0..) |*chain, digit, i| {
        address.words[5] = @intCast(i);
        address.words[6] = 0;
        var node = hash.keygen(secret, seed, address);
        const initial = equalMask(digit, 0);
        for (chain, node) |*byte, value| byte.* = value & initial;
        for (0..chain_steps) |step| {
            address.words[6] = @intCast(step);
            node = public_prf.chain(node, address);
            const mask = equalMask(digit, @intCast(step + 1));
            for (chain, node) |*byte, value| byte.* |= value & mask;
        }
    }
}

pub fn sign(secret: *const Word, seed: *const Word, public_prf: *const PublicPrf, leaf_index: u32, message: Word, out: *Chains) void {
    const digits = lengths(message);
    generate(secret, seed, public_prf, leaf_index, &digits, out);
}

pub fn leaf(secret: *const Word, seed: *const Word, public_prf: *const PublicPrf, leaf_index: u32) Word {
    var endpoints: Chains = undefined;
    generate(secret, seed, public_prf, leaf_index, &@as([len]u8, @splat(chain_steps)), &endpoints);
    return compress(&endpoints, public_prf, leaf_index);
}

pub fn recover(signature: *const Chains, public_prf: *const PublicPrf, leaf_index: u32, message: Word) Word {
    const digits = lengths(message);
    var endpoints: Chains = undefined;
    var address = Address.init(.ots, leaf_index);
    for (&endpoints, signature, digits, 0..) |*chain, value, digit, i| {
        address.words[5] = @intCast(i);
        chain.* = value;
        // Verification operates on public transcript data.
        for (digit..chain_steps) |step| {
            address.words[6] = @intCast(step);
            chain.* = public_prf.chain(chain.*, address);
        }
    }
    return compress(&endpoints, public_prf, leaf_index);
}

fn compress(chains: *Chains, public_prf: *const PublicPrf, leaf_index: u32) Word {
    var size: usize = len;
    var address = Address.init(.ltree, leaf_index);
    while (size > 1) {
        for (0..size / 2) |i| {
            address.words[6] = @intCast(i);
            chains[i] = public_prf.node(chains[2 * i], chains[2 * i + 1], address);
        }
        if (size % 2 == 1) chains[size / 2] = chains[size - 1];
        size = (size + 1) / 2;
        address.words[5] += 1;
    }
    return chains[0];
}

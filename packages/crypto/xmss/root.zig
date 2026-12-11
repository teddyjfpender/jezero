//! RFC 8391 XMSS-SHA2_10_256. The caller owns durable index storage and the
//! reusable public tree. Signing advances durable state before deriving a
//! one-time signature. This package models no network account.

const std = @import("std");
const hash = @import("hash.zig");
const wots = @import("wots.zig");

pub const oid = 1;
pub const seed_bytes = 32;
pub const height = 10;
pub const signature_limit = 1 << height;
pub const public_key_bytes = 4 + 2 * seed_bytes;
pub const signature_bytes = 4 + (1 + wots.len + height) * seed_bytes;
pub const state_bytes = public_key_bytes + 4;
const wots_offset = 4 + seed_bytes;
const auth_offset = wots_offset + wots.len * seed_bytes;
const max_message_bytes = std.math.maxInt(u64) / 8 - 4 * seed_bytes;

pub const Seed = hash.Word;
pub const Signature = [signature_bytes]u8;

pub const PublicKey = struct {
    root: Seed,
    seed: Seed,

    pub fn toBytes(self: PublicKey) [public_key_bytes]u8 {
        return [4]u8{ 0, 0, 0, oid } ++ self.root ++ self.seed;
    }

    pub fn fromBytes(bytes: []const u8) error{InvalidPublicKey}!PublicKey {
        if (bytes.len != public_key_bytes or std.mem.readInt(u32, bytes[0..4], .big) != oid)
            return error.InvalidPublicKey;
        return .{
            .root = bytes[4..][0..seed_bytes].*,
            .seed = bytes[4 + seed_bytes ..][0..seed_bytes].*,
        };
    }
};

pub const State = struct {
    key: PublicKey,
    next_index: u32,

    pub fn toBytes(self: State) [state_bytes]u8 {
        var next: [4]u8 = undefined;
        std.mem.writeInt(u32, &next, self.next_index, .big);
        return self.key.toBytes() ++ next;
    }

    pub fn fromBytes(bytes: []const u8) error{ InvalidPublicKey, InvalidState }!State {
        if (bytes.len != state_bytes) return error.InvalidState;
        const key = try PublicKey.fromBytes(bytes[0..public_key_bytes]);
        const next = std.mem.readInt(u32, bytes[public_key_bytes..][0..4], .big);
        if (next > signature_limit) return error.InvalidState;
        return .{ .key = key, .next_index = next };
    }
};

/// An atomic compare-and-advance request over [before.next_index, after.next_index).
/// This is an instruction to the store, never a reusable signing credential.
pub const Reservation = struct {
    before: State,
    after: State,
};

pub const StoreError = error{ StaleState, PersistenceFailed };
pub const Store = struct {
    context: *anyopaque,
    /// Atomically compare the entire current state to before, persist after,
    /// and return success only once the update survives a crash. All signers
    /// for one key must share the same authoritative, rollback-resistant store.
    advanceFn: *const fn (context: *anyopaque, update: Reservation) StoreError!void,
};

pub const SignError = StoreError || error{
    InvalidState,
    KeyMismatch,
    Exhausted,
    InvalidBatch,
    MessageTooLong,
    FaultDetected,
};

pub const SignResult = struct {
    first_index: u32,
    next_state: State,
    remaining: u32,
};

pub const Seeds = struct {
    secret_seed: Seed,
    secret_prf: Seed,
    public_seed: Seed,
};

pub const SecretKey = struct {
    secret_seed: Seed,
    secret_prf: Seed,
    public_key: PublicKey,

    /// Initialize persistent state exactly once for a newly generated key.
    /// Rebuilding a tree or restoring a key must load its existing state.
    pub fn initialState(self: *const SecretKey) State {
        return .{ .key = self.public_key, .next_index = 0 };
    }

    pub fn clear(self: *SecretKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// Public Merkle nodes in heap order, with the root at index one.
pub const Tree = struct {
    nodes: [2 * signature_limit]Seed,

    fn init(self: *Tree, seeds: *const Seeds) void {
        const public_prf = hash.PublicPrf.init(&seeds.public_seed);
        self.nodes[0] = @splat(0);
        for (self.nodes[signature_limit..], 0..) |*out, i| {
            out.* = wots.leaf(&seeds.secret_seed, &seeds.public_seed, &public_prf, @intCast(i));
        }
        var children: usize = signature_limit;
        for (0..height) |level| {
            const parents = children / 2;
            for (0..parents) |i| {
                const first = children + 2 * i;
                self.nodes[parents + i] = merkle(
                    self.nodes[first],
                    self.nodes[first + 1],
                    &public_prf,
                    @intCast(level),
                    @intCast(i),
                );
            }
            children = parents;
        }
        std.crypto.timing_safe.declassify(&self.nodes);
    }

    fn writePath(self: *const Tree, index: u32, out: *[height * seed_bytes]u8) void {
        var node = signature_limit + index;
        for (0..height) |h| {
            out[h * seed_bytes ..][0..seed_bytes].* = self.nodes[node ^ 1];
            node >>= 1;
        }
    }
};

/// Use a cryptographically secure random source.
pub fn keyGen(random: std.Random, tree: *Tree, out: *SecretKey) void {
    var seeds: Seeds = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&seeds));
    random.bytes(std.mem.asBytes(&seeds));
    keyGenFromSeed(&seeds, tree, out);
}

/// Generate the reference seed-based XMSS key and the caller-owned cache.
pub fn keyGenFromSeed(seeds: *const Seeds, tree: *Tree, out: *SecretKey) void {
    tree.init(seeds);
    out.* = .{
        .secret_seed = seeds.secret_seed,
        .secret_prf = seeds.secret_prf,
        .public_key = .{ .root = tree.nodes[1], .seed = seeds.public_seed },
    };
}

pub fn sign(
    key: *const SecretKey,
    tree: *const Tree,
    state: State,
    store: Store,
    message: []const u8,
    out: *Signature,
) SignError!SignResult {
    const signatures: *[1]Signature = @ptrCast(out);
    return signBatch(key, tree, state, store, &.{message}, signatures);
}

/// Reserve the full range before work. A crash or a fault burns any unused
/// indices. After any error, reload authoritative state before attempting to sign.
/// The signature buffers must not overlap message or key storage.
pub fn signBatch(
    key: *const SecretKey,
    tree: *const Tree,
    state: State,
    store: Store,
    messages: []const []const u8,
    signatures: []Signature,
) SignError!SignResult {
    if (!std.meta.eql(state.key, key.public_key) or !std.mem.eql(u8, &tree.nodes[1], &key.public_key.root))
        return error.KeyMismatch;
    if (state.next_index > signature_limit) return error.InvalidState;
    if (messages.len == 0 or messages.len != signatures.len) return error.InvalidBatch;
    const remaining = signature_limit - state.next_index;
    if (messages.len > remaining) return error.Exhausted;
    for (messages) |message| if (message.len > max_message_bytes) return error.MessageTooLong;

    const count: u32 = @intCast(messages.len);
    const next: State = .{ .key = state.key, .next_index = state.next_index + count };
    try store.advanceFn(store.context, .{ .before = state, .after = next });
    errdefer std.crypto.secureZero(u8, std.mem.sliceAsBytes(signatures));
    for (messages, signatures, 0..) |message, *signature, offset| {
        try signReserved(key, tree, state.next_index + @as(u32, @intCast(offset)), message, signature);
    }
    return .{ .first_index = state.next_index, .next_state = next, .remaining = remaining - count };
}

fn signReserved(key: *const SecretKey, tree: *const Tree, index: u32, message: []const u8, out: *Signature) error{FaultDetected}!void {
    std.debug.assert(index < signature_limit);
    std.mem.writeInt(u32, out[0..4], index, .big);
    const random = out[4..wots_offset];
    random.* = hash.randomizer(&key.secret_prf, index);
    const public = &key.public_key;
    const digest = hash.messageDigest(random, &public.root, index, message);
    const public_prf = hash.PublicPrf.init(&public.seed);
    wots.sign(&key.secret_seed, &public.seed, &public_prf, index, digest, @ptrCast(out[wots_offset..auth_offset]));
    tree.writePath(index, out[auth_offset..]);

    // The release check consumes the public transcript and checks its index as
    // well as its equation. A failed check erases the complete output batch.
    std.crypto.timing_safe.declassify(out);
    if (std.mem.readInt(u32, out[0..4], .big) != index or !verify(public, message, out))
        return error.FaultDetected;
}

pub fn verify(key: *const PublicKey, message: []const u8, signature: []const u8) bool {
    if (signature.len != signature_bytes or message.len > max_message_bytes) return false;
    const index = std.mem.readInt(u32, signature[0..4], .big);
    if (index >= signature_limit) return false;
    const digest = hash.messageDigest(signature[4..wots_offset], &key.root, index, message);
    const public_prf = hash.PublicPrf.init(&key.seed);
    var node = wots.recover(@ptrCast(signature[wots_offset..auth_offset]), &public_prf, index, digest);
    var child = index;
    for (0..height) |level| {
        const sibling = signature[auth_offset + level * seed_bytes ..][0..seed_bytes].*;
        const parent = child / 2;
        const left, const right = if (child % 2 == 0) .{ node, sibling } else .{ sibling, node };
        node = merkle(left, right, &public_prf, @intCast(level), parent);
        child = parent;
    }
    return std.mem.eql(u8, &node, &key.root);
}

fn merkle(left: Seed, right: Seed, public_prf: *const hash.PublicPrf, level: u32, index: u32) Seed {
    var address = hash.Address.init(.merkle, 0);
    address.words[5] = level;
    address.words[6] = index;
    return public_prf.node(left, right, address);
}

test {
    _ = hash;
}

const vectors = @import("test-vectors");
const std = @import("std");
const xmss = @import("xmss");
const expect = std.testing.expect;
const equal = std.testing.expectEqual;

const fixture = vectors.embed("xmss/sha2-10-256.kat");
const cases_offset = 3 * xmss.seed_bytes + xmss.public_key_bytes;

const MemoryStore = struct {
    state: xmss.State,
    fail_after_write: bool = false,
    advances: usize = 0,
    untouched: ?*const xmss.Signature = null,

    fn interface(self: *MemoryStore) xmss.Store {
        return .{ .context = self, .advanceFn = advance };
    }

    fn advance(ctx: *anyopaque, update: xmss.Reservation) xmss.StoreError!void {
        const self: *MemoryStore = @ptrCast(@alignCast(ctx));
        if (!std.meta.eql(self.state, update.before)) return error.StaleState;
        if (self.untouched) |output| {
            std.debug.assert(std.mem.allEqual(u8, output, 0x5a));
        }
        self.state = update.after;
        self.advances += 1;
        if (self.fail_after_write) {
            self.fail_after_write = false;
            return error.PersistenceFailed;
        }
    }
};

const Case = struct {
    index: u32,
    message: []const u8,
    signature: *const xmss.Signature,

    fn read(bytes: *[]const u8) !Case {
        if (bytes.len < 6) return error.InvalidFixture;
        const index = std.mem.readInt(u32, bytes.*[0..4], .big);
        const msg_len = std.mem.readInt(u16, bytes.*[4..6], .big);
        if (bytes.len < 6 + @as(usize, msg_len) + xmss.signature_bytes) return error.InvalidFixture;
        const message = bytes.*[6..][0..msg_len];
        const signature = bytes.*[6 + msg_len ..][0..xmss.signature_bytes];
        bytes.* = bytes.*[6 + msg_len + xmss.signature_bytes ..];
        return .{ .index = index, .message = message, .signature = signature };
    }

    fn check(self: Case, key: *const xmss.PublicKey, signature: *const xmss.Signature) !void {
        try std.testing.expectEqualSlices(u8, self.signature, signature);
        try expect(xmss.verify(key, self.message, self.signature));
    }
};

fn generate(key: *xmss.SecretKey, tree: *xmss.Tree) void {
    const n = xmss.seed_bytes;
    const seeds: xmss.Seeds = .{
        .secret_seed = fixture[0..n].*,
        .secret_prf = fixture[n .. 2 * n].*,
        .public_seed = fixture[2 * n .. 3 * n].*,
    };
    xmss.keyGenFromSeed(&seeds, tree, key);
}

test "XMSS-SHA2_10_256 reproduces independent key and signature bytes" {
    var key: xmss.SecretKey = undefined;
    defer key.clear();
    var tree: xmss.Tree = undefined;
    generate(&key, &tree);
    const encoded = fixture[3 * xmss.seed_bytes .. cases_offset];
    const public = try xmss.PublicKey.fromBytes(encoded);
    try equal(encoded.*, key.public_key.toBytes());

    var bytes: []const u8 = fixture[cases_offset..];
    const first = try Case.read(&bytes);
    const second = try Case.read(&bytes);
    var store: MemoryStore = .{ .state = key.initialState() };
    var leading: [2]xmss.Signature = @splat(@splat(0x5a));
    store.untouched = &leading[0];
    const batch = try xmss.signBatch(&key, &tree, store.state, store.interface(), &.{ first.message, second.message }, &leading);
    store.untouched = null;
    try equal(@as(u32, 0), batch.first_index);
    try equal(@as(u32, 2), batch.next_state.next_index);
    try equal(@as(u32, 1022), batch.remaining);
    try equal(@as(usize, 1), store.advances);
    try first.check(&public, &leading[0]);
    try second.check(&public, &leading[1]);

    for (0..2) |_| {
        const case = try Case.read(&bytes);
        // Model an authoritative checkpoint after intermediate indices were used.
        store.state.next_index = case.index;
        var signature: xmss.Signature = undefined;
        const result = try xmss.sign(&key, &tree, store.state, store.interface(), case.message, &signature);
        try equal(case.index, result.first_index);
        try case.check(&public, &signature);
    }
    try equal(@as(usize, 0), bytes.len);
    try equal(store.state, try xmss.State.fromBytes(&store.state.toBytes()));
    try expect(!xmss.verify(&public, "altered", first.signature));
    try expect(!xmss.verify(&public, first.message, first.signature[1..]));
    var invalid = first.signature.*;
    std.mem.writeInt(u32, invalid[0..4], xmss.signature_limit, .big);
    try expect(!xmss.verify(&public, first.message, &invalid));

    var last: xmss.Signature = undefined;
    const final = try xmss.sign(&key, &tree, store.state, store.interface(), "final", &last);
    try equal(@as(u32, xmss.signature_limit - 1), final.first_index);
    try equal(@as(u32, 0), final.remaining);
    try expect(xmss.verify(&public, "final", &last));
    try std.testing.expectError(error.Exhausted, xmss.sign(&key, &tree, store.state, store.interface(), "exhausted", &last));
    try equal(final.next_state, store.state);
}

test "ambiguous writes and signing faults burn indices and release no partial signature" {
    var key: xmss.SecretKey = undefined;
    defer key.clear();
    var tree: xmss.Tree = undefined;
    generate(&key, &tree);
    var store: MemoryStore = .{ .state = key.initialState(), .fail_after_write = true };
    const before = store.state;
    var output: xmss.Signature = @splat(0x5a);
    store.untouched = &output;
    try std.testing.expectError(error.PersistenceFailed, xmss.sign(&key, &tree, before, store.interface(), "ambiguous", &output));
    try expect(std.mem.allEqual(u8, &output, 0x5a));
    try equal(@as(u32, 1), store.state.next_index);
    try std.testing.expectError(error.StaleState, xmss.sign(&key, &tree, before, store.interface(), "stale", &output));
    try expect(std.mem.allEqual(u8, &output, 0x5a));
    var bad = store.state;
    bad.key.root[0] ^= 1;
    try std.testing.expectError(error.KeyMismatch, xmss.sign(&key, &tree, bad, store.interface(), "wrong key", &output));

    // Index 1 can finish. Corrupt only a sibling on the path for index 2.
    const reserved = store.state;
    tree.nodes[xmss.signature_limit + 3][0] ^= 1;
    var batch: [2]xmss.Signature = @splat(@splat(0x5a));
    try std.testing.expectError(error.FaultDetected, xmss.signBatch(&key, &tree, reserved, store.interface(), &.{ "first", "second" }, &batch));
    try expect(std.mem.allEqual(u8, std.mem.asBytes(&batch), 0));
    try equal(@as(u32, 3), store.state.next_index);
    try std.testing.expectError(error.StaleState, xmss.sign(&key, &tree, reserved, store.interface(), "retry", &output));
}

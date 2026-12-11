//! Verification of PSTC v1 storage and class witnesses against an independently trusted root.
const std = @import("std");
const profiles = @import("profiles");
const identifiers = @import("identifiers");
const Felt = @import("primitives").Felt;
const certificate = @import("certificate.zig");
const Allocator = std.mem.Allocator;
const Digest = [32]u8;

pub const Limits = struct { max_bytes: usize = 8 * 1024 * 1024, max_nodes: usize = 8192 };
pub const max_storage_keys = 64;
pub const GenesisFrames = certificate.GenesisFrames;
pub const max_certified_package_bytes = certificate.max_package_bytes;
pub const runtimeVerifyCertificate = certificate.verify;

test {
    _ = certificate;
}
const Context = [33]u8;
const contracts_context: Context = .{2} ++ @as([32]u8, @splat(0));
const classes_context: Context = .{3} ++ @as([32]u8, @splat(0));
const state_context: Context = .{4} ++ @as([32]u8, @splat(0));
const classes_query: Context = .{2} ++ @as([32]u8, @splat(0));

pub fn Verifier(comptime profile: profiles.Blakenet) type {
    const Net = identifiers.Network(profile);
    const Hash = identifiers.Hasher(profile.suite);
    return struct {
        pub const Checkpoint = struct {
            pub const network = profile;
            height: u64,
            root: Digest,
            decision: ?[48]u8 = null,
        };

        pub const Certified = struct {
            pub const network = profile;
            checkpoint: Checkpoint,
            decision: [48]u8,
        };

        /// Authenticate the exact result root with the separately pinned static consensus authority.
        pub fn verifyCertificate(authority_pin: [48]u8, genesis: GenesisFrames, package: []const u8, proof: []const u8) certificate.Error!Certified {
            const claims = try certificate.verify(profile, authority_pin, genesis, package, proof);
            return .{ .checkpoint = .{ .height = claims.height, .root = claims.root, .decision = claims.decision }, .decision = claims.decision };
        }

        pub const Storage = struct {
            pub const network = profile;
            pub const Owner = struct {
                class_id: Net.SourceId,
                nonce: Felt,
                storage_root: Digest,
            };

            owner: ?Owner,
            values: []?Felt,

            pub fn deinit(self: Storage, allocator: Allocator) void {
                allocator.free(self.values);
            }
        };

        pub const Class = struct {
            pub const network = profile;
            source_id: Net.SourceId,
            source_commitment: Digest,
            executable_commitment: Digest,

            pub fn verifyArtifacts(self: Class, sierra: []const u8, casm: []const u8) !Net.CompiledId {
                if (sierra.len > std.math.maxInt(u32) or casm.len > std.math.maxInt(u32))
                    return error.WitnessLimit;
                if (!equal(frame(classes_context, 7, sierra), self.source_commitment) or
                    !equal(frame(classes_context, 8, casm), self.executable_commitment) or
                    !equal(Net.sourceId(sierra).bytes, self.source_id.bytes)) return error.ArtifactIdMismatch;
                return Net.compiledId(casm);
            }
        };

        /// Authenticate one native class leaf under the supplied checkpoint. Null proves absence.
        pub fn class(allocator: Allocator, bytes: []const u8, checkpoint: Checkpoint, id: Net.SourceId, limits: Limits) !?Class {
            return classForGenesis(allocator, profile.genesis_id, bytes, checkpoint, id, limits);
        }

        fn classForGenesis(allocator: Allocator, genesis_id: [48]u8, bytes: []const u8, checkpoint: Checkpoint, id: Net.SourceId, limits: Limits) !?Class {
            const witness = try envelope(genesis_id, bytes, checkpoint, classes_query, limits);
            if (witness.secondary.len != 0) return error.InvalidWitness;
            var class_paths = try decode(allocator, witness.primary, classes_context, limits.max_nodes);
            defer class_paths.deinit(allocator);
            if (!equal(frame(state_context, 6, &(witness.sibling ++ class_paths.root)), checkpoint.root))
                return error.WitnessBinding;
            const leaf = try path(&class_paths, id.bytes);
            try class_paths.requireAllUsed();
            return if (leaf) |data| .{
                .source_id = id,
                .source_commitment = data[32..64].*,
                .executable_commitment = data[64..96].*,
            } else null;
        }

        /// Authenticate the owner and storage cells. A null value proves absence at this checkpoint.
        pub fn storage(allocator: Allocator, bytes: []const u8, checkpoint: Checkpoint, owner: Net.ContractAddress, keys: []const Net.StorageSlot, limits: Limits) !Storage {
            return storageForGenesis(allocator, profile.genesis_id, bytes, checkpoint, owner, keys, limits);
        }

        fn storageForGenesis(allocator: Allocator, genesis_id: [48]u8, bytes: []const u8, checkpoint: Checkpoint, owner: Net.ContractAddress, keys: []const Net.StorageSlot, limits: Limits) !Storage {
            if (keys.len == 0 or keys.len > max_storage_keys) return error.WitnessLimit;
            _ = try Net.ContractAddress.fromBytes(owner.bytes);
            const owned_context: Context = .{1} ++ owner.bytes;
            const witness = try envelope(genesis_id, bytes, checkpoint, owned_context, limits);
            var contract_paths = try decode(allocator, witness.primary, contracts_context, limits.max_nodes);
            defer contract_paths.deinit(allocator);
            if (!equal(frame(state_context, 6, &(contract_paths.root ++ witness.sibling)), checkpoint.root))
                return error.WitnessBinding;
            const leaf = try path(&contract_paths, owner.bytes);
            const contract: ?Storage.Owner = if (leaf) |data| .{
                .class_id = .{ .bytes = data[32..64].* },
                .nonce = try Felt.fromBytes(data[64..96].*),
                .storage_root = data[96..128].*,
            } else null;
            try contract_paths.requireAllUsed();

            var slots = try decode(allocator, witness.secondary, owned_context, limits.max_nodes - contract_paths.nodes.len);
            defer slots.deinit(allocator);
            const expected = if (contract) |state| state.storage_root else empty(owned_context, 256);
            if (!equal(slots.root, expected)) return error.WitnessBinding;
            const values = try allocator.alloc(?Felt, keys.len);
            errdefer allocator.free(values);
            for (keys, values) |key, *value| {
                _ = try Net.StorageSlot.fromBytes(key.bytes);
                value.* = if (try path(&slots, key.bytes)) |data| try Felt.fromBytes(data[32..64].*) else null;
            }
            try slots.requireAllUsed();
            return .{ .owner = contract, .values = values };
        }

        fn envelope(genesis_id: [48]u8, bytes: []const u8, checkpoint: Checkpoint, query: Context, limits: Limits) !Envelope {
            if (limits.max_nodes == 0 or bytes.len > limits.max_bytes) return error.WitnessLimit;
            var input: Cursor = .{ .remaining = bytes };
            try input.expect("PSTC/WIT\x00\x01");
            try input.expect(&profile.suite.descriptor());
            try input.expect(&genesis_id);
            if (try input.int(u64) != checkpoint.height) return error.WitnessBinding;
            try input.expect(&checkpoint.root);
            try input.expect(&query);
            const sibling = try input.digest();
            const first = try input.int(u32);
            const second = try input.int(u32);
            const primary = try input.take(first);
            const secondary = try input.take(second);
            if (input.remaining.len != 0) return error.InvalidWitness;
            return .{ .sibling = sibling, .primary = primary, .secondary = secondary };
        }

        fn decode(allocator: Allocator, bytes: []const u8, context: Context, max_nodes: usize) !Proof {
            var input: Cursor = .{ .remaining = bytes };
            if (try input.int(u16) != 1) return error.InvalidWitness;
            try input.expect(&profile.suite.descriptor());
            try input.expect(&context);
            const root = try input.digest();
            const count = try input.int(u32);
            if (count > max_nodes) return error.WitnessLimit;
            if (count > input.remaining.len / 39) return error.InvalidWitness;
            const nodes = try allocator.alloc(Node, count);
            errdefer allocator.free(nodes);
            var previous: ?Digest = null;
            for (nodes) |*node| {
                const id = try input.digest();
                if (previous) |last| {
                    if (std.mem.order(u8, &last, &id) != .lt) return error.InvalidWitness;
                }
                previous = id;
                const domain = (try input.take(1))[0];
                const len = try input.int(u32);
                const payload = try input.take(len);
                try checkNode(context, domain, payload);
                if (!equal(id, frame(context, domain, payload))) return error.WitnessBinding;
                node.* = .{ .id = id, .domain = domain, .payload = payload };
            }
            if (input.remaining.len != 0) return error.InvalidWitness;
            return .{ .context = context, .root = root, .nodes = nodes };
        }

        fn checkNode(context: Context, domain: u8, payload: []const u8) !void {
            switch (domain) {
                1 => {
                    if (payload.len != 66) return error.InvalidWitness;
                    const height = std.mem.readInt(u16, payload[0..2], .big);
                    if (height == 0 or height > 256) return error.InvalidWitness;
                },
                2 => {
                    if (payload.len < 37) return error.InvalidWitness;
                    const height = std.mem.readInt(u16, payload[0..2], .big);
                    const bits = std.mem.readInt(u16, payload[2..4], .big);
                    if (bits == 0 or bits > height or height > 256) return error.InvalidWitness;
                    const width = (bits + 7) / 8;
                    if (payload.len != 36 + width) return error.InvalidWitness;
                    const padding: u3 = @truncate(0 -% bits);
                    const mask = (@as(u8, 1) << padding) - 1;
                    if (payload[3 + width] & mask != 0) return error.InvalidWitness;
                },
                3 => {
                    if (context[0] != 1 or payload.len != 64) return error.InvalidWitness;
                    if ((try Felt.fromBytes(payload[32..64].*)).value == 0) return error.InvalidWitness;
                },
                4 => {
                    if (context[0] != 2 or payload.len != 128) return error.InvalidWitness;
                    const nonce = try Felt.fromBytes(payload[64..96].*);
                    if (nonce.value == 0 and equal(payload[32..64].*, @splat(0)) and
                        equal(payload[96..128].*, empty(.{1} ++ payload[0..32].*, 256))) return error.InvalidWitness;
                },
                5 => if (context[0] != 3 or payload.len != 96 or equal(payload[0..32].*, @splat(0)))
                    return error.InvalidWitness,
                else => return error.InvalidWitness,
            }
        }

        fn path(proof: *Proof, key: Digest) !?[]const u8 {
            var next = proof.root;
            var remaining: u16 = 256;
            var after_edge = false;
            while (true) {
                if (equal(next, empty(proof.context, remaining)))
                    return if (after_edge) error.InvalidWitness else null;
                const node = proof.find(next) orelse return error.IncompleteWitness;
                node.used = true;
                const payload = node.payload;
                switch (node.domain) {
                    1 => {
                        if (remaining == 0 or std.mem.readInt(u16, payload[0..2], .big) != remaining)
                            return error.InvalidWitness;
                        const left = payload[2..34].*;
                        const right = payload[34..66].*;
                        const child_empty = empty(proof.context, remaining - 1);
                        if (equal(left, child_empty) or equal(right, child_empty)) return error.InvalidWitness;
                        next = if (bit(&key, 256 - remaining)) right else left;
                        remaining -= 1;
                        after_edge = false;
                    },
                    2 => {
                        if (after_edge or std.mem.readInt(u16, payload[0..2], .big) != remaining)
                            return error.InvalidWitness;
                        const bits = std.mem.readInt(u16, payload[2..4], .big);
                        const width = (bits + 7) / 8;
                        const child = payload[4 + width ..][0..32].*;
                        if (equal(child, empty(proof.context, remaining - bits))) return error.InvalidWitness;
                        for (0..bits) |i| {
                            if (bit(&key, 256 - @as(usize, remaining) + i) != bit(payload[4..][0..width], i))
                                return null;
                        }
                        next = child;
                        remaining -= bits;
                        after_edge = true;
                    },
                    else => {
                        if (remaining != 0 or !equal(payload[0..32].*, key)) return error.InvalidWitness;
                        return payload;
                    },
                }
            }
        }

        fn empty(context: Context, height: u16) Digest {
            var bytes: [2]u8 = undefined;
            std.mem.writeInt(u16, &bytes, height, .big);
            return frame(context, 0, &bytes);
        }

        fn frame(context: Context, domain: u8, payload: []const u8) Digest {
            var length: [4]u8 = undefined;
            std.mem.writeInt(u32, &length, @intCast(payload.len), .big);
            var hash = Hash.initRaw();
            hash.update("PSTC/H/v1\x00");
            hash.update(&profile.suite.descriptor());
            hash.update(&.{domain});
            hash.update(&context);
            hash.update(&length);
            hash.update(payload);
            return hash.final();
        }
    };
}

pub fn runtimeStorage(comptime suite: profiles.Suite, allocator: Allocator, genesis_id: [48]u8, bytes: []const u8, height: u64, root: Digest, address: Digest, slot: Digest, limits: Limits) !struct { nonce: ?Felt, class_id: ?Digest, value: ?Felt } {
    var value: [1]?Felt = undefined;
    const owner = try runtimeStorageValues(suite, allocator, genesis_id, bytes, height, root, address, &.{slot}, &value, limits);
    return .{ .nonce = owner.nonce, .class_id = owner.class_id, .value = value[0] };
}

/// Authenticate the owner and exact requested slots, with values in query order.
pub fn runtimeStorageValues(comptime suite: profiles.Suite, allocator: Allocator, genesis_id: [48]u8, bytes: []const u8, height: u64, root: Digest, address: Digest, slots: []const Digest, values: []?Felt, limits: Limits) !struct { nonce: ?Felt, class_id: ?Digest } {
    if (slots.len != values.len or slots.len == 0 or slots.len > max_storage_keys) return error.WitnessLimit;
    const profile = comptime profiles.blakenet(suite, @splat(0));
    const Net = identifiers.Network(profile);
    const address_value = try Net.ContractAddress.fromBytes(address);
    var keys: [max_storage_keys]Net.StorageSlot = undefined;
    for (slots, keys[0..slots.len]) |slot, *key| key.* = try Net.StorageSlot.fromBytes(slot);
    const proof = try Verifier(profile).storageForGenesis(allocator, genesis_id, bytes, .{ .height = height, .root = root }, address_value, keys[0..slots.len], limits);
    defer proof.deinit(allocator);
    @memcpy(values, proof.values);
    return .{
        .nonce = if (proof.owner) |owner| owner.nonce else null,
        .class_id = if (proof.owner) |owner| owner.class_id.bytes else null,
    };
}

pub fn runtimeVerifyClass(comptime suite: profiles.Suite, allocator: Allocator, genesis_id: [48]u8, bytes: []const u8, height: u64, root: Digest, source_id: Digest, sierra: []const u8, casm: []const u8, limits: Limits) !Digest {
    const profile = comptime profiles.blakenet(suite, @splat(0));
    const leaf = try Verifier(profile).classForGenesis(allocator, genesis_id, bytes, .{ .height = height, .root = root }, .{ .bytes = source_id }, limits) orelse
        return error.ClassNotFound;
    return (try leaf.verifyArtifacts(sierra, casm)).bytes;
}

const Envelope = struct { sibling: Digest, primary: []const u8, secondary: []const u8 };

fn bit(bytes: []const u8, index: usize) bool {
    return bytes[index / 8] & (@as(u8, 0x80) >> @as(u3, @truncate(index))) != 0;
}

fn equal(left: Digest, right: Digest) bool {
    return std.mem.eql(u8, &left, &right);
}

const Node = struct { id: Digest, domain: u8, payload: []const u8, used: bool = false };
const Proof = struct {
    context: Context,
    root: Digest,
    nodes: []Node,

    fn deinit(self: Proof, allocator: Allocator) void {
        allocator.free(self.nodes);
    }

    fn find(self: Proof, id: Digest) ?*Node {
        var lower: usize = 0;
        var upper: usize = self.nodes.len;
        while (lower < upper) {
            const middle = lower + (upper - lower) / 2;
            const node = &self.nodes[middle];
            switch (std.mem.order(u8, &node.id, &id)) {
                .lt => lower = middle + 1,
                .gt => upper = middle,
                .eq => return node,
            }
        }
        return null;
    }

    fn requireAllUsed(self: Proof) !void {
        for (self.nodes) |node| if (!node.used) return error.UnusedWitnessNode;
    }
};

const Cursor = struct {
    remaining: []const u8,

    fn take(self: *Cursor, length: usize) ![]const u8 {
        if (length > self.remaining.len) return error.InvalidWitness;
        const bytes = self.remaining[0..length];
        self.remaining = self.remaining[length..];
        return bytes;
    }

    fn expect(self: *Cursor, bytes: []const u8) !void {
        if (!std.mem.eql(u8, bytes, try self.take(bytes.len))) return error.WitnessBinding;
    }

    fn digest(self: *Cursor) !Digest {
        return (try self.take(32))[0..32].*;
    }

    fn int(self: *Cursor, comptime T: type) !T {
        const len = @sizeOf(T);
        return std.mem.readInt(T, (try self.take(len))[0..len], .big);
    }
};

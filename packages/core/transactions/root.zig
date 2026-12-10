const std = @import("std");
const ids = @import("identifiers");
const Felt = @import("primitives").Felt;
const profiles = @import("profiles");
const Allocator = std.mem.Allocator;

pub const ResourceBound = struct { amount: u64, price: u128 };
pub const Bounds = struct { l1_gas: ResourceBound, l1_data_gas: ResourceBound, l2_gas: ResourceBound };

pub fn Wire(comptime profile: profiles.Blakenet) type {
    const Net = ids.Network(profile);
    return struct {
        pub const Fields = struct {
            sender: Net.Address,
            nonce: Felt,
            bounds: Bounds,
            tip: u64 = 0,
        };

        pub const Operation = union(enum) {
            invoke: []const Felt,
            declare: struct { source: Net.SourceId, compiled: Net.CompiledId },
            deploy_account: struct { source: Net.SourceId, salt: Felt, constructor: []const Felt },

            fn role(op: Operation) ids.Role {
                return switch (op) {
                    .invoke => .invoke,
                    .declare => .declare,
                    .deploy_account => .deploy_account,
                };
            }
        };

        pub const Digest = Net.TransactionId;
        pub const Signed = struct {
            pub const network = profile;
            id: Digest,
            bytes: []const u8,

            pub fn deinit(self: Signed, allocator: Allocator) void {
                allocator.free(self.bytes);
            }
        };

        pub const Prepared = struct {
            id: Digest,
            frame: []const u8,
            sierra: ?[]const u8,

            pub fn deinit(self: Prepared, allocator: Allocator) void {
                allocator.free(self.frame);
            }

            /// Signature bytes include the PVS1 tag. Sierra must remain valid until finish.
            pub fn finish(self: Prepared, allocator: Allocator, signature: []const u8) !Signed {
                try validateSignature(signature);
                const signed_len = try std.math.add(usize, self.frame.len, 8 + signature.len);
                var output: Buffer = .{ .allocator = allocator };
                defer output.deinit();
                if (self.sierra != null) {
                    try output.append("PVDC\x00\x01");
                    try output.int(u32, std.math.cast(u32, signed_len) orelse return error.RecordTooLarge);
                }
                try output.append(self.frame);
                try output.int(u64, signature.len);
                try output.append(signature);
                if (self.sierra) |sierra| {
                    if (self.frame.len < 64 or !std.mem.eql(u8, &Net.sourceId(sierra).bytes, self.frame[self.frame.len - 64 ..][0..32]))
                        return error.SourceChanged;
                    try output.int(u32, std.math.cast(u32, sierra.len) orelse return error.RecordTooLarge);
                    try output.append(sierra);
                }
                return .{ .id = self.id, .bytes = try output.list.toOwnedSlice(allocator) };
            }
        };

        /// Unsafe policy-wise only: this codec permits words the strict node rejects.
        /// Use prepare to build transactions for submission.
        pub fn encodeWire(allocator: Allocator, fields: Fields, op: Operation, paymaster: []const Felt, account_deployment: []const Felt) ![]u8 {
            return encodeForGenesis(allocator, profile.genesis_id, fields, op, paymaster, account_deployment);
        }

        fn encodeForGenesis(allocator: Allocator, genesis_id: [48]u8, fields: Fields, op: Operation, paymaster: []const Felt, account_deployment: []const Felt) ![]u8 {
            if (op == .deploy_account and account_deployment.len != 0) return error.UnsupportedAccountDeployment;
            var output: Buffer = .{ .allocator = allocator };
            defer output.deinit();
            try output.append(&ids.prefix(profile.suite, op.role()));
            try output.append(&genesis_id);
            try output.append(&fields.sender.bytes);
            try output.append(&fields.nonce.bytes());
            for ([_]ResourceBound{ fields.bounds.l1_gas, fields.bounds.l1_data_gas, fields.bounds.l2_gas }) |bound| {
                try output.int(u64, bound.amount);
                try output.int(u128, bound.price);
            }
            try output.int(u64, fields.tip);
            try output.words(paymaster);
            if (op != .deploy_account) try output.words(account_deployment);
            switch (op) {
                .invoke => |calldata| try output.words(calldata),
                .declare => |decl| {
                    try output.append(&decl.source.bytes);
                    try output.append(&decl.compiled.bytes);
                },
                .deploy_account => |deploy| {
                    try output.append(&deploy.source.bytes);
                    try output.append(&deploy.salt.bytes());
                    try output.words(deploy.constructor);
                },
            }
            return output.list.toOwnedSlice(allocator);
        }

        pub fn digestFrame(frame: []const u8) Digest {
            return .{ .bytes = ids.Hasher(profile.suite).hashFrame(frame) };
        }

        pub fn prepare(allocator: Allocator, fields: Fields, op: Operation, sierra: ?[]const u8) !Prepared {
            return prepareForGenesis(allocator, profile.genesis_id, fields, op, sierra);
        }

        fn prepareForGenesis(allocator: Allocator, genesis_id: [48]u8, fields: Fields, op: Operation, sierra: ?[]const u8) !Prepared {
            _ = try Net.Address.fromBytes(fields.sender.bytes);
            try validateFelt(fields.nonce);
            switch (op) {
                .invoke => |calldata| for (calldata) |word| try validateFelt(word),
                .declare => |decl| {
                    const source = sierra orelse return error.MissingSierra;
                    if (!std.mem.eql(u8, &Net.sourceId(source).bytes, &decl.source.bytes)) return error.SourceMismatch;
                },
                .deploy_account => |deploy| {
                    try validateFelt(deploy.salt);
                    for (deploy.constructor) |word| try validateFelt(word);
                    const address = Net.addressOf(.{
                        .deployer = .zero,
                        .source = deploy.source,
                        .salt = deploy.salt,
                        .constructor = deploy.constructor,
                    });
                    if (!std.mem.eql(u8, &address.bytes, &fields.sender.bytes)) return error.DeploymentSenderMismatch;
                },
            }
            if (op != .declare and sierra != null) return error.UnexpectedSierra;
            const frame = try encodeForGenesis(allocator, genesis_id, fields, op, &.{}, &.{});
            return .{ .id = digestFrame(frame), .frame = frame, .sierra = sierra };
        }

        /// Validate canonical strict framing, signature encoding, and the selected replay domain.
        /// Account authentication and class admission are checked by the node.
        pub fn inspect(bytes: []const u8) !Digest {
            return inspectForGenesis(profile.genesis_id, bytes);
        }

        fn inspectForGenesis(genesis_id: [48]u8, bytes: []const u8) !Digest {
            var record: Cursor = .{ .rest = bytes };
            const declare = std.mem.startsWith(u8, bytes, "PVDC");
            if (declare) {
                try record.expect("PVDC\x00\x01");
                const signed = try record.take(try record.int(u32));
                const sierra = try record.take(try record.int(u32));
                if (record.rest.len != 0) return error.InvalidRecord;
                return inspectSigned(genesis_id, signed, Net.sourceId(sierra));
            }
            return inspectSigned(genesis_id, bytes, null);
        }

        fn inspectSigned(genesis_id: [48]u8, signed: []const u8, source: ?Net.SourceId) !Digest {
            var read: Cursor = .{ .rest = signed };
            try read.expect("PVID\x00\x01");
            try read.expect(&profile.suite.descriptor());
            const role: ids.Role = switch ((try read.take(1))[0]) {
                5 => .invoke,
                6 => .declare,
                7 => .deploy_account,
                else => return error.InvalidRecord,
            };
            try read.expect(&genesis_id);
            _ = try Net.Address.fromBytes((try read.take(32))[0..32].*);
            try read.felt();
            _ = try read.take(3 * (8 + 16) + 8);
            if (try read.int(u64) != 0) return error.UnsupportedPaymaster;
            if (role != .deploy_account and try read.int(u64) != 0) return error.UnsupportedAccountDeployment;
            switch (role) {
                .invoke => try read.words(),
                .declare => {
                    try read.expect(&(source orelse return error.MissingSierra).bytes);
                    _ = try read.take(32);
                },
                .deploy_account => {
                    _ = try read.take(32);
                    try read.felt();
                    try read.words();
                },
                else => unreachable,
            }
            if (role != .declare and source != null) return error.UnexpectedSierra;
            const frame_size = signed.len - read.rest.len;
            const signature = try read.take(std.math.cast(usize, try read.int(u64)) orelse return error.InvalidRecord);
            if (read.rest.len != 0) return error.InvalidRecord;
            try validateSignature(signature);
            return digestFrame(signed[0..frame_size]);
        }
    };
}

/// Wire entry points used at serialization boundaries with a runtime replay domain.
/// The caller associates the raw inputs and outputs with its selected profile.
pub fn RuntimeWire(comptime suite: profiles.Suite) type {
    const Codec = Wire(profiles.blakenet(suite, @splat(0)));
    return struct {
        pub const Fields = Codec.Fields;
        pub const Operation = Codec.Operation;

        pub fn prepare(allocator: Allocator, genesis_id: [48]u8, fields: Fields, operation: Operation, sierra: ?[]const u8) !struct { frame: []const u8, digest: [32]u8 } {
            const data = try Codec.prepareForGenesis(allocator, genesis_id, fields, operation, sierra);
            return .{ .frame = data.frame, .digest = data.id.bytes };
        }

        pub fn finish(allocator: Allocator, genesis_id: [48]u8, frame: []const u8, signature: []const u8, sierra: ?[]const u8) ![]const u8 {
            const pending: Codec.Prepared = .{ .id = Codec.digestFrame(frame), .frame = frame, .sierra = sierra };
            const signed = try pending.finish(allocator, signature);
            errdefer signed.deinit(allocator);
            _ = try Codec.inspectForGenesis(genesis_id, signed.bytes);
            return signed.bytes;
        }

        pub fn inspect(genesis_id: [48]u8, bytes: []const u8) ![32]u8 {
            return (try Codec.inspectForGenesis(genesis_id, bytes)).bytes;
        }
    };
}

fn validateFelt(word: Felt) error{InvalidFelt}!void {
    _ = try Felt.fromInt(word.value);
}

fn validateSignature(signature: []const u8) !void {
    if (signature.len < 6 or !std.mem.eql(u8, signature[0..4], "PVS1")) return error.InvalidSignature;
    switch (std.mem.readInt(u16, signature[4..6], .big)) {
        1 => {
            if (signature.len != 70) return error.InvalidSignature;
            const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
            const r = std.mem.readInt(u256, signature[6..38], .big);
            const s = std.mem.readInt(u256, signature[38..70], .big);
            if (r == 0 or r >= order or s == 0 or s > order / 2) return error.InvalidSignature;
        },
        2 => {
            if (signature.len != 6 + 60 * 32) return error.InvalidSignature;
            for (0..60) |i| _ = try Felt.fromBytes(signature[6 + i * 32 ..][0..32].*);
        },
        else => return error.UnsupportedSigner,
    }
}

const Buffer = struct {
    allocator: Allocator,
    list: std.ArrayList(u8) = .empty,

    fn deinit(self: *Buffer) void {
        self.list.deinit(self.allocator);
    }

    fn append(self: *Buffer, bytes: []const u8) !void {
        try self.list.appendSlice(self.allocator, bytes);
    }

    fn int(self: *Buffer, comptime T: type, value: T) !void {
        var out: [@bitSizeOf(T) / 8]u8 = undefined;
        std.mem.writeInt(T, &out, value, .big);
        try self.append(&out);
    }

    fn words(self: *Buffer, values: []const Felt) !void {
        try self.int(u64, values.len);
        for (values) |value| try self.append(&value.bytes());
    }
};

const Cursor = struct {
    rest: []const u8,

    fn take(self: *Cursor, length: usize) error{InvalidRecord}![]const u8 {
        if (length > self.rest.len) return error.InvalidRecord;
        const out = self.rest[0..length];
        self.rest = self.rest[length..];
        return out;
    }

    fn expect(self: *Cursor, bytes: []const u8) error{InvalidRecord}!void {
        if (!std.mem.eql(u8, try self.take(bytes.len), bytes)) return error.InvalidRecord;
    }

    fn int(self: *Cursor, comptime T: type) error{InvalidRecord}!T {
        const width = @bitSizeOf(T) / 8;
        return std.mem.readInt(T, (try self.take(width))[0..width], .big);
    }

    fn felt(self: *Cursor) !void {
        _ = try Felt.fromBytes((try self.take(32))[0..32].*);
    }

    fn words(self: *Cursor) !void {
        const length = try self.int(u64);
        if (length > self.rest.len / 32) return error.InvalidRecord;
        for (0..@as(usize, @intCast(length))) |_| try self.felt();
    }
};

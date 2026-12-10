const std = @import("std");
const rpc = @import("jsonrpc");
const profiles = @import("profiles");
const ids = @import("identifiers");
const transactions = @import("transactions");
const state_proof = @import("state-proof");
const Allocator = std.mem.Allocator;
const Document = rpc.Reply(std.json.Value);

pub const untrusted_proof_limit = 8 * 1024 * 1024;

pub fn Client(comptime profile: profiles.Blakenet) type {
    const Net = ids.Network(profile);
    const Tx = transactions.Wire(profile);
    const Proof = state_proof.Verifier(profile);
    return struct {
        const Self = @This();

        pub const Decision = struct {
            pub const network = profile;
            bytes: [48]u8,
        };
        pub const StateRoot = struct {
            pub const network = profile;
            bytes: [32]u8,
        };
        pub const Head = struct {
            height: u64,
            decision: Decision,
            root: StateRoot,
            authority_id: [48]u8,
        };
        pub const Checkpoint = Proof.Checkpoint;
        pub const CertifiedHead = struct { head: Head, checkpoint: Checkpoint };
        pub const Submission = struct {
            id: Net.TransactionId,
            target_height: u64,
            parent: Decision,
        };
        pub const Inclusion = struct {
            height: u64,
            index: usize,
            decision: Decision,
            receipt: std.json.Value,

            /// Receipts carry the typed execution object and the full transaction ID.
            /// The returned string is borrowed from Status and is present for a revert.
            pub fn revertReason(self: Inclusion) !?[]const u8 {
                const execution = try field(self.receipt, "execution");
                if (execution != .object or execution.object.count() != 1) return error.InvalidReceipt;
                const variant = execution.object.values()[0];
                const result = try field(variant, "execution_result");
                if (result == .string and std.mem.eql(u8, result.string, "Succeeded")) return null;
                return try string(try field(try field(result, "Reverted"), "reason"));
            }
        };
        pub const Status = struct {
            document: Document,
            value: union(enum) {
                pending: u64,
                rejected: u64,
                searching: u64,
                included: Inclusion,
                unknown,
            },

            pub fn deinit(self: *Status) void {
                self.document.deinit();
            }
        };
        pub const Receipt = struct {
            document: Document,
            id: Net.TransactionId,
            value: std.json.Value,

            pub fn deinit(self: *Receipt) void {
                self.document.deinit();
            }
        };
        pub const ClassArtifacts = struct {
            source_id: Net.SourceId,
            compiled_id: Net.CompiledId,
            sierra: []u8,
            casm: []u8,

            pub fn deinit(self: ClassArtifacts, allocator: Allocator) void {
                allocator.free(self.sierra);
                allocator.free(self.casm);
            }
        };
        pub const Wait = struct {
            max_polls: usize = 60,
            poll_interval: std.Io.Duration = .fromSeconds(1),
        };

        allocator: Allocator,
        transport: rpc.Transport,
        authority_pin: ?[48]u8,
        last_rpc_error: ?Document = null,

        pub fn open(allocator: Allocator, transport: rpc.Transport, authority_pin: ?[48]u8) !Self {
            var self: Self = .{ .allocator = allocator, .transport = transport, .authority_pin = authority_pin };
            errdefer self.deinit();
            _ = try self.getHead();
            return self;
        }

        pub fn deinit(self: *Self) void {
            if (self.last_rpc_error) |*last| last.deinit();
            self.* = undefined;
        }

        pub fn lastRpcError(self: *const Self) ?rpc.RemoteError {
            return if (self.last_rpc_error) |last| last.outcome.remote_error else null;
        }

        pub fn getHead(self: *Self) !Head {
            var response = try self.call("perseverance_getHead", .{});
            defer response.deinit();
            const value = response.outcome.result;
            const descriptor = try hexField(14, value, "profile");
            const genesis = try hexField(48, value, "genesis_id");
            const authority = try hexField(48, value, "authority_id");
            if (!std.mem.eql(u8, &descriptor, &profile.suite.descriptor()) or
                !std.mem.eql(u8, &genesis, &profile.genesis_id))
                return error.ProfileMismatch;
            if (self.authority_pin) |pin| if (!std.mem.eql(u8, &pin, &authority)) return error.AuthorityMismatch;
            return .{
                .height = try unsigned(u64, try field(value, "height")),
                .decision = .{ .bytes = try hexField(48, value, "value") },
                .root = .{ .bytes = try hexField(32, value, "state") },
                .authority_id = authority,
            };
        }

        pub fn submit(self: *Self, record: Tx.Signed) !Submission {
            return self.submitForParent(record, null);
        }

        /// Pin a submission to the exact head that supplied the transaction nonce.
        pub fn submitAt(self: *Self, record: Tx.Signed, parent: Head) !Submission {
            return self.submitForParent(record, parent);
        }

        fn submitForParent(self: *Self, record: Tx.Signed, parent: ?Head) !Submission {
            const id = try Tx.inspect(record.bytes);
            if (!std.mem.eql(u8, &id.bytes, &record.id.bytes)) return error.TransactionIdMismatch;
            const head = try self.getHead();
            if (parent) |expected| {
                if (!std.meta.eql(expected, head)) return error.SubmissionHeadChanged;
            }
            const target = try std.math.add(u64, head.height, 1);
            const transaction_hex = try self.allocator.alloc(u8, try std.math.mul(usize, record.bytes.len, 2));
            defer self.allocator.free(transaction_hex);
            _ = try std.fmt.bufPrint(transaction_hex, "{x}", .{record.bytes});
            var response = try self.call("perseverance_submitTransaction", .{
                .parent = std.fmt.bytesToHex(head.decision.bytes, .lower),
                .transaction = transaction_hex,
            });
            defer response.deinit();
            const value = response.outcome.result;
            const returned_id = try transactionId(value);
            const returned_parent = try hexField(48, value, "parent");
            const height = try unsigned(u64, try field(value, "height"));
            if (!std.mem.eql(u8, &returned_id.bytes, &id.bytes)) return error.TransactionIdMismatch;
            if (height != target or !std.mem.eql(u8, &returned_parent, &head.decision.bytes)) return error.SubmissionParentMismatch;
            return .{ .id = id, .target_height = height, .parent = head.decision };
        }

        pub fn getTransactionStatus(self: *Self, id: Net.TransactionId, before_height: ?u64) !Status {
            const hex = std.fmt.bytesToHex(id.bytes, .lower);
            var response = if (before_height) |height|
                try self.call("perseverance_getTransactionStatus", .{ .transaction_id = hex, .before_height = height })
            else
                try self.call("perseverance_getTransactionStatus", .{ .transaction_id = hex });
            errdefer response.deinit();
            const value = response.outcome.result;
            const name = try string(try field(value, "status"));
            const state = std.meta.stringToEnum(std.meta.FieldEnum(@FieldType(Status, "value")), name) orelse
                return error.InvalidStatus;
            return .{ .document = response, .value = switch (state) {
                .pending => .{ .pending = try unsigned(u64, try field(value, "parent_height")) },
                .rejected => .{ .rejected = try unsigned(u64, try field(value, "parent_height")) },
                .searching => .{ .searching = try unsigned(u64, try field(value, "before_height")) },
                .unknown => .unknown,
                .included => found: {
                    const receipt = try field(value, "receipt");
                    const returned_id = try transactionId(receipt);
                    if (!std.mem.eql(u8, &returned_id.bytes, &id.bytes)) return error.TransactionIdMismatch;
                    break :found .{ .included = .{
                        .height = try unsigned(u64, try field(value, "height")),
                        .index = try unsigned(usize, try field(value, "index")),
                        .decision = .{ .bytes = try hexField(48, value, "value") },
                        .receipt = receipt,
                    } };
                },
            } };
        }

        pub fn waitForTransaction(self: *Self, io: std.Io, id: Net.TransactionId, options: Wait) !Status {
            var before: ?u64 = null;
            for (0..options.max_polls) |i| {
                var status = try self.getTransactionStatus(id, before);
                if (status.value == .included) return status;
                defer status.deinit();
                switch (status.value) {
                    .rejected => return error.TransactionRejected,
                    .searching => |height| {
                        if (before) |previous| if (height >= previous) return error.InvalidContinuation;
                        before = height;
                        continue;
                    },
                    else => before = null,
                }
                if (i + 1 < options.max_polls) try std.Io.sleep(io, options.poll_interval, .awake);
            }
            return error.TransactionWaitTimeout;
        }

        pub fn getReceipt(self: *Self, height: u64, index: usize) !?Receipt {
            var response = try self.call("perseverance_getReceipt", .{ .height = height, .index = index });
            errdefer response.deinit();
            const result = response.outcome.result;
            if (result == .null) {
                response.deinit();
                return null;
            }
            return .{ .document = response, .id = try transactionId(result), .value = result };
        }

        /// Fetch an unverified PSTC witness. The caller must authenticate the checkpoint
        /// and independently verify the witness before treating any state as authenticated.
        pub fn getStorageProof(self: *Self, head: Head, address: Net.ContractAddress, slots: []const Net.StorageSlot) ![]u8 {
            if (slots.len == 0 or slots.len > 64) return error.InvalidProofKeyCount;
            _ = try Net.ContractAddress.fromBytes(address.bytes);
            var keys: [64][64]u8 = undefined;
            for (slots, keys[0..slots.len]) |slot, *key| {
                _ = try Net.StorageSlot.fromBytes(slot.bytes);
                key.* = std.fmt.bytesToHex(slot.bytes, .lower);
            }
            var response = try self.call("perseverance_getStateProof", .{
                .height = head.height,
                .value = std.fmt.bytesToHex(head.decision.bytes, .lower),
                .query = .{ .storage = std.fmt.bytesToHex(address.bytes, .lower) },
                .keys = keys[0..slots.len],
            });
            defer response.deinit();
            return self.decodeHex(response.outcome.result, untrusted_proof_limit);
        }

        /// Authenticate a storage witness under an independently obtained checkpoint root.
        pub fn getVerifiedStorage(self: *Self, head: Head, checkpoint: Proof.Checkpoint, address: Net.ContractAddress, keys: []const Net.StorageSlot) !Proof.Storage {
            try checkCheckpoint(head, checkpoint);
            const bytes = try self.getStorageProof(head, address, keys);
            defer self.allocator.free(bytes);
            return Proof.storage(self.allocator, bytes, checkpoint, address, keys, .{});
        }

        /// Recover the account nonce from the verified owner leaf.
        pub fn getNonce(self: *Self, head: Head, checkpoint: Proof.Checkpoint, account: Net.Address) !@import("primitives").Felt {
            const values = try self.getVerifiedStorage(head, checkpoint, Net.contractAddress(account), &.{.zero});
            defer values.deinit(self.allocator);
            return if (values.owner) |owner| owner.nonce else error.AccountNotFound;
        }

        pub const BlockPart = enum { package, payload };
        pub const ReplayPart = enum { block, @"parent-reads", @"audit-input", @"forest-witness", @"declaration-forest-v1" };

        /// Returns the exact class source and checks it against the caller's full class ID.
        pub fn getClass(self: *Self, head: Head, source: Net.SourceId, max_bytes: usize) ![]u8 {
            const owned = try self.archive("perseverance_getClassData", head, .{
                .key = std.fmt.bytesToHex(source.bytes, .lower),
                .kind = "source",
            }, max_bytes);
            errdefer self.allocator.free(owned);
            if (!std.mem.eql(u8, &Net.sourceId(owned).bytes, &source.bytes))
                return error.ArtifactIdMismatch;
            return owned;
        }

        /// Bind the retrieved executable to an independently obtained full compiled ID.
        pub fn getCompiledClass(self: *Self, head: Head, source: Net.SourceId, compiled: Net.CompiledId, max_bytes: usize) ![]u8 {
            const owned = try self.archive("perseverance_getClassData", head, .{
                .key = std.fmt.bytesToHex(source.bytes, .lower),
                .kind = "executable",
            }, max_bytes);
            errdefer self.allocator.free(owned);
            if (!std.mem.eql(u8, &Net.compiledId(owned).bytes, &compiled.bytes))
                return error.ArtifactIdMismatch;
            return owned;
        }

        /// Authenticate the exact Sierra and CASM bytes for a native source ID.
        pub fn getVerifiedClass(self: *Self, head: Head, checkpoint: Proof.Checkpoint, source: Net.SourceId, max_bytes: usize) !ClassArtifacts {
            try checkCheckpoint(head, checkpoint);
            const witness = try self.getClassProof(head, &.{source});
            defer self.allocator.free(witness);
            const leaf = try Proof.class(self.allocator, witness, checkpoint, source, .{}) orelse return error.ClassNotFound;
            const sierra = try self.getClass(head, source, max_bytes);
            errdefer self.allocator.free(sierra);
            const casm = try self.archive("perseverance_getClassData", head, .{
                .key = std.fmt.bytesToHex(source.bytes, .lower),
                .kind = "executable",
            }, max_bytes);
            errdefer self.allocator.free(casm);
            const compiled = try leaf.verifyArtifacts(sierra, casm);
            return .{ .source_id = source, .compiled_id = compiled, .sierra = sierra, .casm = casm };
        }

        /// Resolve the class from the authenticated owner and read its verified artifacts.
        pub fn getClassAt(self: *Self, head: Head, checkpoint: Proof.Checkpoint, address: Net.ContractAddress, max_bytes: usize) !ClassArtifacts {
            const storage = try self.getVerifiedStorage(head, checkpoint, address, &.{.zero});
            defer storage.deinit(self.allocator);
            const owner = storage.owner orelse return error.ContractNotFound;
            return self.getVerifiedClass(head, checkpoint, owner.class_id, max_bytes);
        }

        fn checkCheckpoint(head: Head, checkpoint: Proof.Checkpoint) !void {
            if (head.height != checkpoint.height or !std.mem.eql(u8, &head.root.bytes, &checkpoint.root))
                return error.WitnessBinding;
            if (checkpoint.decision) |decision| {
                if (!std.mem.eql(u8, &head.decision.bytes, &decision)) return error.WitnessBinding;
            }
        }

        pub fn getBlockData(self: *Self, head: Head, part: BlockPart, max_bytes: usize) ![]u8 {
            return self.archive("perseverance_getBlockData", head, .{ .part = @tagName(part) }, max_bytes);
        }

        pub fn getReplayData(self: *Self, head: Head, part: ReplayPart, max_bytes: usize) ![]u8 {
            return self.archive("perseverance_getReplayData", head, .{ .part = @tagName(part) }, max_bytes);
        }

        /// Fetch the certificate for offline quorum verification under the pinned authority.
        pub fn getCertificate(self: *Self, head: Head) ![]u8 {
            const authority = self.authority_pin orelse return error.MissingAuthorityPin;
            var response = try self.call("perseverance_getCertificate", .{
                .height = head.height,
                .value = std.fmt.bytesToHex(head.decision.bytes, .lower),
                .authority = std.fmt.bytesToHex(authority, .lower),
            });
            defer response.deinit();
            return self.decodeHex(response.outcome.result, 1024 * 1024);
        }

        /// Fetch and verify a decided head against the pinned native and consensus genesis frames.
        pub fn getCertifiedHead(self: *Self, genesis: state_proof.GenesisFrames) !CertifiedHead {
            const authority = self.authority_pin orelse return error.MissingAuthorityPin;
            const head = try self.getHead();
            if (head.height == 0) return error.GenesisHasNoCertificate;
            const package = try self.getBlockData(head, .package, state_proof.max_certified_package_bytes);
            defer self.allocator.free(package);
            const certificate = try self.getCertificate(head);
            defer self.allocator.free(certificate);
            const verified = try Proof.verifyCertificate(authority, genesis, package, certificate);
            try checkCheckpoint(head, verified.checkpoint);
            return .{ .head = head, .checkpoint = verified.checkpoint };
        }

        pub fn getClassProof(self: *Self, head: Head, classes: []const Net.SourceId) ![]u8 {
            if (classes.len == 0 or classes.len > 64) return error.InvalidProofKeyCount;
            var keys: [64][64]u8 = undefined;
            for (classes, keys[0..classes.len]) |source, *key| key.* = std.fmt.bytesToHex(source.bytes, .lower);
            var response = try self.call("perseverance_getStateProof", .{
                .height = head.height,
                .value = std.fmt.bytesToHex(head.decision.bytes, .lower),
                .query = "classes",
                .keys = keys[0..classes.len],
            });
            defer response.deinit();
            return self.decodeHex(response.outcome.result, untrusted_proof_limit);
        }

        const ArchiveParams = struct {
            height: u64 = 0,
            value: [96]u8 = undefined,
            offset: usize = 0,
            length: usize = 64 * 1024,
            part: ?[]const u8 = null,
            key: ?[64]u8 = null,
            kind: ?[]const u8 = null,
        };

        fn archive(self: *Self, method: []const u8, head: Head, base: ArchiveParams, max_bytes: usize) ![]u8 {
            if (max_bytes == 0) return error.ArchiveLimitExceeded;
            var params = base;
            params.height = head.height;
            params.value = std.fmt.bytesToHex(head.decision.bytes, .lower);
            var output: std.ArrayList(u8) = .empty;
            defer output.deinit(self.allocator);
            var total: ?usize = null;
            while (true) {
                const offset = output.items.len;
                params.offset = offset;
                var response = try self.call(method, params);
                defer response.deinit();
                const value = response.outcome.result;
                const page_total = try unsigned(usize, try field(value, "total"));
                if (page_total > max_bytes) return error.ArchiveLimitExceeded;
                if (total) |previous| if (previous != page_total) return error.InvalidArchivePage;
                if (page_total < offset or offset != try unsigned(usize, try field(value, "offset")))
                    return error.InvalidArchivePage;
                total = page_total;
                const encoded = try string(try field(value, "bytes"));
                const expected = @min(params.length, page_total - offset);
                if (encoded.len != expected * 2) return error.InvalidArchivePage;
                const append = try output.addManyAsSlice(self.allocator, expected);
                _ = std.fmt.hexToBytes(append, encoded) catch return error.InvalidArchivePage;
                if (output.items.len == page_total) return output.toOwnedSlice(self.allocator);
            }
        }

        fn decodeHex(self: *Self, value: std.json.Value, max_bytes: usize) ![]u8 {
            const encoded = try string(value);
            if (encoded.len == 0 or encoded.len % 2 != 0 or encoded.len / 2 > max_bytes)
                return error.InvalidBinaryResponse;
            const bytes = try self.allocator.alloc(u8, encoded.len / 2);
            errdefer self.allocator.free(bytes);
            _ = std.fmt.hexToBytes(bytes, encoded) catch return error.InvalidBinaryResponse;
            return bytes;
        }

        fn call(self: *Self, method: []const u8, params: anytype) !Document {
            if (self.last_rpc_error) |*last| last.deinit();
            self.last_rpc_error = null;
            const response = try rpc.call(std.json.Value, self.transport, self.allocator, method, params);
            if (response.outcome == .remote_error) {
                self.last_rpc_error = response;
                return error.RemoteRpcError;
            }
            return response;
        }

        fn transactionId(value: std.json.Value) !Net.TransactionId {
            return .{ .bytes = try hexField(32, value, "transaction_id") };
        }
    };
}

fn field(value: std.json.Value, name: []const u8) error{InvalidWalletResponse}!std.json.Value {
    if (value != .object) return error.InvalidWalletResponse;
    return value.object.get(name) orelse error.InvalidWalletResponse;
}

fn string(value: std.json.Value) error{InvalidWalletResponse}![]const u8 {
    return if (value == .string) value.string else error.InvalidWalletResponse;
}

fn unsigned(comptime T: type, value: std.json.Value) error{InvalidWalletResponse}!T {
    if (value == .integer) return std.math.cast(T, value.integer) orelse error.InvalidWalletResponse;
    if (value != .number_string) return error.InvalidWalletResponse;
    return std.fmt.parseInt(T, value.number_string, 10) catch error.InvalidWalletResponse;
}

fn hexField(comptime len: usize, value: std.json.Value, name: []const u8) ![len]u8 {
    const hex = try string(try field(value, name));
    if (hex.len != len * 2) return error.InvalidWalletResponse;
    var out: [len]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidWalletResponse;
    return out;
}

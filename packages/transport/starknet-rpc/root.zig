//! Version-checked Starknet JSON-RPC provider.
const std = @import("std");
const rpc = @import("jsonrpc");
pub const profiles = @import("profiles");
const wire = @import("wire.zig");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Version = profiles.StarknetRpcVersion;

pub const Http = rpc.Http;
pub const Transport = rpc.Transport;
pub const Felt = wire.Felt;
pub const SimulationFlag = enum { SKIP_VALIDATE, SKIP_FEE_CHARGE };

/// Response data and all of its nested slices stay valid until deinit.
pub fn Owned(comptime T: type) type {
    return struct {
        value: T,
        reply: rpc.Reply(T),

        pub fn deinit(self: *@This()) void {
            self.reply.deinit();
            self.* = undefined;
        }
    };
}

pub fn Client(comptime profile: profiles.Starknet) type {
    const Id = @import("starknet-identifiers").Network(profile);
    return Provider(profile, Id);
}

fn Provider(comptime profile: profiles.Starknet, comptime Id: type) type {
    const Types = wire.Types(profile, Id);
    return struct {
        const Self = @This();

        pub const network = profile;
        pub const Identifiers = Id;
        pub const Transaction = @import("starknet-transactions").Wire(profile);
        pub const ResourceBound = @import("starknet-transactions").ResourceBound;
        pub const ResourceBounds = @import("starknet-transactions").ResourceBounds;
        pub const Sierra = @import("starknet-identifiers").Sierra;
        pub const ParsedSierra = @import("starknet-identifiers").ParsedSierra;
        pub const ParsedCasm = @import("starknet-identifiers").ParsedCasm;
        pub const Address = Id.Address;
        pub const BlockId = Types.BlockId;
        pub const Block = Types.Block;
        pub const BlockTip = Types.BlockTip;
        pub const Call = Types.Call;
        pub const CallResult = Types.CallResult;
        pub const Receipt = Types.Receipt;
        pub const Event = Types.Event;
        pub const EventFilter = Types.EventFilter;
        pub const EventPage = Types.EventPage;
        pub const ContractClass = Types.ContractClass;
        pub const FeeEstimate = wire.FeeEstimate;
        pub const Simulation = wire.Simulation;
        pub const TransactionStatus = Types.TransactionStatus;
        pub const Wait = struct {
            max_polls: usize = 60,
            poll_interval: std.Io.Duration = .fromSeconds(1),
            finality: enum { l2, l1 } = .l2,
        };

        pub const TransactionKind = enum { INVOKE, DECLARE, DEPLOY_ACCOUNT };

        /// Borrow a canonical V3 RPC transaction produced by an external signer.
        pub const Broadcast = struct {
            pub const network_profile = profile;
            value: Value,
            /// An independently computed hash to check against the write response.
            expected_hash: ?Id.TransactionHash = null,

            /// The broadcast borrows the signed envelope and checks the expected hash on submission.
            pub fn fromSigned(signed: *const Transaction.Signed) Broadcast {
                return .{ .value = signed.value, .expected_hash = signed.hash_value };
            }

            fn check(self: Broadcast, expected_kind: ?TransactionKind, allow_query: bool) !void {
                if (self.value != .object) return error.InvalidBroadcastTransaction;
                const raw_kind = self.value.object.get("type") orelse return error.InvalidBroadcastTransaction;
                if (raw_kind != .string) return error.InvalidBroadcastTransaction;
                const kind = std.meta.stringToEnum(TransactionKind, raw_kind.string) orelse return error.InvalidBroadcastTransaction;
                if (expected_kind) |expected| if (expected != kind) return error.TransactionKindMismatch;
                const raw_version = self.value.object.get("version") orelse return error.InvalidBroadcastTransaction;
                const version = try wire.parseFelt(Felt, raw_version);
                if (version.value != 3) {
                    if (version.value != (1 << 128) + 3) return error.UnsupportedTransactionVersion;
                    if (!allow_query) return error.QueryTransactionCannotBeSubmitted;
                }
            }
        };

        pub const InvokeSubmission = struct { transaction_hash: Id.TransactionHash };
        pub const DeclareSubmission = struct { transaction_hash: Id.TransactionHash, class_hash: Id.ClassHash };
        pub const DeployAccountSubmission = struct { transaction_hash: Id.TransactionHash, contract_address: Id.Address };
        pub const Submission = union(Transaction.Kind) {
            invoke: InvokeSubmission,
            declare: DeclareSubmission,
            deploy_account: DeployAccountSubmission,
        };

        allocator: Allocator,
        transport: rpc.Transport,
        rpc_version: Version,
        remote: ?struct { arena: std.heap.ArenaAllocator, error_value: rpc.RemoteError } = null,

        pub fn open(allocator: Allocator, transport: rpc.Transport) !Self {
            try profile.validate();
            var self: Self = .{ .allocator = allocator, .transport = transport, .rpc_version = undefined };
            errdefer self.deinit();
            self.rpc_version = try self.checkEndpoint();
            return self;
        }

        pub fn deinit(self: *Self) void {
            self.clearRemote();
            self.* = undefined;
        }

        pub fn chainId(self: *Self) !Felt {
            var result = try self.read(wire.Hex(Felt), "starknet_chainId", .{});
            defer result.deinit();
            return result.value.value;
        }

        pub fn specVersion(self: *Self) !Version {
            var result = try self.read([]const u8, "starknet_specVersion", .{});
            defer result.deinit();
            return Version.parse(result.value);
        }

        pub fn blockNumber(self: *Self) !u64 {
            var result = try self.read(u64, "starknet_blockNumber", .{});
            defer result.deinit();
            return result.value;
        }

        pub fn blockHashAndNumber(self: *Self) !BlockTip {
            var result = try self.read(BlockTip, "starknet_blockHashAndNumber", .{});
            defer result.deinit();
            return result.value;
        }

        pub fn getBlock(self: *Self, block: BlockId) !Owned(Block) {
            var result = try self.read(Block, "starknet_getBlockWithTxHashes", .{ .block_id = try block.encode(self.rpc_version) });
            errdefer result.deinit();
            switch (block) {
                .number => |expected| if (result.value.block_number != expected) return error.BlockMismatch,
                .hash => |expected| {
                    const hash = result.value.block_hash orelse return error.BlockMismatch;
                    if (hash.felt().value != expected.felt().value) return error.BlockMismatch;
                },
                else => {},
            }
            return result;
        }

        pub fn getNonce(self: *Self, block: BlockId, address: Address) !Id.Nonce {
            var result = try self.read(wire.Hex(Id.Nonce), "starknet_getNonce", .{
                .block_id = try block.encode(self.rpc_version),
                .contract_address = try wire.checkedHex(Address, address),
            });
            defer result.deinit();
            return result.value.value;
        }

        pub fn getStorageAt(self: *Self, block: BlockId, address: Address, key: Id.StorageKey) !Felt {
            var result = try self.read(wire.Hex(Felt), "starknet_getStorageAt", .{
                .contract_address = try wire.checkedHex(Address, address),
                .key = try wire.checkedHex(Id.StorageKey, key),
                .block_id = try block.encode(self.rpc_version),
            });
            defer result.deinit();
            return result.value.value;
        }

        pub fn getClassHashAt(self: *Self, block: BlockId, address: Address) !Id.ClassHash {
            var result = try self.read(wire.Hex(Id.ClassHash), "starknet_getClassHashAt", .{
                .block_id = try block.encode(self.rpc_version),
                .contract_address = try wire.checkedHex(Address, address),
            });
            defer result.deinit();
            return result.value.value;
        }

        pub fn getClass(self: *Self, block: BlockId, hash: Id.ClassHash) !Owned(ContractClass) {
            return self.read(ContractClass, "starknet_getClass", .{
                .block_id = try block.encode(self.rpc_version),
                .class_hash = try wire.checkedHex(Id.ClassHash, hash),
            });
        }

        pub fn getClassAt(self: *Self, block: BlockId, address: Address) !Owned(ContractClass) {
            return self.read(ContractClass, "starknet_getClassAt", .{
                .block_id = try block.encode(self.rpc_version),
                .contract_address = try wire.checkedHex(Address, address),
            });
        }

        pub fn call(self: *Self, block: BlockId, request: Call) !Owned(CallResult) {
            const calldata = try wire.felts(self.allocator, request.calldata);
            defer self.allocator.free(calldata);
            return self.read(CallResult, "starknet_call", .{
                .request = .{
                    .contract_address = try wire.checkedHex(Address, request.to),
                    .entry_point_selector = try wire.checkedHex(Felt, request.selector),
                    .calldata = calldata,
                },
                .block_id = try block.encode(self.rpc_version),
            });
        }

        pub fn getEvents(self: *Self, filter: EventFilter) !Owned(EventPage) {
            if (filter.chunk_size == 0) return error.InvalidChunkSize;
            var temp = std.heap.ArenaAllocator.init(self.allocator);
            defer temp.deinit();
            const keys = try temp.allocator().alloc([]const wire.Hex(Felt), filter.keys.len);
            for (filter.keys, keys) |position, *dest| dest.* = try wire.felts(temp.allocator(), position);
            return self.read(EventPage, "starknet_getEvents", .{ .filter = .{
                .from_block = if (filter.from_block) |block| try block.encode(self.rpc_version) else null,
                .to_block = if (filter.to_block) |block| try block.encode(self.rpc_version) else null,
                .address = if (filter.address) |addr| try wire.checkedHex(Address, addr) else null,
                .keys = keys,
                .chunk_size = filter.chunk_size,
                .continuation_token = filter.continuation_token,
            } });
        }

        pub fn getTransactionStatus(self: *Self, hash: Id.TransactionHash) !Owned(TransactionStatus) {
            return self.read(TransactionStatus, "starknet_getTransactionStatus", .{
                .transaction_hash = try wire.checkedHex(Id.TransactionHash, hash),
            });
        }

        pub fn getReceipt(self: *Self, hash: Id.TransactionHash) !Owned(Receipt) {
            var result = try self.read(Receipt, "starknet_getTransactionReceipt", .{
                .transaction_hash = try wire.checkedHex(Id.TransactionHash, hash),
            });
            errdefer result.deinit();
            try checkResultHash(result.value.transaction_hash, hash);
            return result;
        }

        pub fn waitForTransaction(self: *Self, io: std.Io, hash: Id.TransactionHash, options: Wait) !Owned(Receipt) {
            for (0..options.max_polls) |i| {
                if (try self.readyReceipt(hash, options)) |receipt| return receipt;
                if (i + 1 < options.max_polls) try std.Io.sleep(io, options.poll_interval, .awake);
            }
            return error.TransactionWaitTimeout;
        }

        fn readyReceipt(self: *Self, hash: Id.TransactionHash, options: Wait) !?Owned(Receipt) {
            var status = self.getTransactionStatus(hash) catch |err| {
                if (err == error.RemoteRpcError and self.hasRemoteCode(29)) return null;
                return err;
            };
            defer status.deinit();
            switch (status.value.finality_status) {
                .REJECTED => return error.TransactionRejected,
                .ACCEPTED_ON_L1 => {},
                .ACCEPTED_ON_L2 => if (options.finality == .l1) return null,
                else => return null,
            }
            var receipt = self.getReceipt(hash) catch |err| {
                if (err == error.RemoteRpcError and self.hasRemoteCode(29)) return null;
                return err;
            };
            const finality = receipt.value.finality_status;
            if (finality == .ACCEPTED_ON_L1 or (finality == .ACCEPTED_ON_L2 and options.finality == .l2))
                return receipt;
            receipt.deinit();
            return null;
        }

        pub fn submitSigned(self: *Self, signed: *const Transaction.Signed) !Submission {
            const broadcast = Broadcast.fromSigned(signed);
            return switch (signed.kind) {
                .invoke => .{ .invoke = try self.addInvokeTransaction(broadcast) },
                .declare => .{ .declare = try self.addDeclareTransaction(broadcast) },
                .deploy_account => .{ .deploy_account = try self.addDeployAccountTransaction(broadcast) },
            };
        }

        pub fn addInvokeTransaction(self: *Self, transaction: Broadcast) !InvokeSubmission {
            try self.beforeWrite(transaction, .INVOKE);
            var result = try self.read(Types.InvokeSubmission, "starknet_addInvokeTransaction", .{ .invoke_transaction = transaction.value });
            defer result.deinit();
            try checkResultHash(result.value.transaction_hash.value, transaction.expected_hash);
            return .{ .transaction_hash = result.value.transaction_hash.value };
        }

        pub fn addDeclareTransaction(self: *Self, transaction: Broadcast) !DeclareSubmission {
            try self.beforeWrite(transaction, .DECLARE);
            var result = try self.read(Types.DeclareSubmission, "starknet_addDeclareTransaction", .{ .declare_transaction = transaction.value });
            defer result.deinit();
            try checkResultHash(result.value.transaction_hash.value, transaction.expected_hash);
            return .{ .transaction_hash = result.value.transaction_hash.value, .class_hash = result.value.class_hash.value };
        }

        pub fn addDeployAccountTransaction(self: *Self, transaction: Broadcast) !DeployAccountSubmission {
            try self.beforeWrite(transaction, .DEPLOY_ACCOUNT);
            var result = try self.read(Types.DeployAccountSubmission, "starknet_addDeployAccountTransaction", .{ .deploy_account_transaction = transaction.value });
            defer result.deinit();
            try checkResultHash(result.value.transaction_hash.value, transaction.expected_hash);
            return .{ .transaction_hash = result.value.transaction_hash.value, .contract_address = result.value.contract_address.value };
        }

        pub fn estimateFee(self: *Self, block: BlockId, transactions: []const Broadcast, flags: []const SimulationFlag) !Owned([]const FeeEstimate) {
            for (flags) |flag| if (flag == .SKIP_FEE_CHARGE) return error.InvalidEstimateFlag;
            const request = try self.broadcastList(transactions);
            defer self.allocator.free(request);
            var estimates = try self.read([]const FeeEstimate, "starknet_estimateFee", .{
                .request = request,
                .block_id = try block.encode(self.rpc_version),
                .simulation_flags = flags,
            });
            errdefer estimates.deinit();
            if (estimates.value.len != transactions.len) return error.InvalidStarknetResponse;
            return estimates;
        }

        pub fn simulateTransactions(self: *Self, block: BlockId, transactions: []const Broadcast, flags: []const SimulationFlag) !Owned([]const Simulation) {
            const request = try self.broadcastList(transactions);
            defer self.allocator.free(request);
            var traces = try self.read([]const Simulation, "starknet_simulateTransactions", .{
                .transactions = request,
                .block_id = try block.encode(self.rpc_version),
                .simulation_flags = flags,
            });
            errdefer traces.deinit();
            if (traces.value.len != transactions.len) return error.InvalidStarknetResponse;
            return traces;
        }

        /// Remote JSON-RPC failure from the most recent request, valid until the next request or deinit.
        pub fn lastRpcError(self: *const Self) ?rpc.RemoteError {
            return if (self.remote) |remote| remote.error_value else null;
        }

        fn checkEndpoint(self: *Self) !Version {
            const id = try self.chainId();
            if (id.value != profile.chain_id) return error.ChainIdMismatch;
            const version = try self.specVersion();
            if (!profile.rpc_versions.allows(version)) return error.UnsupportedRpcVersion;
            return version;
        }

        /// Revalidate endpoint identity before authorizing a request with a signer.
        pub fn verifyEndpoint(self: *Self) !void {
            const version = try self.checkEndpoint();
            if (!std.meta.eql(version, self.rpc_version)) return error.RpcVersionChanged;
        }

        fn beforeWrite(self: *Self, transaction: Broadcast, kind: TransactionKind) !void {
            try transaction.check(kind, false);
            try self.verifyEndpoint();
        }

        fn broadcastList(self: *Self, transactions: []const Broadcast) ![]const Value {
            if (transactions.len == 0) return error.EmptyTransactionList;
            const request = try self.allocator.alloc(Value, transactions.len);
            errdefer self.allocator.free(request);
            for (transactions, request) |transaction, *value| {
                try transaction.check(null, true);
                value.* = transaction.value;
            }
            return request;
        }

        fn checkResultHash(actual: Id.TransactionHash, expected: ?Id.TransactionHash) !void {
            if (expected) |hash| if (actual.felt().value != hash.felt().value) return error.TransactionHashMismatch;
        }

        fn hasRemoteCode(self: *Self, code: i64) bool {
            const remote = self.lastRpcError() orelse return false;
            return remote.code == code;
        }

        fn clearRemote(self: *Self) void {
            if (self.remote) |*remote| remote.arena.deinit();
            self.remote = null;
        }

        fn read(self: *Self, comptime T: type, method: []const u8, params: anytype) !Owned(T) {
            self.clearRemote();
            const reply = try rpc.call(T, self.transport, self.allocator, method, params);
            return switch (reply.outcome) {
                .result => |value| .{ .value = value, .reply = reply },
                .remote_error => |remote| rejected: {
                    self.remote = .{ .arena = reply.arena, .error_value = remote };
                    break :rejected error.RemoteRpcError;
                },
            };
        }
    };
}

const testing = std.testing;
const Mock = struct {
    const Step = struct {
        method: []const u8,
        params: []const u8 = "[]",
        result: []const u8,
        remote_error: bool = false,
    };

    steps: []const Step,
    count: usize = 0,

    fn transport(self: *Mock) Transport {
        return .{ .context = self, .postFn = post };
    }

    fn post(ctx: *anyopaque, allocator: Allocator, body: []const u8) ![]const u8 {
        const self: *Mock = @ptrCast(@alignCast(ctx));
        if (self.count >= self.steps.len) return error.UnexpectedMockRequest;
        const step = self.steps[self.count];
        self.count += 1;
        const expected = try std.fmt.allocPrint(allocator, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ step.method, step.params });
        try testing.expectEqualStrings(expected, body);
        return std.fmt.allocPrint(allocator, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"{s}\":{s}}}", .{
            if (step.remote_error) "error" else "result",
            step.result,
        });
    }
};
const sepolia: Mock.Step = .{ .method = "starknet_chainId", .result = "\"0x534e5f5345504f4c4941\"" };
const rpc_ten: Mock.Step = .{ .method = "starknet_specVersion", .result = "\"0.10.0\"" };

test "opening validates the explicit chain ID and RPC profile" {
    const ProviderClient = Client(profiles.starknet_devnet);
    var wrong_chain: Mock = .{ .steps = &.{.{ .method = "starknet_chainId", .result = "\"0x1\"" }} };
    try testing.expectError(error.ChainIdMismatch, ProviderClient.open(testing.allocator, wrong_chain.transport()));
    var unsupported: Mock = .{ .steps = &.{ sepolia, .{ .method = "starknet_specVersion", .result = "\"0.11.0\"" } } };
    try testing.expectError(error.UnsupportedRpcVersion, ProviderClient.open(testing.allocator, unsupported.transport()));
    var okay: Mock = .{ .steps = &.{ sepolia, rpc_ten } };
    var provider = try ProviderClient.open(testing.allocator, okay.transport());
    defer provider.deinit();
    try testing.expectEqual(@as(u8, 10), provider.rpc_version.minor);
    try testing.expectEqual(@as(usize, 2), okay.count);
}

test "typed RPC encodes historical and pending block references by release" {
    const ProviderClient = Client(profiles.starknet_devnet);
    var node: Mock = .{ .steps = &.{
        sepolia,
        rpc_ten,
        .{ .method = "starknet_blockNumber", .result = "42" },
        .{ .method = "starknet_blockHashAndNumber", .result = "{\"block_hash\":\"0x2a\",\"block_number\":42}" },
        .{ .method = "starknet_getBlockWithTxHashes", .params = "{\"block_id\":{\"block_hash\":\"0x2a\"}}", .result = "{\"block_hash\":\"0x2a\",\"block_number\":42,\"parent_hash\":\"0x1\",\"new_root\":\"0x2\",\"sequencer_address\":\"0x3\",\"starknet_version\":\"0.14.0\",\"timestamp\":1,\"transactions\":[\"0x11\"]}" },
        .{ .method = "starknet_getNonce", .params = "{\"block_id\":\"pre_confirmed\",\"contract_address\":\"0x12\"}", .result = "\"0x3\"" },
        .{ .method = "starknet_getStorageAt", .params = "{\"contract_address\":\"0x12\",\"key\":\"0x9\",\"block_id\":{\"block_number\":14}}", .result = "\"0x33\"" },
        .{ .method = "starknet_call", .params = "{\"request\":{\"contract_address\":\"0x12\",\"entry_point_selector\":\"0x14\",\"calldata\":[\"0x1\",\"0x20\"]},\"block_id\":\"latest\"}", .result = "[\"0x7\",\"0x0\"]" },
    } };
    var provider = try ProviderClient.open(testing.allocator, node.transport());
    defer provider.deinit();
    try testing.expectEqual(@as(u64, 42), try provider.blockNumber());
    const tip = try provider.blockHashAndNumber();
    var block = try provider.getBlock(.{ .hash = tip.block_hash });
    defer block.deinit();
    try testing.expectEqual(@as(u64, 42), block.value.block_number.?);
    try testing.expectEqual(@as(u252, 0x11), block.value.transaction_hashes[0].felt().value);
    const address = try ProviderClient.Address.fromFelt(Felt.fromSmall(0x12));
    const slot = try ProviderClient.Identifiers.StorageKey.fromFelt(Felt.fromSmall(9));
    try testing.expectEqual(@as(u252, 3), (try provider.getNonce(.pending, address)).felt().value);
    try testing.expectEqual(@as(u252, 0x33), (try provider.getStorageAt(.{ .number = 14 }, address, slot)).value);
    var result = try provider.call(.latest, .{ .to = address, .selector = Felt.fromSmall(0x14), .calldata = &.{ Felt.fromSmall(1), Felt.fromSmall(0x20) } });
    defer result.deinit();
    try testing.expectEqualSlices(Felt, &.{ Felt.fromSmall(7), Felt.zero }, result.value.values);
    try testing.expectEqual(node.steps.len, node.count);

    var older_node: Mock = .{ .steps = &.{
        sepolia,
        .{ .method = "starknet_specVersion", .result = "\"0.8.1\"" },
        .{ .method = "starknet_getNonce", .params = "{\"block_id\":\"pending\",\"contract_address\":\"0x12\"}", .result = "\"0x2\"" },
    } };
    var older = try ProviderClient.open(testing.allocator, older_node.transport());
    defer older.deinit();
    try testing.expectError(error.UnsupportedBlockTag, older.getNonce(.l1_accepted, address));
    try testing.expectEqual(@as(u252, 2), (try older.getNonce(.pending, address)).felt().value);
}

test "receipt polling checks transaction binding and preserves a revert and remote details" {
    const ProviderClient = Client(profiles.starknet_devnet);
    var node: Mock = .{ .steps = &.{
        sepolia,
        rpc_ten,
        .{ .method = "starknet_getTransactionStatus", .params = "{\"transaction_hash\":\"0x42\"}", .result = "{\"code\":29,\"message\":\"Transaction hash not found\"}", .remote_error = true },
        .{ .method = "starknet_getTransactionStatus", .params = "{\"transaction_hash\":\"0x42\"}", .result = "{\"finality_status\":\"ACCEPTED_ON_L2\",\"execution_status\":\"REVERTED\"}" },
        .{ .method = "starknet_getTransactionReceipt", .params = "{\"transaction_hash\":\"0x42\"}", .result = "{\"transaction_hash\":\"0x42\",\"block_number\":11,\"block_hash\":\"0x11\",\"execution_status\":\"REVERTED\",\"finality_status\":\"ACCEPTED_ON_L2\",\"actual_fee\":{\"amount\":\"0x123\",\"unit\":\"FRI\"},\"events\":[],\"revert_reason\":\"actual revert\"}" },
        .{ .method = "starknet_getTransactionReceipt", .params = "{\"transaction_hash\":\"0x42\"}", .result = "{\"transaction_hash\":\"0x43\",\"execution_status\":\"SUCCEEDED\",\"finality_status\":\"ACCEPTED_ON_L2\",\"actual_fee\":{\"amount\":\"0x123\",\"unit\":\"FRI\"},\"events\":[]}" },
        .{ .method = "starknet_blockNumber", .result = "{\"code\":-32603,\"message\":\"unavailable\",\"data\":{\"reason\":\"database offline\"}}", .remote_error = true },
    } };
    var provider = try ProviderClient.open(testing.allocator, node.transport());
    defer provider.deinit();
    const hash = try ProviderClient.Identifiers.TransactionHash.fromFelt(Felt.fromSmall(0x42));
    var result = try provider.waitForTransaction(testing.io, hash, .{ .max_polls = 2, .poll_interval = .fromNanoseconds(0) });
    defer result.deinit();
    try testing.expectEqualStrings("actual revert", result.value.revert_reason.?);
    try testing.expectError(error.TransactionHashMismatch, provider.getReceipt(hash));
    try testing.expectError(error.RemoteRpcError, provider.blockNumber());
    try testing.expectEqualStrings("database offline", provider.lastRpcError().?.data.?.object.get("reason").?.string);
}

test "V3 write envelopes guard the network and expected hash" {
    const ProviderClient = Client(profiles.starknet_devnet);
    var node: Mock = .{ .steps = &.{
        sepolia,
        rpc_ten,
        sepolia,
        rpc_ten,
        .{ .method = "starknet_addInvokeTransaction", .params = "{\"invoke_transaction\":{\"type\":\"INVOKE\",\"version\":\"0x3\"}}", .result = "{\"transaction_hash\":\"0x41\"}" },
        .{ .method = "starknet_chainId", .result = "\"0x1\"" },
    } };
    var provider = try ProviderClient.open(testing.allocator, node.transport());
    defer provider.deinit();
    var query = try std.json.parseFromSlice(Value, testing.allocator, "{\"type\":\"INVOKE\",\"version\":\"0x100000000000000000000000000000003\"}", .{});
    defer query.deinit();
    var invoke = try std.json.parseFromSlice(Value, testing.allocator, "{\"type\":\"INVOKE\",\"version\":\"0x3\"}", .{});
    defer invoke.deinit();
    const expected = try ProviderClient.Identifiers.TransactionHash.fromFelt(Felt.fromSmall(0x42));
    try testing.expectError(error.QueryTransactionCannotBeSubmitted, provider.addInvokeTransaction(.{ .value = query.value }));
    try testing.expectError(error.TransactionKindMismatch, provider.addDeclareTransaction(.{ .value = invoke.value }));
    try testing.expectError(error.TransactionKindMismatch, provider.addDeployAccountTransaction(.{ .value = invoke.value }));
    try testing.expectError(error.TransactionHashMismatch, provider.addInvokeTransaction(.{ .value = invoke.value, .expected_hash = expected }));
    try testing.expectError(error.ChainIdMismatch, provider.addInvokeTransaction(.{ .value = invoke.value }));
    try testing.expectEqual(node.steps.len, node.count);
}

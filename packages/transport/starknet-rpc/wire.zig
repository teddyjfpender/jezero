const std = @import("std");
const profiles = @import("profiles");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
pub const Felt = @import("primitives").Felt;

pub fn checkedHex(comptime T: type, value: T) !Hex(T) {
    if (T == Felt) {
        _ = try Felt.fromInt(value.value);
    } else {
        _ = try T.fromFelt(value.felt());
    }
    return .{ .value = value };
}

pub fn Hex(comptime T: type) type {
    return struct {
        value: T,

        pub fn jsonStringify(self: @This(), json: anytype) !void {
            const felt = if (T == Felt) self.value else self.value.felt();
            var buffer: [66]u8 = undefined;
            const encoded = std.fmt.bufPrint(&buffer, "0x{x}", .{felt.value}) catch unreachable;
            try json.write(encoded);
        }

        pub fn jsonParseFromValue(_: Allocator, source: Value, _: std.json.ParseOptions) !@This() {
            return .{ .value = try parseFelt(T, source) };
        }
    };
}

pub fn parseFelt(comptime T: type, source: Value) !T {
    if (source != .string) return error.UnexpectedToken;
    const felt = Felt.fromHex(source.string) catch return error.InvalidNumber;
    return if (T == Felt) felt else T.fromFelt(felt) catch return error.InvalidNumber;
}

pub fn felts(allocator: Allocator, source: []const Felt) ![]const Hex(Felt) {
    const result = try allocator.alloc(Hex(Felt), source.len);
    errdefer allocator.free(result);
    for (source, result) |item, *dest| dest.* = try checkedHex(Felt, item);
    return result;
}

pub fn Types(comptime profile: profiles.Starknet, comptime Id: type) type {
    return struct {
        pub const BlockId = union(enum) {
            latest,
            pending,
            l1_accepted,
            number: u64,
            hash: Id.BlockHash,

            pub fn encode(self: BlockId, version: profiles.StarknetRpcVersion) !BlockParam {
                return switch (self) {
                    .latest => .{ .tag = "latest" },
                    .pending => .{ .tag = if (version.minor < 9) "pending" else "pre_confirmed" },
                    .l1_accepted => if (version.minor < 9) error.UnsupportedBlockTag else .{ .tag = "l1_accepted" },
                    .number => |number| .{ .number = number },
                    .hash => |hash| .{ .hash = try checkedHex(Id.BlockHash, hash) },
                };
            }
        };

        pub const BlockParam = union(enum) {
            tag: []const u8,
            number: u64,
            hash: Hex(Id.BlockHash),

            pub fn jsonStringify(self: BlockParam, json: anytype) !void {
                switch (self) {
                    .tag => |tag| try json.write(tag),
                    .number => |number| try json.write(.{ .block_number = number }),
                    .hash => |hash| try json.write(.{ .block_hash = hash }),
                }
            }
        };

        pub const BlockTip = struct {
            pub const network = profile;
            block_hash: Id.BlockHash,
            block_number: u64,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !BlockTip {
                const Data = struct {
                    block_hash: Hex(Id.BlockHash),
                    block_number: u64,
                };
                const data = try std.json.parseFromValueLeaky(Data, allocator, source, options);
                return .{ .block_hash = data.block_hash.value, .block_number = data.block_number };
            }
        };

        pub const Block = struct {
            pub const network = profile;
            block_hash: ?Id.BlockHash,
            block_number: ?u64,
            parent_hash: ?Id.BlockHash,
            new_root: ?Felt,
            sequencer_address: Id.Address,
            starknet_version: []const u8,
            timestamp: u64,
            transaction_hashes: []const Id.TransactionHash,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !Block {
                const Data = struct {
                    block_hash: ?Hex(Id.BlockHash) = null,
                    block_number: ?u64 = null,
                    parent_hash: ?Hex(Id.BlockHash) = null,
                    new_root: ?Hex(Felt) = null,
                    sequencer_address: Hex(Id.Address),
                    starknet_version: []const u8,
                    timestamp: u64,
                    transactions: []const Hex(Id.TransactionHash),
                };
                const data = try std.json.parseFromValueLeaky(Data, allocator, source, options);
                if (data.block_hash != null and
                    (data.block_number == null or data.parent_hash == null or data.new_root == null))
                    return error.UnexpectedToken;
                const transactions = try allocator.alloc(Id.TransactionHash, data.transactions.len);
                for (data.transactions, transactions) |item, *dest| dest.* = item.value;
                return .{
                    .block_hash = if (data.block_hash) |value| value.value else null,
                    .block_number = data.block_number,
                    .parent_hash = if (data.parent_hash) |value| value.value else null,
                    .new_root = if (data.new_root) |value| value.value else null,
                    .sequencer_address = data.sequencer_address.value,
                    .starknet_version = data.starknet_version,
                    .timestamp = data.timestamp,
                    .transaction_hashes = transactions,
                };
            }
        };

        pub const Call = struct {
            to: Id.Address,
            selector: Felt,
            calldata: []const Felt = &.{},
        };

        pub const CallResult = struct {
            pub const network = profile;
            values: []const Felt,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, _: std.json.ParseOptions) !CallResult {
                return .{ .values = try parseFelts(allocator, source) };
            }
        };

        pub const Event = struct {
            pub const network = profile;
            from_address: Id.Address,
            keys: []const Felt,
            data: []const Felt,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !Event {
                const Data = struct { from_address: Hex(Id.Address), keys: Value, data: Value };
                const fields = try std.json.parseFromValueLeaky(Data, allocator, source, options);
                return .{
                    .from_address = fields.from_address.value,
                    .keys = try parseFelts(allocator, fields.keys),
                    .data = try parseFelts(allocator, fields.data),
                };
            }
        };

        pub const EventFilter = struct {
            from_block: ?BlockId = null,
            to_block: ?BlockId = null,
            address: ?Id.Address = null,
            /// One list for each matching key position. An empty inner list is a wildcard.
            keys: []const []const Felt = &.{},
            chunk_size: u64,
            continuation_token: ?[]const u8 = null,
        };

        pub const EmittedEvent = struct {
            pub const network = profile;
            event: Event,
            block_hash: ?Id.BlockHash,
            block_number: ?u64,
            transaction_hash: Id.TransactionHash,
            transaction_index: ?u64,
            event_index: ?u64,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !EmittedEvent {
                const Data = struct {
                    block_hash: ?Hex(Id.BlockHash) = null,
                    block_number: ?u64 = null,
                    transaction_hash: Hex(Id.TransactionHash),
                    transaction_index: ?u64 = null,
                    event_index: ?u64 = null,
                };
                const info = try std.json.parseFromValueLeaky(Data, allocator, source, options);
                return .{
                    .event = try Event.jsonParseFromValue(allocator, source, options),
                    .block_hash = if (info.block_hash) |hash| hash.value else null,
                    .block_number = info.block_number,
                    .transaction_hash = info.transaction_hash.value,
                    .transaction_index = info.transaction_index,
                    .event_index = info.event_index,
                };
            }
        };
        pub const EventPage = struct { events: []const EmittedEvent, continuation_token: ?[]const u8 = null };

        pub const FeeUnit = enum { WEI, FRI };
        pub const FeePayment = struct {
            amount: Felt,
            unit: FeeUnit,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !FeePayment {
                const Data = struct { amount: Hex(Felt), unit: FeeUnit };
                const fields = try std.json.parseFromValueLeaky(Data, allocator, source, options);
                return .{ .amount = fields.amount.value, .unit = fields.unit };
            }
        };
        pub const TransactionStatus = struct {
            finality_status: Finality,
            execution_status: ?Execution = null,
            failure_reason: ?[]const u8 = null,
        };
        pub const Receipt = struct {
            pub const network = profile;
            transaction_hash: Id.TransactionHash,
            block_hash: ?Id.BlockHash,
            block_number: ?u64,
            execution_status: Execution,
            finality_status: Finality,
            actual_fee: FeePayment,
            events: []const Event,
            revert_reason: ?[]const u8,
            /// Includes type-specific receipt fields, messages and execution resources.
            raw: Value,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !Receipt {
                const Data = struct {
                    transaction_hash: Hex(Id.TransactionHash),
                    block_hash: ?Hex(Id.BlockHash) = null,
                    block_number: ?u64 = null,
                    execution_status: Execution,
                    finality_status: Finality,
                    actual_fee: FeePayment,
                    events: []const Event,
                    revert_reason: ?[]const u8 = null,
                };
                const data = try std.json.parseFromValueLeaky(Data, allocator, source, options);
                if ((data.execution_status == .REVERTED) != (data.revert_reason != null))
                    return error.UnexpectedToken;
                return .{
                    .transaction_hash = data.transaction_hash.value,
                    .block_hash = if (data.block_hash) |hash| hash.value else null,
                    .block_number = data.block_number,
                    .execution_status = data.execution_status,
                    .finality_status = data.finality_status,
                    .actual_fee = data.actual_fee,
                    .events = data.events,
                    .revert_reason = data.revert_reason,
                    .raw = source,
                };
            }
        };

        pub const ContractClass = union(enum) {
            sierra: SierraClass,
            legacy: LegacyClass,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !ContractClass {
                if (source != .object) return error.UnexpectedToken;
                const has_sierra = source.object.contains("sierra_program");
                const has_legacy = source.object.contains("program");
                if (has_sierra == has_legacy) return error.UnexpectedToken;
                return if (has_sierra)
                    .{ .sierra = try std.json.parseFromValueLeaky(SierraClass, allocator, source, options) }
                else
                    .{ .legacy = try std.json.parseFromValueLeaky(LegacyClass, allocator, source, options) };
            }
        };

        pub const SierraClass = struct {
            pub const network = profile;
            sierra_program: []const Felt,
            contract_class_version: []const u8,
            entry_points_by_type: EntryPoints(SierraEntryPoint),
            abi: ?[]const u8,

            pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !SierraClass {
                const Data = struct {
                    sierra_program: Value,
                    contract_class_version: []const u8,
                    entry_points_by_type: EntryPoints(SierraEntryPoint),
                    abi: ?[]const u8 = null,
                };
                const data = try std.json.parseFromValueLeaky(Data, allocator, source, options);
                return .{
                    .sierra_program = try parseFelts(allocator, data.sierra_program),
                    .contract_class_version = data.contract_class_version,
                    .entry_points_by_type = data.entry_points_by_type,
                    .abi = data.abi,
                };
            }
        };

        pub const LegacyClass = struct {
            pub const network = profile;
            /// The node returns the compressed program as a base64 string.
            program: []const u8,
            entry_points_by_type: EntryPoints(LegacyEntryPoint),
            abi: ?[]const Value = null,
        };

        pub const InvokeSubmission = struct {
            transaction_hash: Hex(Id.TransactionHash),
        };
        pub const DeclareSubmission = struct {
            transaction_hash: Hex(Id.TransactionHash),
            class_hash: Hex(Id.ClassHash),
        };
        pub const DeployAccountSubmission = struct {
            transaction_hash: Hex(Id.TransactionHash),
            contract_address: Hex(Id.Address),
        };
    };
}

pub const Execution = enum { SUCCEEDED, REVERTED };
pub const Finality = enum { RECEIVED, CANDIDATE, PRE_CONFIRMED, ACCEPTED_ON_L2, ACCEPTED_ON_L1, REJECTED, NOT_RECEIVED };

pub fn EntryPoints(comptime T: type) type {
    return struct { CONSTRUCTOR: []const T, EXTERNAL: []const T, L1_HANDLER: []const T };
}

pub const SierraEntryPoint = struct { selector: Hex(Felt), function_idx: u64 };
/// RPC nodes serialize the Cairo 0 program offset as a u64 hex quantity.
pub const LegacyEntryPoint = struct { selector: Hex(Felt), offset: HexInteger(u64) };

pub fn HexInteger(comptime T: type) type {
    return struct {
        value: T,

        pub fn jsonParseFromValue(_: Allocator, source: Value, _: std.json.ParseOptions) !@This() {
            return .{ .value = try parseUInt(T, source) };
        }
    };
}

fn parseFelts(allocator: Allocator, source: Value) ![]const Felt {
    if (source != .array) return error.UnexpectedToken;
    const output = try allocator.alloc(Felt, source.array.items.len);
    for (source.array.items, output) |item, *dest| dest.* = try parseFelt(Felt, item);
    return output;
}

fn parseUInt(comptime T: type, source: Value) !T {
    if (source != .string or !std.mem.startsWith(u8, source.string, "0x") or
        source.string.len < 3 or source.string.len > 2 + @bitSizeOf(T) / 4) return error.UnexpectedToken;
    for (source.string[2..]) |digit| if (!std.ascii.isHex(digit)) return error.UnexpectedToken;
    return std.fmt.parseInt(T, source.string[2..], 16) catch error.InvalidNumber;
}

pub const FeeEstimate = struct {
    l1_gas_consumed: Felt,
    l1_gas_price: Felt,
    l1_data_gas_consumed: Felt,
    l1_data_gas_price: Felt,
    l2_gas_consumed: ?Felt,
    l2_gas_price: ?Felt,
    overall_fee: Felt,
    unit: enum { FRI, WEI },

    pub fn jsonParseFromValue(allocator: Allocator, source: Value, options: std.json.ParseOptions) !FeeEstimate {
        if (source != .object) return error.UnexpectedToken;
        const common = struct { overall_fee: Hex(Felt), unit: @FieldType(FeeEstimate, "unit") };
        const header = try std.json.parseFromValueLeaky(common, allocator, source, options);
        if (source.object.contains("gas_consumed")) {
            const Legacy = struct {
                gas_consumed: Hex(Felt),
                gas_price: Hex(Felt),
                data_gas_consumed: Hex(Felt),
                data_gas_price: Hex(Felt),
            };
            const data = try std.json.parseFromValueLeaky(Legacy, allocator, source, options);
            return .{
                .l1_gas_consumed = data.gas_consumed.value,
                .l1_gas_price = data.gas_price.value,
                .l1_data_gas_consumed = data.data_gas_consumed.value,
                .l1_data_gas_price = data.data_gas_price.value,
                .l2_gas_consumed = null,
                .l2_gas_price = null,
                .overall_fee = header.overall_fee.value,
                .unit = header.unit,
            };
        }
        const Current = struct {
            l1_gas_consumed: HexInteger(u64),
            l1_gas_price: HexInteger(u128),
            l1_data_gas_consumed: HexInteger(u64),
            l1_data_gas_price: HexInteger(u128),
            l2_gas_consumed: HexInteger(u64),
            l2_gas_price: HexInteger(u128),
        };
        const data = try std.json.parseFromValueLeaky(Current, allocator, source, options);
        return .{
            .l1_gas_consumed = Felt.fromSmall(data.l1_gas_consumed.value),
            .l1_gas_price = Felt.fromSmall(data.l1_gas_price.value),
            .l1_data_gas_consumed = Felt.fromSmall(data.l1_data_gas_consumed.value),
            .l1_data_gas_price = Felt.fromSmall(data.l1_data_gas_price.value),
            .l2_gas_consumed = Felt.fromSmall(data.l2_gas_consumed.value),
            .l2_gas_price = Felt.fromSmall(data.l2_gas_price.value),
            .overall_fee = header.overall_fee.value,
            .unit = header.unit,
        };
    }
};

pub const Simulation = struct { transaction_trace: Value, fee_estimation: FeeEstimate };

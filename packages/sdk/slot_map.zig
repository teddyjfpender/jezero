const std = @import("std");
const profiles = @import("profiles");
const Felt = @import("primitives").Felt;
const identifiers = @import("identifiers");
const starknet = @import("starknet-rpc");
const snKeccak = @import("keccak").snKeccak;
const hash = @import("starknet-hash");
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;

const storage_bound = (1 << 251) - 256;
const Path = struct {
    b: []const u8,
    n: ?[]const u8 = null,
    p: []const Step = &.{},
    o: u8 = 0,
};
const Step = struct {
    k: ?[]const u8 = null,
    t: ?enum { addr, class } = null,
    mem: ?[]const u8 = null,
    n: ?[]const u8 = null,
};
const Row = struct {
    c: []const u8,
    s: []const u8,
    b: ?[]const u8 = null,
    n: ?[]const u8 = null,
    p: []const Step = &.{},
    o: u8 = 0,
    ba: ?Path = null,
    chunk: ?u64 = null,
    i: ?u8 = null,
    r: []const u8,
    m: []const u8,
};

pub fn SlotMap(comptime source: profiles.Starknet, comptime target: profiles.Blakenet) type {
    const From = starknet.Client(source).Identifiers;
    const To = identifiers.Network(target);
    return struct {
        /// An entry in the caller's audited target layout. Word values and address/class
        /// translations are determined by that layout, independently of slot derivation.
        pub const Destination = struct {
            contract: To.ContractAddress,
            member: []const u8,
            keys: []const Felt = &.{},
            offset: u8 = 0,
        };

        pub const Pair = struct {
            source_contract: From.Address,
            source_slot: From.StorageKey,
            target_contract: To.ContractAddress,
            target_base: To.StorageSlot,
            target_offset: u8,

            pub fn targetCell(self: @This()) Felt {
                return Felt.fromInt(self.target_base.felt().value + @as(u256, self.target_offset)) catch unreachable;
            }
        };

        /// Authenticated out of band. The scan and the selected, decompressed slot-map rows
        /// are distinct artifacts, so each pin covers the exact bytes of its own input.
        pub const Erc20Pins = struct {
            block: u64,
            contract: From.Address,
            snapshot_sha256: [Sha256.digest_length]u8,
            rows_sha256: [Sha256.digest_length]u8,
        };

        pub const AddressTranslation = struct { old: From.Address, new: To.Address };

        pub const Erc20Member = enum {
            ERC20_name,
            ERC20_symbol,
            ERC20_total_supply,
            ERC20_balances,
            ERC20_allowances,

            fn translatedKeyCount(self: @This()) usize {
                return switch (self) {
                    .ERC20_balances => 1,
                    .ERC20_allowances => 2,
                    else => 0,
                };
            }

            fn isText(self: @This()) bool {
                return self == .ERC20_name or self == .ERC20_symbol;
            }
        };

        pub const MigratedCell = struct {
            slots: Pair,
            member: Erc20Member,
            source_value: Felt,
            value: Felt,
        };

        pub const Erc20Batch = struct {
            allocator: Allocator,
            pins: Erc20Pins,
            class_hash: From.ClassHash,
            rpc_log_sha256: [Sha256.digest_length]u8,
            source_cell_count: usize,
            total_supply: u256,
            cells: []const MigratedCell,

            pub fn deinit(self: *@This()) void {
                self.allocator.free(self.cells);
                self.* = undefined;
            }
        };

        /// Translate every named cell of a pinned `blake-migration/scan-input/v1` capture of
        /// an 18-decimal OZ ERC20 with felt252 name and symbol. Each row must come from the
        /// existing `slot-map/v2` JSONL grammar. The destination is the native OZ ERC20 layout.
        pub fn migrateErc20(allocator: Allocator, pins: Erc20Pins, snapshot: []const u8, rows: []const u8, contract: To.ContractAddress, address_map: []const AddressTranslation) !Erc20Batch {
            try matchDigest(snapshot, pins.snapshot_sha256);
            try matchDigest(rows, pins.rows_sha256);
            const target_identifier = try To.ContractAddress.fromBytes(contract.bytes);
            if (target_identifier.felt().value >= (1 << 250)) return error.InvalidNativeContract;
            const decoded = try std.json.parseFromSlice(ScanInput, allocator, snapshot, .{ .ignore_unknown_fields = true });
            defer decoded.deinit();
            const scan = decoded.value;
            try checkScan(scan, pins);
            const class_hash = try From.ClassHash.fromHex(scan.token.class_hash_at_B);
            var rpc_log_sha256: [Sha256.digest_length]u8 = undefined;
            if (scan.source.rpc_log_sha256.len != rpc_log_sha256.len * 2) return error.InvalidScanMetadata;
            _ = try std.fmt.hexToBytes(&rpc_log_sha256, scan.source.rpc_log_sha256);

            var batch = BatchBuilder.init(allocator);
            defer batch.deinit();
            try batch.loadTranslations(address_map, pins.contract, target_identifier);
            try batch.loadSource(scan.storage_at_B);
            const source_cell_count = batch.source_values.count();
            const jsonl = std.mem.trimEnd(u8, rows, "\n");
            var lines = std.mem.splitScalar(u8, jsonl, '\n');
            while (lines.next()) |line| {
                const parsed = try parseRow(allocator, line);
                defer parsed.deinit();
                try batch.addRow(pins.contract, target_identifier, parsed.value, scan.invariants);
            }
            if (batch.source_values.count() != 0) return error.UnmappedSourceCells;
            const supply = try batch.checkState(scan);
            return .{
                .allocator = allocator,
                .pins = pins,
                .class_hash = class_hash,
                .rpc_log_sha256 = rpc_log_sha256,
                .source_cell_count = source_cell_count,
                .total_supply = supply,
                .cells = try batch.cells.toOwnedSlice(allocator),
            };
        }

        /// Checks a named slot-map/v2 JSONL row, then derives the caller's target cell.
        /// One row proves a slot preimage. The caller verifies membership in a pinned map.
        pub fn derive(allocator: Allocator, encoded_row: []const u8, destination: Destination) !Pair {
            const decoded = try parseRow(allocator, encoded_row);
            defer decoded.deinit();
            return deriveRow(decoded.value, destination);
        }

        fn deriveRow(row: Row, destination: Destination) !Pair {
            const contract = try From.Address.fromHex(row.c);
            if (contract.felt().value <= 2) return error.UnsupportedSystemContract;
            const slot = try From.StorageKey.fromHex(row.s);
            const original = try rowSlot(row);
            if (slot.felt().value != original.slot) return error.SlotDoesNotMatch;
            if (destination.member.len == 0 or destination.keys.len != original.keys)
                return error.InvalidDestinationLayout;
            _ = try To.ContractAddress.fromBytes(destination.contract.bytes);
            for (destination.keys) |key| _ = try Felt.fromInt(key.value);
            return .{
                .source_contract = contract,
                .source_slot = slot,
                .target_contract = destination.contract,
                .target_base = To.slot(destination.member, destination.keys),
                .target_offset = destination.offset,
            };
        }

        const BatchBuilder = struct {
            const Group = struct {
                member: Erc20Member,
                keys: [2]u252,
                limbs: [2]?u128 = .{ null, null },
            };
            const DigestKey = [32]u8;
            allocator: Allocator,
            translations: std.AutoHashMap(DigestKey, To.Address),
            source_values: std.AutoHashMap(DigestKey, Felt),
            target_slots: std.AutoHashMap(DigestKey, void),
            groups: std.AutoHashMap(DigestKey, Group),
            cells: std.ArrayList(MigratedCell) = .empty,
            text_members: std.EnumSet(Erc20Member) = .empty,

            fn init(allocator: Allocator) BatchBuilder {
                return .{
                    .allocator = allocator,
                    .translations = .init(allocator),
                    .source_values = .init(allocator),
                    .target_slots = .init(allocator),
                    .groups = .init(allocator),
                };
            }

            fn deinit(self: *BatchBuilder) void {
                self.translations.deinit();
                self.source_values.deinit();
                self.target_slots.deinit();
                self.groups.deinit();
                self.cells.deinit(self.allocator);
            }

            fn loadTranslations(self: *BatchBuilder, entries: []const AddressTranslation, old_contract: From.Address, new_contract: To.ContractAddress) !void {
                var destinations = std.AutoHashMap(DigestKey, void).init(self.allocator);
                defer destinations.deinit();
                for (entries) |entry| {
                    _ = try From.Address.fromFelt(entry.old.felt());
                    _ = try To.Address.fromBytes(entry.new.bytes);
                    if (entry.old.felt().value == old_contract.felt().value) {
                        if (!std.mem.eql(u8, &entry.new.bytes, &new_contract.bytes)) return error.ContradictoryContractTranslation;
                    } else if (std.mem.eql(u8, &entry.new.bytes, &new_contract.bytes)) {
                        return error.DestinationAddressCollision;
                    }
                    if (self.translations.contains(entry.old.bytes())) return error.DuplicateSourceAddress;
                    if (try destinations.fetchPut(entry.new.bytes, {})) |_| return error.DestinationAddressCollision;
                    try self.translations.put(entry.old.bytes(), entry.new);
                }
            }

            fn loadSource(self: *BatchBuilder, input: std.json.Value) !void {
                if (input != .object or input.object.count() == 0) return error.InvalidSnapshotStorage;
                var rows = input.object.iterator();
                while (rows.next()) |entry| {
                    const key = try From.StorageKey.fromHex(entry.key_ptr.*);
                    if (entry.value_ptr.* != .string) return error.InvalidSnapshotStorage;
                    const value = try Felt.fromHex(entry.value_ptr.string);
                    if (try self.source_values.fetchPut(key.bytes(), value)) |_| return error.DuplicateSnapshotCell;
                }
            }

            fn addRow(self: *BatchBuilder, expected_contract: From.Address, target_contract: To.ContractAddress, row: Row, metadata: ScanInvariants) !void {
                const name = row.n orelse return error.UnnamedDerivation;
                const member = std.meta.stringToEnum(Erc20Member, name) orelse return error.UnsupportedErc20Member;
                if (row.ba != null or row.p.len != member.translatedKeyCount()) return error.UnsupportedErc20Derivation;
                const cell_role = if (member.isText()) "felt" else if (row.o == 0) "u256.low" else "u256.high";
                if (row.o > @intFromBool(!member.isText()) or !std.mem.eql(u8, cell_role, row.r))
                    return error.InvalidErc20CellRole;

                var originals: [2]u252 = @splat(0);
                var translated: [2]Felt = undefined;
                for (row.p, 0..) |step, index| {
                    if (step.t != .addr or step.k == null) return error.UnsupportedErc20Key;
                    const from = try From.Address.fromHex(step.k.?);
                    const to = self.translations.get(from.bytes()) orelse return error.MissingAddressTranslation;
                    originals[index] = from.felt().value;
                    translated[index] = to.felt();
                }
                var pair = try deriveRow(row, .{
                    .contract = target_contract,
                    .member = name,
                    .keys = translated[0..row.p.len],
                    .offset = row.o,
                });
                if (pair.source_contract.felt().value != expected_contract.felt().value) return error.UnexpectedSourceContract;
                const value = (self.source_values.fetchRemove(pair.source_slot.bytes()) orelse return error.SourceCellMissingOrRepeated).value;
                if (member.isText()) {
                    const text = if (member == .ERC20_name) metadata.name else metadata.symbol;
                    if (self.text_members.contains(member)) return error.DuplicateErc20Member;
                    self.text_members.insert(member);
                    const bytes = value.bytes();
                    if (bytes[0] != 0) return error.InvalidErc20Text;
                    const count = text.len;
                    if (count > 31 or !std.mem.eql(u8, text, std.mem.trimStart(u8, &bytes, "\x00"))) return error.InvalidErc20Text;
                    const cells = if (count == 31)
                        [_]Felt{ Felt.fromSmall(4), Felt.fromSmall(1), value, .zero, .zero }
                    else
                        [_]Felt{ Felt.fromSmall(3), .zero, value, Felt.fromSmall(count), .zero };
                    for (cells[0..if (count == 31) 5 else 4], 0..) |cell, offset| {
                        pair.target_offset = @intCast(offset);
                        try self.addTarget(pair, member, value, cell);
                    }
                } else {
                    const limb = std.math.cast(u128, value.value) orelse return error.InvalidErc20Limb;
                    const base = Felt.fromInt(pair.source_slot.felt().value - @as(u252, row.o)) catch unreachable;
                    const group = try self.groups.getOrPut(base.bytes());
                    if (!group.found_existing) {
                        group.value_ptr.* = .{ .member = member, .keys = originals };
                    } else if (group.value_ptr.member != member or !std.mem.eql(u252, &group.value_ptr.keys, &originals)) {
                        return error.SourceCellCollision;
                    }
                    group.value_ptr.limbs[row.o] = limb;
                    try self.addTarget(pair, member, value, value);
                }
            }

            fn addTarget(self: *BatchBuilder, slots: Pair, member: Erc20Member, source_value: Felt, value: Felt) !void {
                const cell = slots.targetCell();
                if (try self.target_slots.fetchPut(cell.bytes(), {})) |_| return error.DestinationCellCollision;
                try self.cells.append(self.allocator, .{ .slots = slots, .member = member, .source_value = source_value, .value = value });
            }

            fn checkState(self: *const BatchBuilder, scan: ScanInput) !u256 {
                if (self.text_members.count() != 2) return error.MissingErc20Text;
                if (scan.holders.balances != .object) return error.InvalidSnapshotBalances;
                var recorded = std.AutoHashMap(DigestKey, u256).init(self.allocator);
                defer recorded.deinit();
                var balances = scan.holders.balances.object.iterator();
                while (balances.next()) |item| {
                    const holder = try From.Address.fromHex(item.key_ptr.*);
                    if (item.value_ptr.* != .string) return error.InvalidSnapshotBalances;
                    const amount = try std.fmt.parseInt(u256, item.value_ptr.string, 10);
                    if (amount == 0) return error.InvalidSnapshotBalances;
                    if (try recorded.fetchPut(holder.bytes(), amount)) |_| return error.InvalidSnapshotBalances;
                }
                var supply: ?u256 = null;
                var summed: u256 = 0;
                var groups = self.groups.valueIterator();
                while (groups.next()) |group| {
                    const low = group.limbs[0] orelse return error.MissingErc20Limb;
                    const high = group.limbs[1] orelse return error.MissingErc20Limb;
                    const value = (@as(u256, high) << 128) | low;
                    switch (group.member) {
                        .ERC20_total_supply => {
                            if (supply != null) return error.DuplicateErc20Member;
                            supply = value;
                        },
                        .ERC20_balances => {
                            const key = Felt.fromInt(group.keys[0]) catch unreachable;
                            const expected = if (recorded.fetchRemove(key.bytes())) |entry| entry.value else 0;
                            if (expected != value) return error.SnapshotBalanceMismatch;
                            summed = try std.math.add(u256, summed, value);
                        },
                        else => {},
                    }
                }
                if (recorded.count() != 0) return error.SnapshotBalanceMismatch;
                const total = supply orelse return error.MissingTotalSupply;
                if (total != summed or total != try std.fmt.parseInt(u256, scan.invariants.total_supply, 10))
                    return error.SnapshotSupplyMismatch;
                return total;
            }
        };

        fn checkScan(scan: ScanInput, pins: Erc20Pins) !void {
            if (!std.mem.eql(u8, scan.schema, "blake-migration/scan-input/v1") or
                !std.mem.eql(u8, scan.layout.schema, "blake-migration/layout/v1")) return error.UnsupportedErc20Scan;
            if ((try From.Address.fromHex(scan.token.address)).felt().value != pins.contract.felt().value or
                scan.token.block_B != pins.block or scan.invariants.block_B != pins.block or
                scan.holders.block_B != pins.block or scan.coverage.block_B != pins.block) return error.SnapshotIdentityMismatch;
            if (scan.subset != null or scan.coverage.unexplained != 0 or scan.invariants.decimals != 18 or
                !std.mem.eql(u8, scan.layout.verification.ERC20_name.encoding, "felt252") or
                !std.mem.eql(u8, scan.layout.verification.ERC20_symbol.encoding, "felt252")) return error.UnsupportedErc20Scan;
        }
    };
}

const ScanInvariants = struct { block_B: u64, total_supply: []const u8, name: []const u8, symbol: []const u8, decimals: u8 };
const ScanInput = struct {
    schema: []const u8,
    source: struct { rpc_log_sha256: []const u8 },
    token: struct { address: []const u8, block_B: u64, class_hash_at_B: []const u8 },
    subset: ?[]const []const u8 = null,
    layout: struct {
        schema: []const u8,
        verification: struct {
            ERC20_name: struct { encoding: []const u8 },
            ERC20_symbol: struct { encoding: []const u8 },
        },
    },
    holders: struct { block_B: u64, balances: std.json.Value },
    coverage: struct { block_B: u64, unexplained: u64 },
    invariants: ScanInvariants,
    storage_at_B: std.json.Value,
};

fn matchDigest(bytes: []const u8, expected: [Sha256.digest_length]u8) !void {
    var actual: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes, &actual, .{});
    if (!std.mem.eql(u8, &actual, &expected)) return error.ArtifactDigestMismatch;
}

fn parseRow(allocator: Allocator, encoded: []const u8) !std.json.Parsed(Row) {
    if (encoded.len > 64 * 1024) return error.RowTooLarge;
    return std.json.parseFromSlice(Row, allocator, encoded, .{});
}

const PathSlot = struct { slot: u252, keys: usize };

fn rowSlot(row: Row) !PathSlot {
    if (row.ba) |path| {
        if (row.b != null or row.n != null or row.p.len != 0 or row.o != 0) return error.MixedDerivation;
        const chunk = row.chunk orelse return error.InvalidByteArray;
        const offset = row.i orelse return error.InvalidByteArray;
        var base = try pathSlot(path);
        const tag = 0x427974654172726179;
        base.slot = hash.hades(.{ base.slot, chunk, tag })[0] % storage_bound + offset;
        return base;
    }
    if (row.chunk != null or row.i != null) return error.InvalidByteArray;
    return pathSlot(.{ .b = row.b orelse return error.MissingBase, .n = row.n, .p = row.p, .o = row.o });
}

fn pathSlot(path: Path) !PathSlot {
    var address = try named(path.b, path.n);
    var keys: usize = 0;
    if (path.p.len > 64) return error.TooManySteps;
    for (path.p) |step| {
        const operand = if (step.k) |key| operand: {
            if (step.mem != null or step.n != null) return error.MixedDerivation;
            keys += 1;
            break :operand (try Felt.fromHex(key)).value;
        } else operand: {
            if (step.t != null) return error.MixedDerivation;
            break :operand try named(step.mem orelse return error.MissingMember, step.n);
        };
        address = hash.pedersen(address, operand);
    }
    return .{ .slot = address % storage_bound + path.o, .keys = keys };
}

fn named(encoded: []const u8, name: ?[]const u8) !u252 {
    const text = name orelse return error.UnnamedDerivation;
    const expected = try Felt.fromBytes(snKeccak(text));
    const provided = try Felt.fromHex(encoded);
    if (provided.value != expected.value) return error.NameDoesNotMatch;
    return provided.value;
}

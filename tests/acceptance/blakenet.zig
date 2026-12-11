const vectors = @import("test-vectors");
const contracts = @import("test-contracts");
const std = @import("std");
const sdk = @import("jezero");

test "re-derive a named slot-map v2 ERC20 cell under both native suites" {
    const fixture = try std.json.parseFromSlice(struct {
        row: std.json.Value,
        target_holder: []const u8,
        blake2s: []const u8,
        blake3: []const u8,
    }, std.testing.allocator, vectors.embed("slot-map/eliza.json"), .{});
    defer fixture.deinit();
    const row = try std.json.Stringify.valueAlloc(std.testing.allocator, fixture.value.row, .{});
    defer std.testing.allocator.free(row);
    const holder = try sdk.Felt.fromHex(fixture.value.target_holder);
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const profile = comptime sdk.profiles.blakenet(suite, genesis());
        const Net = sdk.Network(profile);
        const Map = sdk.SlotMap(sdk.profiles.starknet_mainnet, profile);
        const destination: Map.Destination = .{
            .contract = try Net.ContractAddress.fromBytes(sdk.Felt.fromSmall(1234).bytes()),
            .member = "ERC20_balances",
            .keys = &.{holder},
            .offset = 1,
        };
        const pair = try Map.derive(std.testing.allocator, row, destination);
        const expected = try sdk.Felt.fromHex(@field(fixture.value, @tagName(suite)));
        try std.testing.expectEqual(expected, pair.target_base.felt());
        try std.testing.expectEqual(expected.value + 1, pair.targetCell().value);
        try std.testing.expectEqual(destination.contract, pair.target_contract);
        try std.testing.expectError(error.SlotDoesNotMatch, Map.derive(std.testing.allocator,
            \\{"c":"0x1234","s":"0x4","b":"0x3a4e8ec16e258a799fe707996fd5d21d42b29adc1499a370edf7f809d8c458a","n":"ERC20_balances","r":"felt","m":"test"}
        , .{ .contract = destination.contract, .member = "ERC20_balances" }));
        try std.testing.expectError(error.MixedDerivation, Map.derive(std.testing.allocator,
            \\{"c":"0x1234","s":"0x4","b":"0x3a4e8ec16e258a799fe707996fd5d21d42b29adc1499a370edf7f809d8c458a","n":"ERC20_balances","p":[{"k":"0x0","mem":"0x0"}],"r":"felt","m":"test"}
        , destination));
    }
}

test "translate every pinned Eliza snapshot cell under both Blakenet suites" {
    const Reference = struct {
        const Suite = struct {
            target_contract: []const u8,
            address_map: []const struct { old: []const u8, new: []const u8 },
            cells: []const struct { slot: []const u8, value: []const u8 },
        };
        snapshot_sha256: []const u8,
        rows_sha256: []const u8,
        block: u64,
        source_contract: []const u8,
        suites: struct { blake2s: Suite, blake3: Suite },
    };
    const allocator = std.testing.allocator;
    const snapshot = vectors.embed("slot-map/eliza-scan-input.json");
    const rows = vectors.embed("slot-map/eliza-rows.jsonl");
    const reference = try std.json.parseFromSlice(Reference, allocator, vectors.embed("slot-map/eliza-expected.json"), .{});
    defer reference.deinit();
    const fixture = reference.value;
    const Source = sdk.Network(sdk.profiles.starknet_mainnet);
    const contract = try Source.Address.fromHex(fixture.source_contract);
    var scan_sha: [32]u8 = undefined;
    var rows_sha: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&scan_sha, fixture.snapshot_sha256);
    _ = try std.fmt.hexToBytes(&rows_sha, fixture.rows_sha256);

    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const profile = comptime sdk.profiles.blakenet(suite, genesis());
        const Net = sdk.Network(profile);
        const Map = sdk.SlotMap(sdk.profiles.starknet_mainnet, profile);
        const pins: Map.Erc20Pins = .{ .block = fixture.block, .contract = contract, .snapshot_sha256 = scan_sha, .rows_sha256 = rows_sha };
        const expected = @field(fixture.suites, @tagName(suite));
        const target_contract = try Net.ContractAddress.fromBytes((try sdk.Felt.fromHex(expected.target_contract)).bytes());
        const translations = try allocator.alloc(Map.AddressTranslation, expected.address_map.len);
        defer allocator.free(translations);
        for (expected.address_map, translations) |from, *into| {
            into.* = .{
                .old = try Source.Address.fromHex(from.old),
                .new = try Net.Address.fromBytes((try sdk.Felt.fromHex(from.new)).bytes()),
            };
        }
        var batch = try Map.migrateErc20(allocator, pins, snapshot, rows, target_contract, translations);
        defer batch.deinit();
        try std.testing.expectEqual(@as(usize, 58), batch.source_cell_count);
        try std.testing.expectEqual(@as(u256, 1_000_000_000_000_000_000_000_000_000), batch.total_supply);
        try std.testing.expectEqual(@as(usize, 64), batch.cells.len);
        try std.testing.expectEqual(pins, batch.pins);
        try std.testing.expectEqual(try Source.ClassHash.fromHex("0x6630fb37348de1310b11632fcb54b1762a47a2bcf010b14b6e483a00e951303"), batch.class_hash);
        try checkHex("749ed2ecb8e86767ea4aee04e9c57e0c17b9a3628f8177dbecb3025136dd31f4", batch.rpc_log_sha256);
        var unmatched = std.AutoHashMap([32]u8, sdk.Felt).init(allocator);
        defer unmatched.deinit();
        for (expected.cells) |cell| {
            const slot = try sdk.Felt.fromHex(cell.slot);
            try unmatched.put(slot.bytes(), try sdk.Felt.fromHex(cell.value));
        }
        for (batch.cells) |cell| {
            const known = unmatched.fetchRemove(cell.slots.targetCell().bytes()) orelse return error.UnexpectedNativeCell;
            try std.testing.expectEqual(known.value, cell.value);
            try std.testing.expectEqual(target_contract, cell.slots.target_contract);
            try std.testing.expectEqual(contract, cell.slots.source_contract);
        }
        try std.testing.expectEqual(@as(usize, 0), unmatched.count());

        if (comptime suite == .blake2s) {
            var bad_pin = pins;
            bad_pin.rows_sha256[0] ^= 1;
            try std.testing.expectError(error.ArtifactDigestMismatch, Map.migrateErc20(allocator, bad_pin, snapshot, rows, target_contract, translations));

            const first_len = (std.mem.indexOfScalar(u8, rows, '\n') orelse unreachable) + 1;
            const first = rows[0..first_len];
            const duplicate = try std.mem.concat(allocator, u8, &.{ first, rows });
            defer allocator.free(duplicate);
            const Sha256 = std.crypto.hash.sha2.Sha256;
            Sha256.hash(duplicate, &bad_pin.rows_sha256, .{});
            try std.testing.expectError(error.SourceCellMissingOrRepeated, Map.migrateErc20(allocator, bad_pin, snapshot, duplicate, target_contract, translations));
            const missing = rows[first_len..];
            Sha256.hash(missing, &bad_pin.rows_sha256, .{});
            try std.testing.expectError(error.UnmappedSourceCells, Map.migrateErc20(allocator, bad_pin, snapshot, missing, target_contract, translations));

            translations[0].new = translations[1].new;
            try std.testing.expectError(error.DestinationAddressCollision, Map.migrateErc20(allocator, pins, snapshot, rows, target_contract, translations));
            translations[0].new = try Net.Address.fromBytes(target_contract.bytes);
            try std.testing.expectError(error.DestinationAddressCollision, Map.migrateErc20(allocator, pins, snapshot, rows, target_contract, translations));
        }
    }
}

test "derive Blakenet identifiers on both suites from the upstream fixtures" {
    const fixtures = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, vectors.embed("perseverance/identifiers.json"), .{});
    defer fixtures.deinit();
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const Net = sdk.Network(sdk.profiles.blakenet(suite, genesis()));
        const fixture = fixtures.value.object.get(@tagName(suite)).?.object;
        const source = Net.sourceId("{ \"fixture\": \"sierra\" }");
        const compiled = Net.compiledId("{ \"fixture\": \"casm\" }");
        const salt = sdk.Felt.fromInt(sdk.Felt.prime - 1) catch unreachable;
        const args: []const sdk.Felt = &.{ sdk.Felt.fromSmall(7), .zero, salt };
        const address = Net.addressOf(.{ .deployer = .zero, .source = source, .salt = salt, .constructor = args });
        const slot = Net.slot("ERC20_balances", &.{address.felt()});
        try checkHex(fixture.get("source").?.string, source.bytes);
        try checkHex(fixture.get("compiled").?.string, compiled.bytes);
        try checkHex(fixture.get("address").?.string, address.bytes);
        try checkHex(fixture.get("storage").?.string, slot.bytes);
        try checkHex(fixture.get("class_handle").?.string, Net.classHandle(source).bytes);
        try checkHex(fixture.get("compiled_handle").?.string, Net.compiledHandle(compiled).bytes);
        try checkHex(fixture.get("class_index").?.string, Net.classIndexKey(Net.classHandle(source)).bytes);
    }
}

fn genesis() [48]u8 {
    var id: [48]u8 = undefined;
    for (&id, 0..) |*byte, i| byte.* = @intCast(i);
    return id;
}

fn checkHex(expected: []const u8, actual: anytype) !void {
    const hex = std.fmt.bytesToHex(actual, .lower);
    try std.testing.expectEqualStrings(expected, &hex);
}

test "Perseverance certificates bind the exact native checkpoint on both suites" {
    const allocator = std.testing.allocator;
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const fixture = try std.json.parseFromSlice(struct {
            genesis: []const u8,
            authority: []const u8,
            height: u64,
            decision: []const u8,
            root: []const u8,
            native_genesis: []const u8,
            consensus_genesis: []const u8,
            certificate: []const u8,
            package: []const u8,
            node_sha256: []const u8,
        }, allocator, vectors.embed("perseverance/certificates/certificate-" ++ @tagName(suite) ++ ".json"), .{});
        defer fixture.deinit();
        const row = fixture.value;
        var genesis_id: [48]u8 = undefined;
        var authority: [48]u8 = undefined;
        _ = try std.fmt.hexToBytes(&genesis_id, row.genesis);
        _ = try std.fmt.hexToBytes(&authority, row.authority);
        const settings = sdk.profiles.blakenet(suite, genesis_id);
        const native = try decodeTestHex(allocator, row.native_genesis);
        defer allocator.free(native);
        const consensus = try decodeTestHex(allocator, row.consensus_genesis);
        defer allocator.free(consensus);
        const archive = try decodeTestHex(allocator, row.package);
        defer allocator.free(archive);
        const signature = try decodeTestHex(allocator, row.certificate);
        defer allocator.free(signature);
        const frames: sdk.GenesisFrames = .{ .native = native, .consensus = consensus };

        const verified = try sdk.runtimeVerifyCertificate(settings, authority, frames, archive, signature);
        try std.testing.expectEqual(row.height, verified.height);
        try checkHex(row.decision, verified.decision);
        try checkHex(row.root, verified.root);
        try std.testing.expectError(error.InvalidCertificate, sdk.runtimeVerifyCertificate(settings, authority, frames, archive, signature[0 .. signature.len - 1]));
        try std.testing.expectError(error.AuthorityPinMismatch, sdk.runtimeVerifyCertificate(settings, @splat(0), frames, archive, signature));
        try std.testing.expectError(error.GenesisPinMismatch, sdk.runtimeVerifyCertificate(sdk.profiles.blakenet(suite, @splat(0)), authority, frames, archive, signature));
        const other_suite: sdk.Suite = if (suite == .blake2s) .blake3 else .blake2s;
        try std.testing.expectError(error.InvalidPackage, sdk.runtimeVerifyCertificate(sdk.profiles.blakenet(other_suite, genesis_id), authority, frames, archive, signature));
        const round_last_byte = 25;
        signature[round_last_byte] ^= 1;
        try std.testing.expectError(error.InvalidSignature, sdk.runtimeVerifyCertificate(settings, authority, frames, archive, signature));
        signature[round_last_byte] ^= 1;
        archive[archive.len - 1] ^= 1;
        try std.testing.expectError(error.CandidateBinding, sdk.runtimeVerifyCertificate(settings, authority, frames, archive, signature));
    }
}

fn decodeTestHex(allocator: std.mem.Allocator, encoded: []const u8) ![]u8 {
    const bytes = try allocator.alloc(u8, encoded.len / 2);
    errdefer allocator.free(bytes);
    _ = try std.fmt.hexToBytes(bytes, encoded);
    return bytes;
}

test "P-256 RFC6979 produces both independent signed invoke fixtures byte for byte" {
    const key_value: u256 = 0x271828182845904523536028747135266249775724709369995;
    var secret: [32]u8 = undefined;
    std.mem.writeInt(u256, &secret, key_value, .big);
    var key = try sdk.P256Key.fromSecret(secret);
    defer key.deinit();
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const Net = sdk.Network(sdk.profiles.blakenet(suite, genesis()));
        const fixture = vectors.embed("perseverance/" ++ @tagName(suite) ++ "-p256-invoke.hex");
        const prepared = try Net.Transaction.prepare(std.testing.allocator, .{
            .sender = try Net.Address.fromBytes(sdk.Felt.fromSmall(0x437).bytes()),
            .nonce = sdk.Felt.fromSmall(1),
            .bounds = .{
                .l1_gas = .{ .amount = 3, .price = 5 },
                .l1_data_gas = .{ .amount = 7, .price = 9 },
                .l2_gas = .{ .amount = 11, .price = 13 },
            },
        }, .{ .invoke = &.{.zero} }, null);
        defer prepared.deinit(std.testing.allocator);
        const signature = try key.signDeterministicUnhardened(prepared.id.bytes);
        const signed = try prepared.finish(std.testing.allocator, &("PVS1\x00\x01".* ++ signature.toBytes()));
        defer signed.deinit(std.testing.allocator);
        const encoded = try std.testing.allocator.alloc(u8, signed.bytes.len * 2);
        defer std.testing.allocator.free(encoded);
        _ = try std.fmt.bufPrint(encoded, "{x}", .{signed.bytes});
        try std.testing.expectEqualStrings(std.mem.trim(u8, fixture, "\r\n"), encoded);
        try std.testing.expectEqual(signed.id, try Net.Transaction.inspect(signed.bytes));
        for (0..signed.bytes.len) |i| try std.testing.expectError(error.InvalidRecord, Net.Transaction.inspect(signed.bytes[0..i]));
    }
}

test "hedged P-256 and Stark signers reject unavailable operating system entropy" {
    const secret = @as([31]u8, @splat(0)) ++ [1]u8{1};
    var p256 = try sdk.P256Key.fromSecret(secret);
    defer p256.deinit();
    try std.testing.expectError(error.EntropyUnavailable, p256.sign(.failing, @splat(0)));

    var stark = try sdk.StarknetKey.fromSecret(secret);
    defer stark.deinit();
    try std.testing.expectError(error.EntropyUnavailable, stark.sign(.failing, 1));
}

test "wire reproduces Invoke, Declare and DeployAccount role digests with the framing-only fixture" {
    const allocator = std.testing.allocator;
    const fixtures = try std.json.parseFromSlice(std.json.Value, allocator, vectors.embed("perseverance/identifiers.json"), .{});
    defer fixtures.deinit();
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const Net = sdk.Network(sdk.profiles.blakenet(suite, genesis()));
        const fixture = fixtures.value.object.get(@tagName(suite)).?.object;
        const source = Net.sourceId("{ \"fixture\": \"sierra\" }");
        const compiled = Net.compiledId("{ \"fixture\": \"casm\" }");
        const salt = try sdk.Felt.fromInt(sdk.Felt.prime - 1);
        const constructor = [_]sdk.Felt{ sdk.Felt.fromSmall(7), .zero, salt };
        const sender = Net.addressOf(.{ .deployer = .zero, .source = source, .salt = salt, .constructor = &constructor });
        const fields: Net.Transaction.Fields = .{
            .sender = sender,
            .nonce = sdk.Felt.fromSmall(1),
            .tip = 11,
            .bounds = .{
                .l1_gas = .{ .amount = 3, .price = 1 << 70 },
                .l1_data_gas = .{ .amount = 17, .price = 29 },
                .l2_gas = .{ .amount = 91, .price = 1 << 113 },
            },
        };
        const cases = [_]struct { name: []const u8, operation: Net.Transaction.Operation, deployment: []const sdk.Felt }{
            .{ .name = "invoke", .operation = .{ .invoke = &.{ sender.felt(), sdk.Felt.fromSmall(4711) } }, .deployment = &.{} },
            .{ .name = "declare", .operation = .{ .declare = .{ .source = source, .compiled = compiled } }, .deployment = &.{sdk.Felt.fromSmall(3)} },
            .{ .name = "deploy", .operation = .{ .deploy_account = .{ .source = source, .salt = salt, .constructor = &constructor } }, .deployment = &.{} },
        };
        for (cases) |case| {
            const wire = try Net.Transaction.encodeWire(allocator, fields, case.operation, &.{ .zero, sdk.Felt.fromSmall(257) }, case.deployment);
            defer allocator.free(wire);
            try checkHex(fixture.get(case.name).?.string, Net.Transaction.digestFrame(wire).bytes);
        }
    }
}

test "strict admission rejects independent Sierra hash fixtures and compiled forbidden builtins" {
    const limits: sdk.AdmissionLimits = .{ .class_bytes = 8192, .sierra_words = 4096, .bytecode_words = 4096 };
    const no_builtins = "{\"bytecode\":[],\"entry_points_by_type\":{\"EXTERNAL\":[],\"CONSTRUCTOR\":[],\"L1_HANDLER\":[]}}";
    const forbidden_builtin = "{\"bytecode\":[],\"entry_points_by_type\":{\"EXTERNAL\":[{\"builtins\":[\"poseidon\"]}],\"CONSTRUCTOR\":[],\"L1_HANDLER\":[]}}";
    const allowed_sierra = "{\"sierra_program\":[\"0x1\",\"0x9\",\"0x4\",\"0x2\",\"0x13\",\"0x0\",\"0x1\",\"0xff\",\"0x0\",\"0x2\",\"0x0\"]}";
    try sdk.checkClass(std.testing.allocator, allowed_sierra, no_builtins, limits);
    try std.testing.expectError(error.ForbiddenBuiltin, sdk.checkClass(std.testing.allocator, allowed_sierra, forbidden_builtin, limits));
    try std.testing.expectError(error.ForbiddenLibfunc, sdk.checkClass(std.testing.allocator, vectors.embed("perseverance/pedersen-probe.json"), no_builtins, limits));
    try std.testing.expectError(error.ForbiddenLibfunc, sdk.checkClass(std.testing.allocator, vectors.embed("perseverance/poseidon-probe.json"), no_builtins, limits));
}

test "strict decoder accepts independent PVDC Falcon fixtures and rejects changed Sierra bytes" {
    const allocator = std.testing.allocator;
    const fixtures = try std.json.parseFromSlice(std.json.Value, allocator, vectors.embed("perseverance/declare.json"), .{});
    defer fixtures.deinit();
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const Net = sdk.Network(sdk.profiles.blakenet(suite, @splat(0)));
        const fixture = fixtures.value.object.get(@tagName(suite)).?.object;
        const encoded = fixture.get("frame").?.string;
        const bytes = try allocator.alloc(u8, encoded.len / 2);
        defer allocator.free(bytes);
        _ = try std.fmt.hexToBytes(bytes, encoded);
        _ = try Net.Transaction.inspect(bytes);
        bytes[bytes.len - 1] ^= 1;
        try std.testing.expectError(error.InvalidRecord, Net.Transaction.inspect(bytes));
    }
}

test "strict account signs and submits a call, follows status pagination, and reads the receipt" {
    const allocator = std.testing.allocator;
    const Net = sdk.Network(sdk.profiles.blakenet(.blake3, genesis()));
    const Mock = struct {
        id: Net.TransactionId = .zero,
        submits: usize = 0,
        polls: usize = 0,
        mismatch: bool = false,
        advanced: bool = false,
        class_pages: usize = 0,

        fn post(context: *anyopaque, temp: std.mem.Allocator, body: []const u8) ![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context));
            const request = try std.json.parseFromSliceLeaky(std.json.Value, temp, body, .{});
            const method = request.object.get("method").?.string;
            const value = std.fmt.bytesToHex(@as([48]u8, @splat(0xa1)), .lower);
            if (std.mem.eql(u8, method, "perseverance_getHead")) {
                return rpc(temp, .{
                    .height = @as(u64, if (self.advanced) 10 else 9),
                    .value = value,
                    .state = std.fmt.bytesToHex(@as([32]u8, @splat(0x51)), .lower),
                    .profile = std.fmt.bytesToHex(sdk.Suite.blake3.descriptor(), .lower),
                    .genesis_id = std.fmt.bytesToHex(if (self.mismatch) @as([48]u8, @splat(0)) else genesis(), .lower),
                    .authority_id = value,
                });
            }
            const params = request.object.get("params").?.object;
            if (std.mem.eql(u8, method, "perseverance_submitTransaction")) {
                try std.testing.expectEqualStrings(&value, params.get("parent").?.string);
                const encoded = params.get("transaction").?.string;
                const record = try temp.alloc(u8, encoded.len / 2);
                _ = try std.fmt.hexToBytes(record, encoded);
                self.id = try Net.Transaction.inspect(record);
                var secret: [32]u8 = @splat(0);
                secret[31] = 1;
                var key = try sdk.P256Key.fromSecret(secret);
                defer key.deinit();
                const Signature = std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature;
                const signature = Signature.fromBytes(record[record.len - 64 ..][0..64].*);
                try signature.verifyPrehashed(self.id.bytes, key.publicKey());
                self.submits += 1;
                return rpc(temp, .{ .transaction_id = std.fmt.bytesToHex(self.id.bytes, .lower), .height = @as(u64, 10), .parent = value });
            }
            const id = std.fmt.bytesToHex(self.id.bytes, .lower);
            const receipt = .{ .transaction_id = id, .execution = .{ .Invoke = .{ .execution_result = "Succeeded" } } };
            if (std.mem.eql(u8, method, "perseverance_getTransactionStatus")) {
                try std.testing.expectEqualStrings(&id, params.get("transaction_id").?.string);
                self.polls += 1;
                if (self.polls == 1) return rpc(temp, .{ .status = "searching", .before_height = @as(u64, 8) });
                try std.testing.expectEqual(@as(i64, 8), params.get("before_height").?.integer);
                return rpc(temp, .{ .status = "included", .height = @as(u64, 8), .index = @as(usize, 0), .value = value, .receipt = receipt });
            }
            if (std.mem.eql(u8, method, "perseverance_getReceipt")) return rpc(temp, receipt);
            if (std.mem.eql(u8, method, "perseverance_getClassData")) {
                try std.testing.expectEqual(@as(usize, 6), params.count());
                try std.testing.expectEqualStrings("source", params.get("kind").?.string);
                const offset: usize = @intCast(params.get("offset").?.integer);
                const total = 65_539;
                const size: usize = @min(total - offset, 65_536);
                const response = try temp.alloc(u8, size * 2);
                @memset(response, '7');
                self.class_pages += 1;
                return rpc(temp, .{ .offset = offset, .total = @as(usize, total), .bytes = response });
            }
            return error.UnexpectedMethod;
        }

        fn rpc(allocator_: std.mem.Allocator, result: anytype) ![]const u8 {
            return std.json.Stringify.valueAlloc(allocator_, .{ .id = 1, .jsonrpc = "2.0", .result = result }, .{});
        }
    };

    var mock: Mock = .{};
    const transport: sdk.Transport = .{ .context = &mock, .postFn = Mock.post };
    var provider = try Net.Provider.open(allocator, transport, @splat(0xa1));
    defer provider.deinit();
    var secret: [32]u8 = @splat(0);
    secret[31] = 1;
    var key = try sdk.P256Key.fromSecret(secret);
    defer key.deinit();
    var local: Net.Account.LocalP256 = .{ .key = &key, .io = std.testing.io };
    const account: Net.ConnectedAccount = .{ .address = .zero, .provider = &provider, .signer = local.signer() };
    const funds = try Net.ContractAddress.fromBytes((try sdk.Felt.fromHex("0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d")).bytes());
    const bound: @FieldType(@FieldType(Net.Transaction.Fields, "bounds"), "l1_gas") = .{ .amount = 5, .price = 8 };
    const options: Net.ConnectedAccount.Options = .{
        .nonce = .zero,
        .bounds = .{ .l1_gas = bound, .l1_data_gas = bound, .l2_gas = bound },
    };
    const calls: []const Net.Account.Call = &.{Net.Account.Call.named(funds, "transfer", &.{ sdk.Felt.fromSmall(7), sdk.Felt.fromSmall(1), .zero })};
    const signed = try account.execute(calls, options);
    try std.testing.expectEqual(mock.id, signed.id);
    try std.testing.expectEqual(@as(u64, 10), signed.target_height);
    var status = try provider.waitForTransaction(std.testing.io, signed.id, .{ .max_polls = 2 });
    defer status.deinit();
    try std.testing.expectEqual(@as(u64, 8), status.value.included.height);
    try std.testing.expectEqual(@as(?[]const u8, null), try status.value.included.revertReason());
    var receipt = (try provider.getReceipt(8, 0)).?;
    defer receipt.deinit();
    try std.testing.expectEqual(signed.id, receipt.id);
    const class = try allocator.alloc(u8, 65_539);
    defer allocator.free(class);
    @memset(class, 0x77);
    const head = try provider.getHead();
    const retrieved = try provider.getClass(head, Net.sourceId(class), class.len);
    defer allocator.free(retrieved);
    try std.testing.expectEqualSlices(u8, class, retrieved);
    try std.testing.expectEqual(@as(usize, 2), mock.class_pages);
    var pinned = options;
    pinned.expected_head = head;
    mock.advanced = true;
    try std.testing.expectError(error.SubmissionHeadChanged, account.execute(calls, pinned));
    try std.testing.expectEqual(@as(usize, 1), mock.submits);
    try std.testing.expectError(error.ArchiveLimitExceeded, provider.getClass(head, Net.sourceId(class), class.len - 1));
    mock.mismatch = true;
    try std.testing.expectError(error.ProfileMismatch, account.execute(calls, options));
    try std.testing.expectEqual(@as(usize, 1), mock.submits);
    try std.testing.expectEqual(@as(usize, 2), mock.polls);
}

test "both strict counter artifacts pass preflight and use the Zig-derived counter slot" {
    const limits: sdk.AdmissionLimits = .{ .class_bytes = 65_536, .sierra_words = 65_536, .bytecode_words = 4096 };
    const contract_source = contracts.embed("counter/src/lib.cairo");
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const Net = sdk.Network(sdk.profiles.blakenet(suite, genesis()));
        const prefix = "artifacts/counter-" ++ @tagName(suite);
        const sierra = contracts.embed(prefix ++ ".json");
        const casm = contracts.embed(prefix ++ ".casm");
        try sdk.checkClass(std.testing.allocator, sierra, casm, limits);
        const executable: sdk.ExecutableImage = try sdk.checkExecutable(std.testing.allocator, casm, sdk.selector("write_read"));
        try std.testing.expect(executable.entry_offset < executable.bytecode_words);
        try std.testing.expect(executable.has_syscall_hints);
        try std.testing.expectError(error.MissingEntrypoint, sdk.checkExecutable(std.testing.allocator, casm, sdk.selector("missing")));
        const slot = std.fmt.bytesToHex(Net.slot("Counter.value", &.{}).bytes, .lower);
        try std.testing.expect(std.mem.indexOf(u8, contract_source, &slot) != null);
    }
}

test "independent live PSTC fixtures verify both suites offline and reject tampering" {
    const allocator = std.testing.allocator;
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const bytes = comptime vectors.embed("perseverance/pstc/" ++ @tagName(suite) ++ ".json");
        const Net = sdk.Network(sdk.profiles.blakenet(suite, fixtureGenesis(bytes)));
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
        defer parsed.deinit();
        const fields = parsed.value.object;
        const root = try decodeHex(32, fields.get("root").?.string);
        const owner = try Net.ContractAddress.fromBytes(try decodeHex(32, fields.get("owner").?.string));
        const keys = [_]Net.StorageSlot{try Net.StorageSlot.fromBytes(try decodeHex(32, fields.get("slot").?.string))};
        const encoded = fields.get("proof").?.string;
        const proof = try allocator.alloc(u8, encoded.len / 2);
        defer allocator.free(proof);
        _ = try std.fmt.hexToBytes(proof, encoded);
        const checkpoint: Net.StateProof.Checkpoint = .{ .height = 0, .root = root };
        const verified = try Net.StateProof.storage(allocator, proof, checkpoint, owner, &keys, .{});
        defer verified.deinit(allocator);
        try std.testing.expectEqual(std.math.maxInt(u64), verified.values[0].?.value);
        try std.testing.expectError(error.WitnessBinding, Net.StateProof.storage(allocator, proof, .{ .height = 1, .root = root }, owner, &keys, .{}));
        try std.testing.expectError(error.WitnessLimit, Net.StateProof.storage(allocator, proof, checkpoint, owner, &keys, .{ .max_bytes = proof.len - 1 }));
        proof[proof.len - 1] ^= 1;
        try std.testing.expectError(error.WitnessBinding, Net.StateProof.storage(allocator, proof, checkpoint, owner, &keys, .{}));
    }
}

fn decodeHex(comptime size: usize, text: []const u8) ![size]u8 {
    var bytes: [size]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, text);
    return bytes;
}

fn fixtureGenesis(comptime fixture: []const u8) [48]u8 {
    const tag = "\"genesis\": \"";
    const start = std.mem.indexOf(u8, fixture, tag).? + tag.len;
    return decodeHex(48, fixture[start..][0..96]) catch unreachable;
}

test "upstream class witnesses bind both artifacts to a trusted checkpoint" {
    const allocator = std.testing.allocator;
    const Fixture = struct {
        genesis: []const u8,
        height: u64,
        root: []const u8,
        source_id: []const u8,
        compiled_id: []const u8,
        class_proof: []const u8,
    };
    inline for (.{ sdk.Suite.blake2s, sdk.Suite.blake3 }) |suite| {
        const name = @tagName(suite);
        const fixture = try std.json.parseFromSlice(Fixture, allocator, vectors.embed("perseverance/classes/class-" ++ name ++ ".json"), .{ .ignore_unknown_fields = true });
        defer fixture.deinit();
        const row = fixture.value;
        var genesis_id: [48]u8 = undefined;
        var root: [32]u8 = undefined;
        var source: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&genesis_id, row.genesis);
        _ = try std.fmt.hexToBytes(&root, row.root);
        _ = try std.fmt.hexToBytes(&source, row.source_id);
        const witness = try allocator.alloc(u8, row.class_proof.len / 2);
        defer allocator.free(witness);
        _ = try std.fmt.hexToBytes(witness, row.class_proof);
        const sierra = contracts.embed("artifacts/counter-" ++ name ++ ".json");
        const casm = contracts.embed("artifacts/counter-" ++ name ++ ".casm");
        const compiled = try sdk.runtimeVerifyClass(suite, allocator, genesis_id, witness, row.height, root, source, sierra, casm, .{});
        try checkHex(row.compiled_id, compiled);
        try std.testing.expectError(error.ArtifactIdMismatch, sdk.runtimeVerifyClass(suite, allocator, genesis_id, witness, row.height, root, source, sierra, casm[1..], .{}));
        try std.testing.expectError(error.ArtifactIdMismatch, sdk.runtimeVerifyClass(suite, allocator, genesis_id, witness, row.height, root, source, casm, sierra, .{}));
        root[0] ^= 1;
        try std.testing.expectError(error.WitnessBinding, sdk.runtimeVerifyClass(suite, allocator, genesis_id, witness, row.height, root, source, sierra, casm, .{}));
        root[0] ^= 1;
        witness[24] ^= 1;
        try std.testing.expectError(error.WitnessBinding, sdk.runtimeVerifyClass(suite, allocator, genesis_id, witness, row.height, root, source, sierra, casm, .{}));
    }
}

test "Cairo calldata follows Sierra declaration order and Serde representations" {
    const allocator = std.testing.allocator;
    const artifact = contracts.embed("artifacts/counter-blake2s.json");
    var counter = try sdk.CairoAbi.parse(allocator, artifact, .{});
    defer counter.deinit();
    const named = try counter.encode(allocator, "increment", "{\"by\":\"0x11\"}");
    defer allocator.free(named);
    try std.testing.expectEqualSlices(sdk.Felt, &.{sdk.Felt.fromSmall(17)}, named);
    try std.testing.expectError(error.MissingArgument, counter.encode(allocator, "increment", "{\"amount\":17}"));

    const fixture =
        \\[
        \\  {"type":"enum","name":"MyOption","variants":[{"name":"Some","type":"core::integer::u256"},{"name":"None","type":"()"}]},
        \\  {"type":"struct","name":"MyStruct","members":[{"name":"number","type":"core::integer::i8"},{"name":"items","type":"core::array::Span::<core::bool>"}]},
        \\  {"type":"function","name":"submit","inputs":[{"name":"values","type":"(MyStruct, MyOption)"},{"name":"message","type":"core::byte_array::ByteArray"}]}
        \\]
    ;
    var abi = try sdk.CairoAbi.parse(allocator, fixture, .{});
    defer abi.deinit();
    const args =
        \\[[{"number":"-1","items":[true,false]},{"Some":"0x8000000000000000000000000000000000000000000000000000000000000009"}],"abc"]
    ;
    const fields = try abi.encode(allocator, "submit", args);
    defer allocator.free(fields);
    const expected = [_]u256{ sdk.Felt.prime - 1, 2, 1, 0, 0, 9, 1 << 127, 0, 0x616263, 3 };
    try std.testing.expectEqual(expected.len, fields.len);
    for (expected, fields) |value, field| try std.testing.expectEqual(value, field.value);
}

test "Cairo typed return values and events decode the counter ABI without losing precision" {
    const allocator = std.testing.allocator;
    var counter = try sdk.CairoAbi.parse(allocator, contracts.embed("artifacts/counter-starknet.json"), .{});
    defer counter.deinit();
    const value = try counter.decode(allocator, "get", &.{sdk.Felt.fromSmall(42)});
    defer allocator.free(value);
    try std.testing.expectEqualStrings("[\"42\"]", value);
    const tag = sdk.selector("Incremented");
    const keys = [_]sdk.Felt{tag};
    const data = [_]sdk.Felt{ sdk.Felt.fromSmall(17), sdk.Felt.fromSmall(42) };
    const root = "sdk_counter::Counter::Event";
    const decoded = try counter.decodeEvent(allocator, root, &keys, &data);
    defer allocator.free(decoded);
    try std.testing.expectEqualStrings("{\"Incremented\":{\"by\":\"17\",\"value\":\"42\"}}", decoded);
    try std.testing.expectError(error.UnknownEventSelector, counter.decodeEvent(allocator, root, &.{.zero}, &data));
    try std.testing.expectError(error.UnusedAbiWords, counter.decodeEvent(allocator, root, &.{ tag, .zero }, &data));
}

const vectors = @import("test-vectors");
const contracts = @import("test-contracts");
const std = @import("std");
const hash = @import("starknet-hash");
const ecdsa = @import("stark-ecdsa");
const identifiers = @import("starknet-identifiers");
const transactions = @import("starknet-transactions");
const profiles = @import("profiles");
const Felt = @import("primitives").Felt;

const allocator = std.testing.allocator;
const Net = identifiers.Network(profiles.starknet_mainnet);
const Transactions = transactions.Wire(profiles.starknet_mainnet);

test "Pedersen, Poseidon and Blake2Felt match pinned Rust vectors" {
    const file = try load(vectors.embed("starknet/rust-oracle.json"));
    defer file.deinit();
    for (try elements(try field(file.value, "pairs"))) |row| {
        const input_json = try elements(try field(row, "inputs"));
        const left = (try word(input_json[0])).value;
        const right = (try word(input_json[1])).value;
        try expectWord(row, "pedersen", hash.pedersen(left, right));
        try expectWord(row, "pedersen", hash.pedersenPortable(left, right));
        try expectWord(row, "poseidon", hash.poseidon(left, right));
        try expectWord(row, "poseidon_single", hash.poseidonSingle(left));
    }
    for (try elements(try field(file.value, "arrays"))) |row| {
        const input_json = try elements(try field(row, "inputs"));
        const input = try allocator.alloc(u252, input_json.len);
        defer allocator.free(input);
        for (input_json, input) |val, *out| out.* = (try word(val)).value;
        try expectWord(row, "poseidon", hash.poseidonMany(input));
        try expectWord(row, "blake2_felt", hash.blake2FeltMany(input));
    }
}

test "profile-branded address and storage derivations match starknet-rs" {
    const file = try load(vectors.embed("starknet/rust-oracle.json"));
    defer file.deinit();
    const address = try field(file.value, "address");
    const class = try Net.ClassHash.fromFelt(try word(try field(address, "class")));
    const salt = try word(try field(address, "salt"));
    try expectWord(address, "value", Net.contractAddress(.zero, salt, class, &.{Felt.fromSmall(1)}).felt().value);

    const slot = try field(file.value, "storage");
    const keys = try words(try field(slot, "keys"));
    defer allocator.free(keys);
    try expectWord(slot, "value", (try Net.storageKey(try str(try field(slot, "name")), keys)).felt().value);
    try std.testing.expectEqual(@as(u252, 0), (try identifiers.selector("__l1_default__")).value);
    try std.testing.expectError(error.OutOfRange, Net.Address.fromFelt(try Felt.fromInt(1 << 251)));
    try std.testing.expect(Net.Address != identifiers.Network(profiles.starknet_sepolia).Address);
    try std.testing.expect(Net.Address != Net.StorageKey);
}

test "fixture Sierra and segmented CASM hash against an independent implementation" {
    const file = try load(vectors.embed("starknet/rust-oracle.json"));
    defer file.deinit();
    const expected = try field(file.value, "class");
    var sierra = try identifiers.ParsedSierra.parse(allocator, contracts.embed("artifacts/counter-starknet.json"));
    defer sierra.deinit();
    var casm = try identifiers.ParsedCasm.parse(allocator, contracts.embed("artifacts/counter-blake2s.casm"));
    defer casm.deinit();
    try expectWord(expected, "sierra", (try Net.sierraClassHash(sierra.value)).felt().value);
    try expectWord(expected, "poseidon_v1", (try Net.compiledClassHash(casm.value, .poseidon_v1)).felt().value);
    try expectWord(expected, "blake2s_v2", (try Net.compiledClassHash(casm.value, .blake2s_v2)).felt().value);

    var untrusted = casm.value;
    untrusted.segments = .{ .leaf = casm.value.bytecode.len + 1 };
    try std.testing.expectError(error.InvalidSegmentLength, Net.compiledClassHash(untrusted, .poseidon_v1));
    untrusted.segments = .{ .leaf = casm.value.bytecode.len - 1 };
    try std.testing.expectError(error.InvalidSegmentLength, Net.compiledClassHash(untrusted, .blake2s_v2));

    const hash_value = try Net.sierraClassHash(sierra.value);
    var declaration: Transactions.Declare = .{
        .common = .{ .nonce = .zero, .resource_bounds = .{ .legacy_l1 = .{ .max_amount = 0, .max_price_per_unit = 0 } } },
        .sender_address = .zero,
        .class_hash = hash_value,
        .compiled_class_hash = try Net.compiledClassHash(casm.value, .blake2s_v2),
    };
    var broadcast = try declaration.signed(allocator, &.{}, sierra.value);
    defer broadcast.deinit();
    try std.testing.expectEqualStrings(sierra.value.abi, try str(try field(try field(broadcast.value, "contract_class"), "abi")));
    declaration.class_hash = .zero;
    try std.testing.expectError(error.ClassHashMismatch, declaration.signed(allocator, &.{}, sierra.value));
}

test "SNIP-8 V3 broadcast and query digests agree with sequencer vectors" {
    const file = try load(vectors.embed("starknet/sequencer-v3.json"));
    defer file.deinit();
    for (try elements(file.value)) |row| {
        const tx = try field(row, "transaction");
        var entries = tx.object.iterator();
        const entry = entries.next() orelse return error.InvalidFixture;
        const data = entry.value_ptr.object.get("V3") orelse continue;
        const chain = try str(try field(row, "chain_id"));
        if (std.mem.eql(u8, chain, "SN_MAIN")) {
            try verifyTx(profiles.starknet_mainnet, row, entry.key_ptr.*, data);
        } else if (std.mem.eql(u8, chain, "SN_SEPOLIA")) {
            try verifyTx(profiles.starknet_sepolia, row, entry.key_ptr.*, data);
        } else return error.InvalidFixture;
    }
}

fn verifyTx(comptime profile: profiles.Starknet, row: std.json.Value, name: []const u8, data: std.json.Value) !void {
    const Wire = transactions.Wire(profile);
    const Id = identifiers.Network(profile);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const temp = arena.allocator();
    const raw_bounds = try field(data, "resource_bounds");
    const l1 = try parseBound(try field(raw_bounds, "L1_GAS"));
    const l2 = try parseBound(try field(raw_bounds, "L2_GAS"));
    const bounds: transactions.ResourceBounds = if (raw_bounds.object.get("L1_DATA_GAS")) |bound|
        .{ .all = .{ .l1_gas = l1, .l2_gas = l2, .l1_data_gas = try parseBound(bound) } }
    else
        .{ .legacy_l1 = l1 };
    const common: Wire.Common = .{
        .nonce = try Id.Nonce.fromFelt(try word(try field(data, "nonce"))),
        .resource_bounds = bounds,
        .tip = std.math.cast(u64, (try word(try field(data, "tip"))).value) orelse return error.InvalidFixture,
        .paymaster_data = try txWords(temp, data, "paymaster_data"),
        .nonce_data_availability_mode = try mode(try field(data, "nonce_data_availability_mode")),
        .fee_data_availability_mode = try mode(try field(data, "fee_data_availability_mode")),
    };

    if (std.mem.eql(u8, name, "Invoke")) {
        var invoke: Wire.Invoke = .{
            .common = common,
            .sender_address = try Id.Address.fromFelt(try word(try field(data, "sender_address"))),
            .calldata = try txWords(temp, data, "calldata"),
            .account_deployment_data = try txWords(temp, data, "account_deployment_data"),
            .proof_facts = try txWords(temp, data, "proof_facts"),
        };
        try expectWord(row, "transaction_hash", invoke.digest().felt().value);
        invoke.common.version = .query;
        if (row.object.get("only_query_transaction_hash")) |expected| {
            if (expected != .null)
                try std.testing.expectEqual((try word(expected)).value, invoke.digest().felt().value);
        }
        const signature = try txWords(temp, data, "signature");
        var prepared = try invoke.signed(allocator, signature);
        defer prepared.deinit();
        try std.testing.expectEqual(.query, prepared.version);
        try std.testing.expectEqualStrings("0x100000000000000000000000000000003", try str(try field(prepared.value, "version")));
        try std.testing.expectEqual(invoke.proof_facts.len > 0, prepared.value.object.contains("proof_facts"));
        return;
    }
    if (std.mem.eql(u8, name, "Declare")) {
        var declare: Wire.Declare = .{
            .common = common,
            .sender_address = try Id.Address.fromFelt(try word(try field(data, "sender_address"))),
            .class_hash = try Id.ClassHash.fromFelt(try word(try field(data, "class_hash"))),
            .compiled_class_hash = try Id.CompiledClassHash.fromFelt(try word(try field(data, "compiled_class_hash"))),
            .account_deployment_data = try txWords(temp, data, "account_deployment_data"),
        };
        try expectWord(row, "transaction_hash", declare.digest().felt().value);
        declare.common.version = .query;
        try expectWord(row, "only_query_transaction_hash", declare.digest().felt().value);
        return;
    }
    if (!std.mem.eql(u8, name, "DeployAccount")) return error.InvalidFixture;

    var deploy: Wire.DeployAccount = .{
        .common = common,
        .class_hash = try Id.ClassHash.fromFelt(try word(try field(data, "class_hash"))),
        .contract_address_salt = try word(try field(data, "contract_address_salt")),
        .constructor_calldata = try txWords(temp, data, "constructor_calldata"),
    };
    try expectWord(row, "transaction_hash", deploy.digest().felt().value);
    deploy.common.version = .query;
    try expectWord(row, "only_query_transaction_hash", deploy.digest().felt().value);
    var signed = try deploy.signed(allocator, try txWords(temp, data, "signature"));
    defer signed.deinit();
    try std.testing.expectEqualStrings("DEPLOY_ACCOUNT", try str(try field(signed.value, "type")));
}

fn txWords(temp: std.mem.Allocator, tx: std.json.Value, key: []const u8) ![]const Felt {
    const array = tx.object.get(key) orelse return &.{};
    const list = try elements(array);
    const output = try temp.alloc(Felt, list.len);
    for (list, output) |value, *item| item.* = try word(value);
    return output;
}

fn parseBound(value: std.json.Value) !transactions.ResourceBound {
    const amount = (try word(try field(value, "max_amount"))).value;
    const price = (try word(try field(value, "max_price_per_unit"))).value;
    return .{
        .max_amount = std.math.cast(u64, amount) orelse return error.InvalidFixture,
        .max_price_per_unit = std.math.cast(u128, price) orelse return error.InvalidFixture,
    };
}

fn mode(value: std.json.Value) !transactions.DataAvailability {
    const name = try str(value);
    if (std.mem.eql(u8, name, "L1")) return .l1;
    if (std.mem.eql(u8, name, "L2")) return .l2;
    return error.InvalidFixture;
}

fn load(fixture: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, allocator, fixture, .{});
}

fn field(value: std.json.Value, name: []const u8) !std.json.Value {
    if (value != .object) return error.InvalidFixture;
    return value.object.get(name) orelse error.InvalidFixture;
}

fn elements(value: std.json.Value) ![]const std.json.Value {
    return if (value == .array) value.array.items else error.InvalidFixture;
}

fn str(value: std.json.Value) ![]const u8 {
    return if (value == .string) value.string else error.InvalidFixture;
}

fn word(value: std.json.Value) !Felt {
    return Felt.fromHex(try str(value));
}

fn words(value: std.json.Value) ![]Felt {
    const input = try elements(value);
    const output = try allocator.alloc(Felt, input.len);
    errdefer allocator.free(output);
    for (input, output) |item, *out| out.* = try word(item);
    return output;
}

fn expectWord(row: std.json.Value, name: []const u8, actual: u252) !void {
    try std.testing.expectEqual((try word(try field(row, name))).value, actual);
}

test "Stark ECDSA signing, public verification and recovery match the Rust oracle" {
    try std.testing.expectError(error.InvalidPrivateKey, ecdsa.Key.fromSecret(@splat(0)));
    const file = try load(vectors.embed("starknet/rust-oracle.json"));
    defer file.deinit();
    for (try elements(try field(file.value, "ecdsa"))) |fixture| {
        const public_key = (try word(try field(fixture, "public"))).value;
        const message = (try word(try field(fixture, "message"))).value;
        const signature: ecdsa.Signature = .{
            .r = (try word(try field(fixture, "r"))).value,
            .s = (try word(try field(fixture, "s"))).value,
        };
        const v = (try word(try field(fixture, "v"))).value;
        const secret = (try word(try field(fixture, "fixture_private_key"))).bytes();
        var local_key = try ecdsa.Key.fromSecret(secret);
        defer local_key.deinit();
        try std.testing.expectEqual(public_key, local_key.publicKey());
        const deterministic = try local_key.signDeterministic(message);
        try std.testing.expectEqual(signature.r, deterministic.r);
        try std.testing.expectEqual(signature.s, deterministic.s);
        try std.testing.expectEqual(@as(?ecdsa.Parity, if (v == 0) .even else .odd), deterministic.parity);
        const hedged = try local_key.signWithEntropy(message, @splat(0x11));
        try std.testing.expect(hedged.r != signature.r);
        try std.testing.expect(try ecdsa.verify(public_key, message, hedged));
        try std.testing.expect(try ecdsa.verify(public_key, message, signature));
        try std.testing.expect(!(try ecdsa.verify(public_key, message + 1, signature)));
        try std.testing.expectEqual(public_key, try ecdsa.recover(message, signature, if (v == 0) .even else .odd));
        try std.testing.expectError(error.InvalidPublicKey, ecdsa.verify(@intCast(hash.modulus), message, signature));
        try std.testing.expectError(error.InvalidMessageHash, ecdsa.verify(public_key, 1 << 251, signature));
        try std.testing.expectError(error.InvalidR, ecdsa.verify(public_key, message, .{ .r = 0, .s = signature.s }));
    }
}

const std = @import("std");
const starknet = @import("root.zig");
const selector = @import("starknet-identifiers").selector;

const Net = starknet.Client(starknet.profiles.starknet_devnet);
const Id = Net.Identifiers;
const Felt = starknet.Felt;
const Compat = starknet.Client(starknet.profiles.perseverance_devnet);
const strk_address = Felt.fromInt(0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d) catch unreachable;
const strk = Compat.Address.fromFelt(strk_address) catch unreachable;
const unfunded = Compat.Address.fromFelt(Felt.fromSmall(0x123)) catch unreachable;
const balance_of = entrypoint("balanceOf");

fn entrypoint(comptime name: []const u8) Felt {
    @setEvalBranchQuota(10_000);
    return selector(name) catch unreachable;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len >= 2 and std.mem.eql(u8, args[1], "--perseverance")) {
        if (args.len != 4) return error.ExpectedPerseveranceUrlAndAccount;
        try checkPerseverance(io, allocator, args[2], try Compat.Address.fromHex(args[3]));
        return;
    }
    if (args.len == 2) {
        const transaction = fixtureInvoke(try Id.Address.fromHex(args[1]), false);
        var digest_buffer: [128]u8 = undefined;
        var digest_output = std.Io.File.stdout().writer(io, &digest_buffer);
        try digest_output.interface.print("0x{x}\n", .{transaction.digest().felt().value});
        try digest_output.interface.flush();
        return;
    }
    if (args.len != 6 and args.len != 8) return error.ExpectedUrlAccountMintHashStorageAndBalance;
    const account = try Id.Address.fromHex(args[2]);
    const mint_hash = try Id.TransactionHash.fromHex(args[3]);
    const expected_storage = try Felt.fromHex(args[4]);
    const expected_balance = try Felt.fromHex(args[5]);
    var http = try starknet.Http.init(io, allocator, args[1]);
    defer http.deinit();
    var provider = try Net.open(allocator, http.transport());
    defer provider.deinit();
    try expectMainnetRefused(allocator, http.transport());
    try checkState(&provider, account, expected_storage, expected_balance);
    try checkMint(io, &provider, mint_hash);
    try checkSimulations(allocator, &provider, account);
    if (args.len == 8) {
        try checkSignedInvoke(io, &provider, account, .{ try Felt.fromHex(args[6]), try Felt.fromHex(args[7]) });
    }

    var buffer: [2048]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buffer);
    try stdout.interface.print("stock devnet RPC 0.{d}.{d}: chain, head, nonce, storage, class, call, receipt, events, estimate and simulation passed\n", .{
        provider.rpc_version.minor,
        provider.rpc_version.patch,
    });
    try stdout.interface.flush();
}

fn expectMainnetRefused(allocator: std.mem.Allocator, transport: starknet.Transport) !void {
    const Mainnet = starknet.Client(starknet.profiles.starknet_mainnet);
    if (Mainnet.open(allocator, transport)) |instance| {
        var client = instance;
        client.deinit();
        return error.MismatchedNetworkAccepted;
    } else |err| {
        if (err != error.ChainIdMismatch) return err;
    }
}

fn checkState(provider: *Net, account: Id.Address, expected_storage: Felt, expected_balance: Felt) !void {
    const at = try provider.blockHashAndNumber();
    if (at.block_number == 0 or (try provider.blockNumber()) != at.block_number) return error.UnexpectedTip;
    const block_id: Net.BlockId = .{ .hash = at.block_hash };
    var block = try provider.getBlock(block_id);
    defer block.deinit();
    if (block.value.block_number != at.block_number or block.value.transaction_hashes.len == 0)
        return error.MissingHeadTransactions;

    const nonce = try provider.getNonce(.pending, account);
    if (nonce.felt().value != 0) return error.WrongAccountNonce;
    const stored = try provider.getStorageAt(block_id, account, .zero);
    if (stored.value != expected_storage.value) return error.WrongStorageValue;
    const class_hash = try provider.getClassHashAt(.latest, account);
    var class = try provider.getClass(.latest, class_hash);
    defer class.deinit();
    var class_at = try provider.getClassAt(.latest, account);
    defer class_at.deinit();
    switch (class.value) {
        .sierra => |sierra| {
            if (sierra.sierra_program.len == 0 or class_at.value != .sierra)
                return error.WrongClass;
        },
        else => return error.ExpectedSierraAccount,
    }

    // Starknet Sepolia's STRK token and ERC20 balanceOf selector.
    const token = try Id.Address.fromFelt(strk_address);
    var balance = try provider.call(block_id, .{ .to = token, .selector = balance_of, .calldata = &.{account.felt()} });
    defer balance.deinit();
    const returned = balance.value.values;
    if (returned.len != 2 or returned[0].value != expected_balance.value or returned[1].value != 0)
        return error.WrongTokenBalance;
}

fn checkMint(io: std.Io, provider: *Net, hash: Id.TransactionHash) !void {
    var receipt = try provider.waitForTransaction(io, hash, .{ .max_polls = 3 });
    defer receipt.deinit();
    if (receipt.value.execution_status != .SUCCEEDED or receipt.value.events.len == 0)
        return error.MintDidNotSucceed;
    const height = receipt.value.block_number orelse return error.MintNotIncluded;
    var page = try provider.getEvents(.{
        .from_block = .{ .number = height },
        .to_block = .{ .number = height },
        .chunk_size = 1,
    });
    defer page.deinit();
    if (page.value.events.len != 1 or page.value.events[0].transaction_hash.felt().value != hash.felt().value)
        return error.EventMissing;
    if (page.value.continuation_token) |token| {
        var next = try provider.getEvents(.{
            .from_block = .{ .number = height },
            .to_block = .{ .number = height },
            .chunk_size = 1,
            .continuation_token = token,
        });
        defer next.deinit();
        if (next.value.events.len != 1) return error.EventPageMissing;
    }
}

fn fixtureInvoke(address: Id.Address, query: bool) Net.Transaction.Invoke {
    const bound: Net.ResourceBound = .{ .max_amount = 0x1000000, .max_price_per_unit = 0x10000000000 };
    return .{
        .common = .{
            .version = if (query) .query else .broadcast,
            .nonce = .zero,
            .resource_bounds = .{ .all = .{ .l1_gas = bound, .l1_data_gas = bound, .l2_gas = bound } },
        },
        .sender_address = address,
        .calldata = &.{.zero},
    };
}

fn checkSimulations(allocator: std.mem.Allocator, provider: *Net, address: Id.Address) !void {
    var query = try fixtureInvoke(address, true).signed(allocator, &.{});
    defer query.deinit();
    const requests = [_]Net.Broadcast{.fromSigned(&query)};
    var estimates = provider.estimateFee(.latest, &requests, &.{.SKIP_VALIDATE}) catch |err| return report(provider, err);
    defer estimates.deinit();
    if (estimates.value.len != 1 or estimates.value[0].overall_fee.value == 0)
        return error.InvalidFeeEstimate;
    var simulation = provider.simulateTransactions(.latest, &requests, &.{ .SKIP_VALIDATE, .SKIP_FEE_CHARGE }) catch |err|
        return report(provider, err);
    defer simulation.deinit();
    if (simulation.value.len != 1 or simulation.value[0].transaction_trace != .object)
        return error.InvalidSimulation;
}

fn checkSignedInvoke(io: std.Io, provider: *Net, address: Id.Address, signature: [2]Felt) !void {
    const transaction = fixtureInvoke(address, false);
    var signed = try transaction.signed(provider.allocator, &signature);
    defer signed.deinit();
    const result = provider.submitSigned(&signed) catch |err| return report(provider, err);
    var receipt = try provider.waitForTransaction(io, result.invoke.transaction_hash, .{ .max_polls = 5 });
    defer receipt.deinit();
    if (receipt.value.execution_status != .SUCCEEDED or (try provider.getNonce(.latest, address)).felt().value != 1)
        return error.SignedInvokeDidNotSucceed;
    std.log.info("stock devnet accepted the SDK V3 signed Invoke at hash 0x{x}", .{result.invoke.transaction_hash.felt().value});
}

fn report(provider: *Net, err: anyerror) anyerror {
    if (provider.lastRpcError()) |remote| std.log.err("RPC {d}: {s}", .{ remote.code, remote.message });
    return err;
}

fn checkPerseverance(io: std.Io, allocator: std.mem.Allocator, base: []const u8, account: Compat.Address) !void {
    const tested_versions = [_]struct { minor: u8, patch: u8 }{ .{ .minor = 9, .patch = 0 }, .{ .minor = 10, .patch = 2 } };
    for (tested_versions) |version| {
        const url = try std.fmt.allocPrint(allocator, "{s}/rpc/v0_{d}", .{ base, version.minor });
        defer allocator.free(url);
        var http = try starknet.Http.init(io, allocator, url);
        defer http.deinit();
        var client = try Compat.open(allocator, http.transport());
        defer client.deinit();
        try expectMainnetRefused(allocator, http.transport());
        if (client.rpc_version.minor != version.minor or client.rpc_version.patch != version.patch)
            return error.UnexpectedRpcVersion;
        const tip = try client.blockHashAndNumber();
        const block_id: Compat.BlockId = .{ .hash = tip.block_hash };
        var block = try client.getBlock(block_id);
        defer block.deinit();
        if (block.value.block_number != tip.block_number) return error.UnexpectedTip;
        const genesis: Compat.BlockId = .{ .number = 0 };
        var genesis_block = try client.getBlock(genesis);
        defer genesis_block.deinit();
        if (genesis_block.value.block_number != 0) return error.WrongPerseveranceGenesis;
        const class_hash = try client.getClassHashAt(genesis, strk);
        var class = try client.getClass(genesis, class_hash);
        defer class.deinit();
        const genesis_balance = try readPerseveranceBalance(&client, genesis, account);
        if (genesis_balance.value == 0 or (try client.getNonce(genesis, account)).felt().value != 0)
            return error.WrongPerseveranceGenesis;
        if ((try readPerseveranceBalance(&client, genesis, unfunded)).value != 0)
            return error.UnexpectedGenesisReceiverBalance;
        if ((try client.getNonce(.pending, account)).felt().value != 0 or
            (try client.getNonce(block_id, account)).felt().value != 0) return error.WrongPerseveranceNonce;
        const receiver_balance = try readPerseveranceBalance(&client, block_id, unfunded);
        if (receiver_balance.value != 0) return error.UnexpectedReceiverBalance;
        std.log.info("starknet-node devnet RPC 0.{d}.{d}: MADARA_DEVNET handshake, block, nonce, STRK class, storage and call passed", .{ version.minor, version.patch });
    }
}

fn readPerseveranceBalance(client: *Compat, at: Compat.BlockId, account: Compat.Address) !Felt {
    const storage_key = try Compat.Identifiers.storageKey("ERC20_balances", &.{account.felt()});
    const stored = try client.getStorageAt(at, strk, storage_key);
    var balance = try client.call(at, .{ .to = strk, .selector = balance_of, .calldata = &.{account.felt()} });
    defer balance.deinit();
    const values = balance.value.values;
    if (values.len != 2 or values[0].value != stored.value or values[1].value != 0) return error.WrongPerseveranceBalanceStorage;
    return stored;
}

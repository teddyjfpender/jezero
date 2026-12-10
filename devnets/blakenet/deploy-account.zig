//! Fund, install, and use a P-256 account on a fresh loopback validator.
const std = @import("std");
const sz = @import("starknet_zig");
const options = @import("example_options");

const genesis = blk: {
    var id: [48]u8 = undefined;
    _ = std.fmt.hexToBytes(&id, options.genesis) catch @compileError("invalid genesis hex");
    break :blk id;
};
const Net = sz.Network(sz.profiles.blakenet(std.meta.stringToEnum(sz.Suite, options.suite).?, genesis));
const one_strk = 1_000_000_000_000_000_000;
const funding = 3 * one_strk;
const package_limit = 16 * 1024 * 1024;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 6 or args[2].len != 96) return error.InvalidInvocation;
    var authority: [48]u8 = undefined;
    _ = try std.fmt.hexToBytes(&authority, args[2]);
    const cwd = std.Io.Dir.cwd();
    const account_source = try cwd.readFileAlloc(io, args[3], allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(account_source);

    var http = try sz.Http.init(io, allocator, args[1]);
    defer http.deinit();
    var provider = try Net.Provider.open(allocator, http.transport(), authority);
    defer provider.deinit();
    errdefer if (provider.lastRpcError()) |remote| std.log.err("RPC {d}: {s}", .{ remote.code, remote.message });

    const source = Net.sourceId(account_source);
    // Public fixture keys. Only the temporary chain funds these accounts.
    var funder_key = try developmentKey(1);
    defer funder_key.deinit();
    var funder_local: Net.Account.LocalP256 = .{ .key = &funder_key, .io = io };
    const funder: Net.ConnectedAccount = .{
        .provider = &provider,
        .address = accountAddress(source, .zero, &funder_local.constructor()),
        .signer = funder_local.signer(),
    };
    var new_key = try developmentKey(2);
    defer new_key.deinit();
    var new_local: Net.Account.LocalP256 = .{ .key = &new_key, .io = io };
    const constructor = new_local.constructor();
    const salt = sz.Felt.fromSmall(7);
    const account: Net.ConnectedAccount = .{
        .provider = &provider,
        .address = accountAddress(source, salt, &constructor),
        .signer = new_local.signer(),
    };

    const token = try Net.ContractAddress.fromBytes((try sz.Felt.fromHex("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d")).bytes());
    const recipient = sz.Felt.fromSmall(0x902);
    const initial = try provider.getHead();
    if (initial.height != 0) return error.UnexpectedGenesis;
    try expectAccount(&provider, initial, account.address, null);
    try expectBalance(&provider, initial, token, account.address.felt(), 0);
    try expectBalance(&provider, initial, token, recipient, 0);

    const fund = try transfer(funder, token, account.address.felt(), funding, 0);
    const funded = try confirmedHead(&provider, io, fund.id, "Invoke", 1, null);
    try expectAccount(&provider, funded.head, account.address, null);
    try expectAccount(&provider, funded.head, funder.address, .{ .source = source, .nonce = 1 });
    try expectBalance(&provider, funded.head, token, account.address.felt(), funding);
    std.log.info("funded undeployed account {x} with 3 STRK at height 1", .{&account.address.bytes});

    const deployment = account.deployAccount(source, salt, &constructor, transactionOptions(0)) catch |err| {
        if (provider.lastRpcError()) |remote| std.log.err("DeployAccount RPC {d}: {s}", .{ remote.code, remote.message });
        const after = try provider.getHead();
        if (after.height != funded.head.height or !std.mem.eql(u8, &after.decision.bytes, &funded.head.decision.bytes))
            return error.RejectedDeployAccountChangedHead;
        try expectAccount(&provider, after, account.address, null);
        try expectBalance(&provider, after, token, account.address.felt(), funding);
        return err;
    };
    const installed = try confirmedHead(&provider, io, deployment.id, "DeployAccount", 2, account.address);
    try expectAccount(&provider, installed.head, account.address, .{ .source = source, .nonce = 1 });
    const after_deploy_fees = try std.math.sub(u256, funding, installed.fee);
    try expectBalance(&provider, installed.head, token, account.address.felt(), after_deploy_fees);

    const spend = try transfer(account, token, recipient, one_strk, 1);
    const spent = try confirmedHead(&provider, io, spend.id, "Invoke", 3, null);
    try expectAccount(&provider, spent.head, account.address, .{ .source = source, .nonce = 2 });
    try expectBalance(&provider, spent.head, token, recipient, one_strk);
    try expectBalance(&provider, spent.head, token, account.address.felt(), try std.math.sub(u256, after_deploy_fees, try std.math.add(u256, one_strk, spent.fee)));

    const slot = Net.slot("ERC20_balances", &.{recipient});
    const witness = try provider.getStorageProof(spent.head, token, &.{slot});
    defer allocator.free(witness);
    const package = try provider.getBlockData(spent.head, .package, package_limit);
    defer allocator.free(package);
    try cwd.writeFile(io, .{ .sub_path = args[4], .data = witness });
    try cwd.writeFile(io, .{ .sub_path = args[5], .data = package });
    var buffer: [256]u8 = undefined;
    var output = std.Io.File.stdout().writer(io, &buffer);
    try output.interface.print("{d} {x} {x} {x}\n", .{ spent.head.height, &spent.head.decision.bytes, &token.bytes, &slot.bytes });
    try output.interface.flush();
}

fn developmentKey(last: u8) !sz.P256Key {
    var secret: [32]u8 = @splat(0);
    secret[31] = last;
    return sz.P256Key.fromSecret(secret);
}

fn accountAddress(source: Net.SourceId, salt: sz.Felt, constructor: []const sz.Felt) Net.Address {
    return Net.addressOf(.{ .deployer = .zero, .source = source, .salt = salt, .constructor = constructor });
}

fn transfer(account: Net.ConnectedAccount, token: Net.ContractAddress, beneficiary: sz.Felt, amount: u256, nonce: u64) !Net.Provider.Submission {
    const calldata = [1]sz.Felt{beneficiary} ++ sz.U256.fromInt(amount).calldata();
    return account.execute(&.{Net.Account.Call.named(token, "transfer", &calldata)}, transactionOptions(nonce));
}

fn transactionOptions(nonce: u64) Net.ConnectedAccount.Options {
    return .{ .nonce = sz.Felt.fromSmall(nonce), .bounds = .{
        .l1_gas = .{ .amount = 60_000, .price = 10_000 },
        .l1_data_gas = .{ .amount = 60_000, .price = 60_000 },
        .l2_gas = .{ .amount = 10_000_000_000, .price = 10_000_000 },
    } };
}

const ExpectedAccount = struct { source: Net.SourceId, nonce: u64 };

fn checkpoint(head: Net.Provider.Head) Net.StateProof.Checkpoint {
    return .{ .height = head.height, .root = head.root.bytes };
}

fn expectAccount(provider: *Net.Provider, head: Net.Provider.Head, address: Net.Address, expected: ?ExpectedAccount) !void {
    const proof = try provider.getVerifiedStorage(head, checkpoint(head), Net.contractAddress(address), &.{.zero});
    defer proof.deinit(provider.allocator);
    if (expected) |account| {
        const owner = proof.owner orelse return error.AccountNotDeployed;
        if (!std.mem.eql(u8, &owner.class_id.bytes, &account.source.bytes)) return error.WrongAccountClass;
        if (owner.nonce.value != account.nonce) return error.WrongAccountNonce;
    } else if (proof.owner != null) return error.AccountAlreadyDeployed;
}

fn expectBalance(provider: *Net.Provider, head: Net.Provider.Head, token: Net.ContractAddress, beneficiary: sz.Felt, amount: u256) !void {
    const slot = Net.slot("ERC20_balances", &.{beneficiary});
    const high_slot = try Net.StorageSlot.fromBytes((try sz.Felt.fromInt(slot.felt().value + 1)).bytes());
    const proof = try provider.getVerifiedStorage(head, checkpoint(head), token, &.{ slot, high_slot });
    defer proof.deinit(provider.allocator);
    for (proof.values, sz.U256.fromInt(amount).calldata()) |actual, expected| {
        if ((actual orelse sz.Felt.zero).value != expected.value) return error.WrongBalance;
    }
}

const Confirmed = struct { head: Net.Provider.Head, fee: u256 };

fn confirmedHead(provider: *Net.Provider, io: std.Io, id: Net.Transaction.Digest, kind: []const u8, height: u64, deployed: ?Net.Address) !Confirmed {
    var status = try provider.waitForTransaction(io, id, .{});
    defer status.deinit();
    const included = status.value.included;
    if (included.height != height) return error.WrongReceiptHeight;
    if (try included.revertReason()) |reason| {
        std.log.err("{s} reverted with {s}", .{ kind, reason });
        return error.TransactionReverted;
    }
    const receipt = try field(try field(included.receipt, "execution"), kind);
    if (deployed) |address| {
        const returned = try feltField(receipt, "contract_address");
        if (returned.value != address.felt().value) return error.WrongDeploymentAddress;
    }
    const fee = try feltField(try field(receipt, "actual_fee"), "amount");
    const head = try provider.getHead();
    if (head.height != height or !std.mem.eql(u8, &head.decision.bytes, &included.decision.bytes))
        return error.HeadDoesNotMatchReceipt;
    return .{ .head = head, .fee = fee.value };
}

fn field(value: std.json.Value, name: []const u8) !std.json.Value {
    if (value != .object) return error.InvalidReceipt;
    return value.object.get(name) orelse error.InvalidReceipt;
}

fn feltField(value: std.json.Value, name: []const u8) !sz.Felt {
    const item = try field(value, name);
    if (item != .string) return error.InvalidReceipt;
    return sz.Felt.fromHex(item.string);
}

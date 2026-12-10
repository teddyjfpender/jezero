const std = @import("std");
const sz = @import("root.zig");
const Net = sz.Network(sz.profiles.starknet_devnet);
const Compat = sz.Network(sz.profiles.perseverance_devnet);
const Felt = sz.Felt;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 6 and std.mem.eql(u8, args[1], "--perseverance")) {
        try checkPerseveranceCounter(io, allocator, args[2], args[3], args[4], args[5]);
        return;
    }
    if (args.len != 4 and args.len != 6) return error.ExpectedUrlAddressAndPublicKey;
    try checkStock(io, allocator, args[1..]);
}

fn fixtureKey(io: std.Io, allocator: std.mem.Allocator) !sz.StarknetKey {
    var input_buffer: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &input_buffer);
    var stdin = std.Io.File.stdin().reader(io, &input_buffer);
    const secret = try stdin.interface.allocRemaining(allocator, .limited(128));
    defer {
        std.crypto.secureZero(u8, secret);
        allocator.free(secret);
    }
    return sz.StarknetKey.fromSecret((try Felt.fromHex(std.mem.trim(u8, secret, "\r\n"))).bytes());
}

fn checkStock(io: std.Io, allocator: std.mem.Allocator, args: []const []const u8) !void {
    const address = try Net.Address.fromHex(args[1]);
    const public_key = try Felt.fromHex(args[2]);
    var key = try fixtureKey(io, allocator);
    defer key.deinit();
    if (key.publicKey() != public_key.value) return error.WrongFixtureKey;

    var http = try sz.Http.init(io, allocator, args[0]);
    defer http.deinit();
    var provider = try Net.Provider.open(allocator, http.transport());
    defer provider.deinit();
    var signer: Net.ConnectedAccount.LocalStark = .{ .key = &key, .io = io };
    const account: Net.ConnectedAccount = .{
        .provider = &provider,
        .address = address,
        .encoding = .cairo_1,
        .signer = signer.signer(),
    };
    try checkAccount(io, account, public_key);
    if (args.len == 5) try checkCounter(Net, io, account, Net.ConnectedAccount.udc_modern, args[3], args[4]);
}

fn checkPerseveranceCounter(io: std.Io, allocator: std.mem.Allocator, url: []const u8, account_hex: []const u8, sierra: []const u8, casm: []const u8) !void {
    const address = try Compat.Address.fromHex(account_hex);
    var key = try fixtureKey(io, allocator);
    defer key.deinit();
    var http = try sz.Http.init(io, allocator, url);
    defer http.deinit();
    var provider = try Compat.Provider.open(allocator, http.transport());
    defer provider.deinit();
    var public_key = try provider.call(.latest, .{ .to = address, .selector = sz.selector("get_public_key") });
    defer public_key.deinit();
    if (public_key.value.values.len != 1 or public_key.value.values[0].value != key.publicKey()) return error.WrongFixtureKey;
    var signer: Compat.ConnectedAccount.LocalStark = .{ .key = &key, .io = io };
    try checkCounter(Compat, io, .{
        .provider = &provider,
        .address = address,
        .encoding = .cairo_1,
        .signer = signer.signer(),
    }, Compat.ConnectedAccount.udc_legacy, sierra, casm);
}

fn checkAccount(io: std.Io, account: Net.ConnectedAccount, public_key: Felt) !void {
    const options = fixtureOptions(Net);
    const provider = account.provider;
    const first_nonce = try provider.getNonce(.latest, account.address);
    const quote = account.estimateFee(.pending, &.{}, options) catch |err| return report(provider, err);
    if (quote.overall_fee.value == 0) return error.WrongFee;
    const sent = account.execute(&.{}, options) catch |err| return report(provider, err);
    var receipt = try provider.waitForTransaction(io, sent.transaction_hash, .{ .max_polls = 5 });
    defer receipt.deinit();
    if (receipt.value.execution_status != .SUCCEEDED) return error.InvokeReverted;
    const class = try provider.getClassHashAt(.latest, account.address);
    const udc = Net.ConnectedAccount.udc_modern;
    const deployment = account.deploy(udc, class, Felt.fromSmall(2431), &.{public_key}, true, options) catch |err|
        return report(provider, err);
    var deploy_receipt = try provider.waitForTransaction(io, deployment.transaction_hash, .{ .max_polls = 5 });
    defer deploy_receipt.deinit();
    if (deploy_receipt.value.execution_status != .SUCCEEDED) {
        std.log.err("UDC execution reverted: {s}", .{deploy_receipt.value.revert_reason orelse "unknown"});
        return error.UdcInvokeReverted;
    }
    if ((try provider.getClassHashAt(.latest, deployment.address)).felt().value != class.felt().value)
        return error.WrongDeployedClass;
    const event_selector = sz.selector("ContractDeployed");
    for (deploy_receipt.value.events) |event| {
        if (event.from_address.felt().value == udc.address.felt().value and event.keys.len > 0 and
            event.keys[0].value == event_selector.value and event.data.len > 0 and event.data[0].value == deployment.address.felt().value)
            break;
    } else return error.DeploymentEventMissing;
    if ((try provider.getNonce(.latest, account.address)).felt().value != first_nonce.felt().value + 2)
        return error.WrongAccountNonce;
    std.log.info("connected account estimated, signed and executed an Invoke and deployed through the UDC at 0x{x}", .{deployment.address.felt().value});
    try checkDeployAccount(io, account, class, public_key, options);
}

fn fixtureOptions(comptime Chain: type) Chain.ConnectedAccount.Options {
    const bound: Chain.Provider.ResourceBound = .{ .max_amount = 0x1000000, .max_price_per_unit = 0x10000000000 };
    return .{ .resource_bounds = .{ .all = .{ .l1_gas = bound, .l1_data_gas = bound, .l2_gas = bound } } };
}

fn checkDeployAccount(io: std.Io, donor: Net.ConnectedAccount, class: Net.ClassHash, public_key: Felt, options: Net.ConnectedAccount.Options) !void {
    const provider = donor.provider;
    const salt = Felt.fromSmall(2432);
    const constructor = [_]Felt{public_key};
    const address = Net.contractAddress(.zero, salt, class, &constructor);
    const amount = sz.U256.fromInt(100_000_000_000_000_000_000);
    const token: Net.Erc20 = .{ .address = try Net.Address.fromHex("0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d") };
    const before = try token.balanceOf(provider, address, .latest);
    if (before.low != 0 or before.high != 0) return error.ExpectedUnfundedDeploymentAddress;
    const transfer = token.transfer(donor, address, amount, options) catch |err| return report(provider, err);
    var transfer_receipt = try provider.waitForTransaction(io, transfer.transaction_hash, .{ .max_polls = 5 });
    defer transfer_receipt.deinit();
    if (transfer_receipt.value.execution_status != .SUCCEEDED) return error.PrefundReverted;
    for (transfer_receipt.value.events) |event| {
        const decoded = try token.decodeTransfer(event) orelse continue;
        if (decoded.from.felt().value == donor.address.felt().value and decoded.to.felt().value == address.felt().value and
            std.meta.eql(decoded.amount, amount)) break;
    } else return error.ExpectedErc20TransferEvent;
    if (!std.meta.eql(try token.balanceOf(provider, address, .latest), amount)) return error.WrongFundedBalance;

    const account: Net.ConnectedAccount = .{
        .provider = provider,
        .address = address,
        .encoding = .cairo_1,
        .signer = donor.signer,
    };
    const deployed = account.deployAccount(class, salt, &constructor, options) catch |err| return report(provider, err);
    var receipt = try provider.waitForTransaction(io, deployed.transaction_hash, .{ .max_polls = 5 });
    defer receipt.deinit();
    if (receipt.value.execution_status != .SUCCEEDED) return error.DeployAccountReverted;
    if ((try provider.getClassHashAt(.latest, address)).felt().value != class.felt().value)
        return error.WrongDeployedClass;
    if ((try provider.getNonce(.latest, address)).felt().value != 1) return error.WrongAccountNonce;
    if (receipt.value.actual_fee.amount.value > amount.low) return error.DeployAccountFeeOutOfRange;
    const remaining = try token.balanceOf(provider, address, .latest);
    if (remaining.high != 0 or remaining.low != amount.low - @as(u128, @intCast(receipt.value.actual_fee.amount.value)))
        return error.DeployAccountFeeBalanceMismatch;
    std.log.info("SDK ERC20 prefund, Transfer event, V3 DeployAccount and charged balance passed at 0x{x}", .{address.felt().value});
}

fn checkCounter(comptime Chain: type, io: std.Io, account: Chain.ConnectedAccount, udc: Chain.ConnectedAccount.Udc, sierra_path: []const u8, casm_path: []const u8) !void {
    const provider = account.provider;
    const allocator = provider.allocator;
    const sierra_bytes = try std.Io.Dir.cwd().readFileAlloc(io, sierra_path, allocator, .limited(8 * 1024 * 1024));
    defer allocator.free(sierra_bytes);
    const casm_bytes = try std.Io.Dir.cwd().readFileAlloc(io, casm_path, allocator, .limited(8 * 1024 * 1024));
    defer allocator.free(casm_bytes);
    var sierra = try Chain.ParsedSierra.parse(allocator, sierra_bytes);
    defer sierra.deinit();
    var casm = try Chain.ParsedCasm.parse(allocator, casm_bytes);
    defer casm.deinit();
    const options = fixtureOptions(Chain);
    const compiled = try Chain.compiledClassHash(casm.value, .blake2s_v2);
    const udc_class = try provider.getClassHashAt(.latest, udc.address);
    var declaration_options = options;
    declaration_options.resource_bounds.all.l2_gas.max_amount = 1 << 28;
    const declaration = account.declare(sierra.value, compiled, declaration_options) catch |err| return report(provider, err);
    var declared = try provider.waitForTransaction(io, declaration.transaction_hash, .{ .max_polls = 5 });
    defer declared.deinit();
    if (declared.value.execution_status != .SUCCEEDED) return error.DeclarationReverted;
    var class = try provider.getClass(.latest, declaration.class_hash);
    defer class.deinit();
    if (class.value != .sierra or class.value.sierra.sierra_program.len != sierra.value.bytecode.len)
        return error.WrongDeclaredClass;
    for (class.value.sierra.sierra_program, sierra.value.bytecode) |expected, actual| {
        if (expected.value != actual.value) return error.WrongDeclaredClass;
    }
    const deployment = account.deploy(udc, declaration.class_hash, Felt.fromSmall(2433), &.{}, false, options) catch |err|
        return report(provider, err);
    var deployed = try provider.waitForTransaction(io, deployment.transaction_hash, .{ .max_polls = 5 });
    defer deployed.deinit();
    if (deployed.value.execution_status != .SUCCEEDED) {
        std.log.err("counter deployment reverted: {s}", .{deployed.value.revert_reason orelse "unknown"});
        return error.DeploymentReverted;
    }
    if ((try provider.getClassHashAt(.latest, deployment.address)).felt().value != declaration.class_hash.felt().value)
        return error.WrongDeployedClass;
    const calls = [_]Chain.Call{
        .{ .to = deployment.address, .selector = sz.selector("increment"), .calldata = &.{Felt.fromSmall(7)} },
        .{ .to = deployment.address, .selector = sz.selector("increment_and_revert"), .calldata = &.{Felt.fromSmall(3)} },
    };
    const increment = account.execute(calls[0..1], options) catch |err| return report(provider, err);
    var accepted = try provider.waitForTransaction(io, increment.transaction_hash, .{ .max_polls = 5 });
    defer accepted.deinit();
    if (accepted.value.execution_status != .SUCCEEDED) return error.CounterIncrementReverted;
    for (accepted.value.events) |event| {
        if (event.from_address.felt().value == deployment.address.felt().value and event.keys.len == 1 and
            event.keys[0].value == sz.selector("Incremented").value and event.data.len == 2 and
            event.data[0].value == 7 and event.data[1].value == 7) break;
    } else return error.CounterEventMissing;
    const increment_revert = account.execute(calls[1..2], options) catch |err| return report(provider, err);
    var reverted = try provider.waitForTransaction(io, increment_revert.transaction_hash, .{ .max_polls = 5 });
    defer reverted.deinit();
    if (reverted.value.execution_status != .REVERTED or reverted.value.revert_reason == null)
        return error.CounterRevertMissing;
    const slot = try Chain.storageKey("value", &.{});
    const storage = try provider.getStorageAt(.latest, deployment.address, slot);
    var result = try provider.call(.latest, .{ .to = deployment.address, .selector = sz.selector("get") });
    defer result.deinit();
    if (storage.value != 7 or result.value.values.len != 1 or result.value.values[0].value != 7)
        return error.CounterRollbackMismatch;
    std.log.info("SDK V3 Declare 0x{x} installed class 0x{x}, BLAKE2s V2 compiled hash 0x{x}", .{ declaration.transaction_hash.felt().value, declaration.class_hash.felt().value, compiled.felt().value });
    std.log.info("{s} UDC class 0x{x} at 0x{x} deployed counter 0x{x}. Event, revert, storage and contract read passed", .{
        @tagName(udc.interface), udc_class.felt().value, udc.address.felt().value, deployment.address.felt().value,
    });
}

fn report(provider: anytype, err: anyerror) anyerror {
    if (provider.lastRpcError()) |remote| {
        std.log.err("RPC {d}: {s}", .{ remote.code, remote.message });
        if (remote.data) |data| {
            const json = std.json.Stringify.valueAlloc(provider.allocator, data, .{}) catch return err;
            defer provider.allocator.free(json);
            std.log.err("RPC details: {s}", .{json});
        }
    }
    return err;
}

const std = @import("std");
const sz = @import("jezero");
const options = @import("example_options");

const genesis = blk: {
    var id: [48]u8 = undefined;
    _ = std.fmt.hexToBytes(&id, options.genesis) catch @compileError("invalid genesis hex");
    break :blk id;
};
const Net = sz.Network(sz.profiles.blakenet(std.meta.stringToEnum(sz.Suite, options.suite).?, genesis));

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buffer);
    const out = &stdout.interface;
    if (args.len == 3 and std.mem.eql(u8, args[1], "slot")) {
        const slot = Net.slot(args[2], &.{});
        try out.print("0x{x}\n", .{&slot.bytes});
        return out.flush();
    }
    if (args.len == 3 and std.mem.eql(u8, args[1], "fixture-address")) {
        const source = try std.Io.Dir.cwd().readFileAlloc(io, args[2], allocator, .limited(4 * 1024 * 1024));
        defer allocator.free(source);
        var key = try fixtureKey();
        defer key.deinit();
        const local = Net.Account.LocalP256{ .key = &key, .io = io };
        const address = accountAddress(source, local.constructor());
        try out.print("0x{x}\n", .{&address.bytes});
        return out.flush();
    }
    if (args.len < 4) return error.ExpectedCommandUrlAndAuthority;
    if (args[3].len != 96) return error.InvalidAuthority;
    var authority: [48]u8 = undefined;
    _ = try std.fmt.hexToBytes(&authority, args[3]);
    var http = try sz.Http.init(io, allocator, args[2]);
    defer http.deinit();
    var provider = try Net.Provider.open(allocator, http.transport(), authority);
    defer provider.deinit();
    if (std.mem.eql(u8, args[1], "head") and args.len == 4) {
        const head = try provider.getHead();
        try out.print("height={d} decision={x}\n", .{ head.height, &head.decision.bytes });
    } else if (std.mem.eql(u8, args[1], "fixture-certified-head") and args.len == 8) {
        const cwd = std.Io.Dir.cwd();
        const native = try cwd.readFileAlloc(io, args[4], allocator, .limited(1024 * 1024));
        defer allocator.free(native);
        const consensus = try cwd.readFileAlloc(io, args[5], allocator, .limited(1024 * 1024));
        defer allocator.free(consensus);
        const owner = try Net.ContractAddress.fromBytes((try sz.Felt.fromHex(args[6])).bytes());
        const slot = try Net.StorageSlot.fromBytes((try sz.Felt.fromHex(args[7])).bytes());
        const decided = try provider.getCertifiedHead(.{ .native = native, .consensus = consensus });
        const verified = try provider.getVerifiedStorage(decided.head, decided.checkpoint, owner, &.{slot});
        defer verified.deinit(allocator);
        if ((verified.values[0] orelse return error.CounterStorageAbsent).value != 17) return error.WrongCounter;
        try out.print("{d} {x} {x}\n", .{ decided.checkpoint.height, &decided.head.decision.bytes, &decided.checkpoint.root });
    } else if (std.mem.eql(u8, args[1], "fixture-genesis-proof") and args.len == 6) {
        const head = try provider.getHead();
        if (head.height != 0) return error.ExpectedGenesisHead;
        const token = try feeToken();
        const sender = try sz.Felt.fromHex(args[4]);
        const slot = Net.slot("ERC20_balances", &.{sender});
        const proof = try provider.getStorageProof(head, token, &.{slot});
        defer allocator.free(proof);
        const checkpoint: Net.StateProof.Checkpoint = .{ .height = 0, .root = head.root.bytes };
        const verified = try Net.StateProof.storage(allocator, proof, checkpoint, token, &.{slot}, .{});
        defer verified.deinit(allocator);
        if ((verified.values[0] orelse return error.MissingBalance).value != std.math.maxInt(u64)) return error.WrongBalance;
        const sender_address = try Net.Address.fromBytes(sender.bytes());
        if ((try provider.getNonce(head, checkpoint, sender_address)).value != 0) return error.WrongNonce;
        proof[proof.len - 1] ^= 1;
        if (Net.StateProof.storage(allocator, proof, checkpoint, token, &.{slot}, .{})) |unexpected| {
            unexpected.deinit(allocator);
            return error.TamperedWitnessAccepted;
        } else |_| {}
        proof[proof.len - 1] ^= 1;
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = args[5], .data = proof });
        try out.print("{x} {x}\n", .{ &token.bytes, &slot.bytes });
    } else if (std.mem.eql(u8, args[1], "fixture-transfer") and args.len == 5) {
        try transfer(io, allocator, &provider, args[4], out);
    } else if (std.mem.eql(u8, args[1], "fixture-counter") and args.len == 10) {
        counter(io, allocator, &provider, args[4..10], out) catch |err| {
            logRemote(&provider);
            return err;
        };
    } else return error.InvalidCommand;
    try out.flush();
}

fn transfer(io: std.Io, allocator: std.mem.Allocator, provider: *Net.Provider, path: []const u8, out: *std.Io.Writer) !void {
    const source = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(source);
    var key = try fixtureKey();
    defer key.deinit();
    var local: Net.Account.LocalP256 = .{ .key = &key, .io = io };
    const address = accountAddress(source, local.constructor());
    const account: Net.ConnectedAccount = .{ .provider = provider, .address = address, .signer = local.signer() };
    const token = try feeToken();
    const recipient = try Net.Address.fromBytes(sz.Felt.fromSmall(0x1234).bytes());
    const amount = sz.U256.fromInt(1_000_000_000_000_000_000).calldata();
    const calldata = [1]sz.Felt{recipient.felt()} ++ amount;
    const submission = account.execute(&.{Net.Account.Call.named(token, "transfer", &calldata)}, try verifiedOptions(account, 0)) catch |err| {
        logRemote(provider);
        return err;
    };
    try out.print("admitted tx={x} target_height={d}\n", .{ &submission.id.bytes, submission.target_height });
    try out.flush();
    var status = provider.waitForTransaction(io, submission.id, .{}) catch |err| {
        logRemote(provider);
        return err;
    };
    defer status.deinit();
    const included = status.value.included;
    if (try included.revertReason()) |reason| {
        std.log.err("transfer reverted: {s}", .{reason});
        return error.TransferReverted;
    }
    const head = try provider.getHead();
    if (head.height < included.height) return error.HeadBehindReceipt;
    const slot = Net.slot("ERC20_balances", &.{recipient.felt()});
    const next_slot = try Net.StorageSlot.fromBytes((try sz.Felt.fromInt(slot.felt().value + 1)).bytes());
    const checkpoint: Net.StateProof.Checkpoint = .{ .height = head.height, .root = head.root.bytes };
    const verified = try provider.getVerifiedStorage(head, checkpoint, token, &.{ slot, next_slot });
    defer verified.deinit(allocator);
    for (verified.values, amount) |observed, expected| {
        if ((observed orelse sz.Felt.zero).value != expected.value) return error.WrongRecipientBalance;
    }
    if ((try provider.getNonce(head, checkpoint, address)).value != 1) return error.WrongNonce;
    try out.print("included height={d} index={d} verified_recipient_balance={d}\n", .{ included.height, included.index, amount[0].value });
}

fn verifiedOptions(account: Net.ConnectedAccount, expected_nonce: u64) !Net.ConnectedAccount.Options {
    // This isolated fixture gets its checkpoint from the node it started.
    const head = try account.provider.getHead();
    const checkpoint: Net.StateProof.Checkpoint = .{ .height = head.height, .root = head.root.bytes };
    const tx = try account.optionsAt(checkpoint, .{
        .l1_gas = .{ .amount = 60_000, .price = 10_000 },
        .l1_data_gas = .{ .amount = 60_000, .price = 60_000 },
        .l2_gas = .{ .amount = 10_000_000_000, .price = 10_000_000 },
    }, 0);
    if (tx.nonce.value != expected_nonce) return error.WrongNonce;
    return tx;
}

fn counter(io: std.Io, allocator: std.mem.Allocator, provider: *Net.Provider, paths: []const [:0]const u8, out: *std.Io.Writer) !void {
    const cwd = std.Io.Dir.cwd();
    const source = try cwd.readFileAlloc(io, paths[0], allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(source);
    const sierra = try cwd.readFileAlloc(io, paths[1], allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(sierra);
    const casm = try cwd.readFileAlloc(io, paths[2], allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(casm);
    var key = try fixtureKey();
    defer key.deinit();
    var local: Net.Account.LocalP256 = .{ .key = &key, .io = io };
    const account: Net.ConnectedAccount = .{
        .provider = provider,
        .address = accountAddress(source, local.constructor()),
        .signer = local.signer(),
    };
    const declared = try account.declare(sierra, casm, .{
        .class_bytes = 4 * 1024 * 1024,
        .sierra_words = 1 << 20,
        .bytecode_words = 1 << 20,
    }, try verifiedOptions(account, 1));
    try expectExecution(provider, io, declared.transaction.id, false);
    const after_declare = try provider.getHead();
    const declaration_checkpoint: Net.StateProof.Checkpoint = .{ .height = after_declare.height, .root = after_declare.root.bytes };
    const exported = try provider.getVerifiedClass(after_declare, declaration_checkpoint, declared.source, @max(casm.len, sierra.len));
    defer exported.deinit(allocator);
    if (!std.mem.eql(u8, exported.casm, casm) or !std.mem.eql(u8, exported.sierra, sierra) or
        !std.mem.eql(u8, &declared.compiled.bytes, &exported.compiled_id.bytes)) return error.CompiledArtifactMismatch;
    const deployed = try account.deploy(declared.source, sz.Felt.fromSmall(7), true, &.{}, try verifiedOptions(account, 2));
    try expectExecution(provider, io, deployed.transaction.id, false);
    const address = Net.contractAddress(deployed.address);
    const write_read = Net.Account.Call.named(address, "write_read", &.{ sz.Felt.fromSmall(17), sz.Felt.fromSmall(0) });
    try expectExecution(provider, io, (try account.execute(&.{write_read}, try verifiedOptions(account, 3))).id, false);
    const revert_call = Net.Account.Call.named(address, "write_read", &.{ sz.Felt.fromSmall(93), sz.Felt.fromSmall(1) });
    try expectExecution(provider, io, (try account.execute(&.{revert_call}, try verifiedOptions(account, 4))).id, true);
    const head = try provider.getHead();
    const slot = Net.slot("Counter.value", &.{});
    const witness = try provider.getStorageProof(head, address, &.{slot});
    defer allocator.free(witness);
    const checkpoint: Net.StateProof.Checkpoint = .{ .height = head.height, .root = head.root.bytes };
    const deployed_class = try provider.getClassAt(head, checkpoint, address, @max(casm.len, sierra.len));
    defer deployed_class.deinit(allocator);
    if (!std.mem.eql(u8, &deployed_class.source_id.bytes, &declared.source.bytes)) return error.DeployedClassMismatch;
    const verified = try Net.StateProof.storage(allocator, witness, checkpoint, address, &.{slot}, .{});
    defer verified.deinit(allocator);
    if ((verified.values[0] orelse return error.MissingCounterValue).value != 17) return error.WrongCounterValue;
    const package = try provider.getBlockData(head, .package, 16 * 1024 * 1024);
    defer allocator.free(package);
    try cwd.writeFile(io, .{ .sub_path = paths[3], .data = witness });
    try cwd.writeFile(io, .{ .sub_path = paths[4], .data = package });
    const class_proof = try provider.getClassProof(head, &.{deployed_class.source_id});
    defer allocator.free(class_proof);
    try cwd.writeFile(io, .{ .sub_path = paths[5], .data = class_proof });
    try out.print("{d} {x} {x} {x} {x} {x}\n", .{
        head.height, &head.decision.bytes, &address.bytes, &slot.bytes, &deployed_class.source_id.bytes, &deployed_class.compiled_id.bytes,
    });
}

fn expectExecution(provider: *Net.Provider, io: std.Io, id: Net.TransactionId, reverts: bool) !void {
    var status = try provider.waitForTransaction(io, id, .{});
    defer status.deinit();
    const reason = try status.value.included.revertReason();
    if ((reason != null) != reverts) {
        if (reason) |message| std.log.err("unexpected revert: {s}", .{message});
        return error.UnexpectedExecutionStatus;
    }
}

fn logRemote(provider: *const Net.Provider) void {
    if (provider.lastRpcError()) |remote| std.log.err("RPC {d}: {s}", .{ remote.code, remote.message });
}

fn fixtureKey() !sz.P256Key {
    // Public development key. Only the fresh local harness funds this account.
    var secret: [32]u8 = @splat(0);
    secret[31] = 1;
    return sz.P256Key.fromSecret(secret);
}

fn accountAddress(source: []const u8, calldata: [4]sz.Felt) Net.Address {
    return Net.addressOf(.{ .deployer = .zero, .source = Net.sourceId(source), .salt = .zero, .constructor = &calldata });
}

fn feeToken() !Net.ContractAddress {
    return Net.ContractAddress.fromBytes((try sz.Felt.fromHex("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d")).bytes());
}

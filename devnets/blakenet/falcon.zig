//! Smoke client for a fresh local validator and a throwaway Falcon signer.
const std = @import("std");
const sz = @import("starknet_zig");
const options = @import("example_options");

const genesis = blk: {
    var id: [48]u8 = undefined;
    _ = std.fmt.hexToBytes(&id, options.genesis) catch @compileError("invalid genesis hex");
    break :blk id;
};
const Net = sz.Network(sz.profiles.blakenet(std.meta.stringToEnum(sz.Suite, options.suite).?, genesis));
const artifact_limit = 4 * 1024 * 1024;
const package_limit = 16 * 1024 * 1024;

const Callback = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    command: *const [6][:0]const u8,
    tamper: bool = false,
    last_digest: [32]u8 = undefined,

    fn sign(context: *anyopaque, digest: Net.Transaction.Digest) !sz.Falcon.Signature {
        const self: *Callback = @ptrCast(@alignCast(context));
        self.last_digest = digest.bytes;
        const command = self.command;
        const hex = std.fmt.bytesToHex(digest.bytes, .lower);
        const argv = [_][]const u8{
            command[0], "-I",       "-B",       command[1], "callback",
            command[2], command[3], command[4], command[5], &hex,
            "--tamper",
        };
        const result = try std.process.run(self.allocator, self.io, .{
            .argv = argv[0..if (self.tamper) argv.len else argv.len - 1],
            .stdout_limit = .limited(sz.Falcon.wire_bytes + 1),
            .stderr_limit = .limited(4096),
        });
        defer self.allocator.free(result.stdout);
        defer self.allocator.free(result.stderr);
        if (result.term != .exited or result.term.exited != 0) {
            std.log.err("external Falcon callback failed", .{});
            return error.CallbackFailed;
        }
        return sz.Falcon.Signature.decode(result.stdout);
    }
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const allocator = init.gpa;
    const io = init.io;
    var buffer: [256]u8 = undefined;
    var output = std.Io.File.stdout().writer(io, &buffer);
    const out = &output.interface;
    if (args.len == 4 and std.mem.eql(u8, args[1], "fixture-address")) {
        const source = try std.Io.Dir.cwd().readFileAlloc(io, args[2], allocator, .limited(artifact_limit));
        defer allocator.free(source);
        const key = try publicKey(io, allocator, args[3]);
        var calldata: [1 + sz.Falcon.packed_words]sz.Felt = undefined;
        for (&calldata, key.constructor()) |*felt, word| felt.* = try sz.Felt.fromBytes(word);
        try out.print("0x{x}\n", .{&accountAddress(source, &calldata).bytes});
    } else if (args.len == 16 and std.mem.eql(u8, args[1], "run")) {
        try exercise(io, allocator, args, out);
    } else return error.InvalidInvocation;
    try out.flush();
}

fn exercise(io: std.Io, allocator: std.mem.Allocator, args: []const [:0]const u8, out: *std.Io.Writer) !void {
    if (args[3].len != 96) return error.InvalidAuthority;
    var authority: [48]u8 = undefined;
    _ = try std.fmt.hexToBytes(&authority, args[3]);
    const cwd = std.Io.Dir.cwd();
    const source = try cwd.readFileAlloc(io, args[4], allocator, .limited(artifact_limit));
    defer allocator.free(source);
    const key = try publicKey(io, allocator, args[5]);
    var callback: Callback = .{ .io = io, .allocator = allocator, .command = args[10..16] };
    var falcon: Net.Account.ExternalFalcon = .{ .public_key = key, .context = &callback, .signFn = Callback.sign };
    const address = accountAddress(source, &(try falcon.constructor()));

    var http = try sz.Http.init(io, allocator, args[2]);
    defer http.deinit();
    var provider = try Net.Provider.open(allocator, http.transport(), authority);
    defer provider.deinit();
    errdefer if (provider.lastRpcError()) |remote| std.log.err("RPC {d}: {s}", .{ remote.code, remote.message });

    const account: Net.ConnectedAccount = .{ .provider = &provider, .address = address, .signer = falcon.signer() };
    const genesis_head = try provider.getHead();
    if (genesis_head.height != 0) return error.UnexpectedGenesis;
    try expectNonce(&provider, genesis_head, address, 0);

    const token = try Net.ContractAddress.fromBytes((try sz.Felt.fromHex("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d")).bytes());
    const recipient = sz.Felt.fromSmall(0x1234);
    const amount = sz.U256.fromInt(1_000_000_000_000_000_000).calldata();
    const calldata = [1]sz.Felt{recipient} ++ amount;
    const calls = [1]Net.Account.Call{.named(token, "transfer", &calldata)};
    const options_invoke: Net.ConnectedAccount.Options = .{ .nonce = .zero, .bounds = .{
        .l1_gas = .{ .amount = 60_000, .price = 10_000 },
        .l1_data_gas = .{ .amount = 60_000, .price = 60_000 },
        .l2_gas = .{ .amount = 10_000_000_000, .price = 10_000_000 },
    } };
    callback.tamper = true;
    if (account.execute(&calls, options_invoke)) |_| {
        return error.TamperedSignatureAccepted;
    } else |err| {
        if (err != error.InvalidSignature) return err;
    }
    if ((try provider.getHead()).height != 0) return error.TamperedSignatureSubmitted;
    callback.tamper = false;

    const transfer = try account.execute(&calls, options_invoke);
    try expectReceipt(&provider, io, transfer.id, callback.last_digest, 1);
    const after_transfer = try provider.getHead();
    try expectNonce(&provider, after_transfer, address, 1);
    const slot = Net.slot("ERC20_balances", &.{recipient});
    const next_slot = try Net.StorageSlot.fromBytes((try sz.Felt.fromInt(slot.felt().value + 1)).bytes());
    const checkpoint: Net.StateProof.Checkpoint = .{ .height = after_transfer.height, .root = after_transfer.root.bytes };
    const balance = try provider.getVerifiedStorage(after_transfer, checkpoint, token, &.{ slot, next_slot });
    defer balance.deinit(allocator);
    for (balance.values, amount) |observed, expected| {
        if ((observed orelse sz.Felt.zero).value != expected.value) return error.InvalidAmount;
    }

    const sierra = try cwd.readFileAlloc(io, args[6], allocator, .limited(artifact_limit));
    defer allocator.free(sierra);
    const casm = try cwd.readFileAlloc(io, args[7], allocator, .limited(artifact_limit));
    defer allocator.free(casm);
    var options_declare = options_invoke;
    options_declare.nonce = sz.Felt.fromSmall(1);
    const declared = try account.declare(sierra, casm, .{
        .class_bytes = artifact_limit,
        .sierra_words = 1 << 20,
        .bytecode_words = 1 << 20,
    }, options_declare);
    try expectReceipt(&provider, io, declared.transaction.id, callback.last_digest, 2);
    const final_head = try provider.getHead();
    try expectNonce(&provider, final_head, address, 2);

    const exported = try provider.getCompiledClass(final_head, declared.source, declared.compiled, casm.len);
    defer allocator.free(exported);
    if (!std.mem.eql(u8, exported, casm)) return error.InvalidArtifact;
    const witness = try provider.getStorageProof(final_head, token, &.{slot});
    defer allocator.free(witness);
    const package = try provider.getBlockData(final_head, .package, package_limit);
    defer allocator.free(package);
    try cwd.writeFile(io, .{ .sub_path = args[8], .data = witness });
    try cwd.writeFile(io, .{ .sub_path = args[9], .data = package });
    try out.print("{d} {x} {x} {x}\n", .{ final_head.height, &final_head.decision.bytes, &token.bytes, &slot.bytes });
}

fn publicKey(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !sz.Falcon.PublicKey {
    const width = sz.Falcon.packed_words * 32;
    const encoded = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(width + 1));
    defer allocator.free(encoded);
    if (encoded.len != width) return error.InvalidPublicKey;
    const words: sz.Falcon.PackedPolynomial = @bitCast(encoded[0..width].*);
    return sz.Falcon.PublicKey.fromPacked(&words);
}

fn accountAddress(source: []const u8, constructor: []const sz.Felt) Net.Address {
    return Net.addressOf(.{ .deployer = .zero, .source = Net.sourceId(source), .salt = .zero, .constructor = constructor });
}

fn expectNonce(provider: *Net.Provider, head: Net.Provider.Head, address: Net.Address, expected: u64) !void {
    const checkpoint: Net.StateProof.Checkpoint = .{ .height = head.height, .root = head.root.bytes };
    if ((try provider.getNonce(head, checkpoint, address)).value != expected) return error.InvalidNonce;
}

fn expectReceipt(provider: *Net.Provider, io: std.Io, id: Net.Transaction.Digest, digest: [32]u8, height: u64) !void {
    if (!std.mem.eql(u8, &id.bytes, &digest)) return error.BadDigestBinding;
    var status = try provider.waitForTransaction(io, id, .{});
    defer status.deinit();
    const included = status.value.included;
    if (included.height != height or try included.revertReason() != null) return error.BadReceipt;
}

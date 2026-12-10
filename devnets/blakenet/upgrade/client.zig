const std = @import("std");
const sz = @import("jezero");
const options = @import("example_options");

const genesis = blk: {
    var id: [48]u8 = undefined;
    _ = std.fmt.hexToBytes(&id, options.genesis) catch @compileError("invalid genesis hex");
    break :blk id;
};
const Net = sz.Network(sz.profiles.blakenet(std.meta.stringToEnum(sz.Suite, options.suite).?, genesis));
const bounds: @FieldType(Net.ConnectedAccount.Options, "bounds") = .{
    .l1_gas = .{ .amount = 60_000, .price = 10_000 },
    .l1_data_gas = .{ .amount = 60_000, .price = 60_000 },
    .l2_gas = .{ .amount = 10_000_000_000, .price = 10_000_000 },
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 10) return error.UnexpectedFixtureArguments;
    var authority: [48]u8 = undefined;
    if (args[2].len != 2 * authority.len) return error.InvalidAuthority;
    _ = try std.fmt.hexToBytes(&authority, args[2]);
    var http = try sz.Http.init(io, init.gpa, args[1]);
    defer http.deinit();
    var provider = try Net.Provider.open(init.gpa, http.transport(), authority);
    defer provider.deinit();
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buffer);
    run(io, allocator, &provider, args[3..10], &stdout.interface) catch |err| {
        if (provider.lastRpcError()) |remote| std.log.err("RPC {d}: {s}", .{ remote.code, remote.message });
        return err;
    };
    try stdout.interface.flush();
}

fn run(io: std.Io, allocator: std.mem.Allocator, provider: *Net.Provider, paths: []const [:0]const u8, out: *std.Io.Writer) !void {
    var files: [7][]u8 = undefined;
    for (&files, paths) |*data, path| {
        data.* = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(4 * 1024 * 1024));
    }
    const account_source, const old_sierra, const old_casm, const new_sierra, const new_casm, const native, const consensus = files;
    // Public fixture key whose account is funded by the fresh genesis.
    var secret: [32]u8 = @splat(0);
    secret[31] = 1;
    var key = try sz.P256Key.fromSecret(secret);
    defer key.deinit();
    var signer: Net.Account.LocalP256 = .{ .key = &key, .io = io };
    const account: Net.ConnectedAccount = .{
        .provider = provider,
        .address = Net.addressOf(.{
            .deployer = .zero,
            .source = Net.sourceId(account_source),
            .salt = .zero,
            .constructor = &signer.constructor(),
        }),
        .signer = signer.signer(),
    };
    const limits: sz.AdmissionLimits = .{ .class_bytes = 4 * 1024 * 1024, .sierra_words = 1 << 20, .bytecode_words = 1 << 20 };
    const original = try account.declare(old_sierra, old_casm, limits, .{ .nonce = .zero, .bounds = bounds });
    try expectExecution(provider, io, original.transaction.id);
    const updated = try account.declare(new_sierra, new_casm, limits, .{ .nonce = sz.Felt.fromSmall(1), .bounds = bounds });
    try expectExecution(provider, io, updated.transaction.id);
    const deployed = try account.deploy(original.source, .zero, true, &.{}, .{ .nonce = sz.Felt.fromSmall(2), .bounds = bounds });
    try expectExecution(provider, io, deployed.transaction.id);
    const control = try account.deploy(updated.source, .zero, true, &.{}, .{ .nonce = sz.Felt.fromSmall(3), .bounds = bounds });
    try expectExecution(provider, io, control.transaction.id);

    const original_address = Net.contractAddress(deployed.address);
    const control_address = Net.contractAddress(control.address);
    const before = try provider.getCertifiedHead(.{ .native = native, .consensus = consensus });
    if (before.checkpoint.height != 4) return error.UnexpectedHead;
    const old_class = try provider.getClassAt(before.head, before.checkpoint, original_address, limits.class_bytes);
    defer old_class.deinit(provider.allocator);
    const new_class = try provider.getClassAt(before.head, before.checkpoint, control_address, limits.class_bytes);
    defer new_class.deinit(provider.allocator);
    if (!std.mem.eql(u8, old_class.casm, old_casm) or !std.mem.eql(u8, new_class.casm, new_casm)) return error.WrongCertifiedClass;
    const opts = try account.optionsAt(before.checkpoint, bounds, 0);
    if (opts.nonce.value != 4) return error.UnexpectedNonce;

    const inputs: [4]sz.Felt = .{ sz.Felt.fromSmall(13), sz.Felt.fromSmall(4), .zero, .zero };
    for ([_][]const u8{ "pure four-argument control", "authorized PVID replacement" }, 0..) |label, index| {
        const submission = if (index == 0)
            account.execute(&.{.named(control_address, "add_four", &inputs)}, opts)
        else
            account.upgrade(original_address, "replace", updated.source, opts);
        if (submission) |_| return error.UnexpectedAcceptance else |err| {
            if (err != error.RemoteRpcError) return err;
            const remote = provider.lastRpcError() orelse return error.MissingRemoteError;
            if (remote.code != -32000 or std.mem.find(u8, remote.message, "unsupported native Invoke at index 0") == null)
                return error.UnexpectedRejection;
            try out.print("{s}: RPC {d} {s}\n", .{ label, remote.code, remote.message });
            try out.flush();
        }
        const same = try provider.getCertifiedHead(.{ .native = native, .consensus = consensus });
        if (!std.meta.eql(same.head, before.head)) return error.RejectedCallChangedHead;
        if ((try provider.getNonce(same.head, same.checkpoint, account.address)).value != 4) return error.RejectedCallConsumedNonce;
        const proof = try provider.getVerifiedStorage(same.head, same.checkpoint, original_address, &.{.zero});
        defer proof.deinit(provider.allocator);
        if (!std.mem.eql(u8, &(proof.owner orelse return error.MissingContract).class_id.bytes, &original.source.bytes))
            return error.RejectedCallChangedClass;
    }

    const next = try account.execute(&.{.named(control_address, "add", inputs[0..2])}, opts);
    try expectExecution(provider, io, next.id);
    const final_head = try provider.getCertifiedHead(.{ .native = native, .consensus = consensus });
    if (final_head.checkpoint.height != 5 or (try provider.getNonce(final_head.head, final_head.checkpoint, account.address)).value != 5)
        return error.UnexpectedFinalHead;
    try out.print("Two-argument control accepted at certified height {d} with nonce 5 and transaction {x}. Both rejections preserved the height-four checkpoint, original class and nonce 4.\n", .{ final_head.checkpoint.height, &next.id.bytes });
}

fn expectExecution(provider: *Net.Provider, io: std.Io, id: Net.TransactionId) !void {
    var status = try provider.waitForTransaction(io, id, .{});
    defer status.deinit();
    if (try status.value.included.revertReason()) |reason| {
        std.log.err("unexpected revert: {s}", .{reason});
        return error.UnexpectedRevert;
    }
}

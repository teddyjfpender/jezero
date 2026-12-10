const std = @import("std");
const sz = @import("root.zig");
const Net = sz.Network(sz.profiles.starknet_devnet);
const Compat = sz.Network(sz.profiles.perseverance_devnet);
const Felt = sz.Felt;
const Fixture = enum { account, counter, maps };

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 11 and std.mem.eql(u8, args[1], "--perseverance-slh")) {
        try checkPerseveranceSlh(io, allocator, args[2..]);
        return;
    }
    if (args.len == 6 and std.mem.eql(u8, args[1], "--perseverance-falcon")) {
        try checkPerseveranceFalcon(io, allocator, args[2], args[3], args[4], args[5]);
        return;
    }
    if (args.len == 6 and std.mem.eql(u8, args[1], "--perseverance")) {
        try checkPerseveranceContract(io, allocator, args[2..], .counter);
        return;
    }
    if (args.len == 6 and std.mem.eql(u8, args[1], "--perseverance-maps")) {
        try checkPerseveranceContract(io, allocator, args[2..], .maps);
        return;
    }
    if (args.len == 7 and std.mem.eql(u8, args[1], "--maps")) {
        try checkStock(io, allocator, args[2..], .maps);
        return;
    }
    if (args.len != 4 and args.len != 6) return error.ExpectedUrlAddressAndPublicKey;
    try checkStock(io, allocator, args[1..], if (args.len == 6) .counter else .account);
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

fn checkStock(io: std.Io, allocator: std.mem.Allocator, args: []const []const u8, fixture: Fixture) !void {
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
    if (fixture != .maps) try checkAccount(io, account, public_key);
    if (fixture != .account) try checkContract(Net, io, account, Net.ConnectedAccount.udc_modern, args[3], args[4], fixture);
}

fn checkPerseveranceContract(io: std.Io, allocator: std.mem.Allocator, args: []const []const u8, fixture: Fixture) !void {
    const address = try Compat.Address.fromHex(args[1]);
    var key = try fixtureKey(io, allocator);
    defer key.deinit();
    var http = try sz.Http.init(io, allocator, args[0]);
    defer http.deinit();
    var provider = try Compat.Provider.open(allocator, http.transport());
    defer provider.deinit();
    var public_key = try provider.call(.latest, .{ .to = address, .selector = sz.selector("get_public_key") });
    defer public_key.deinit();
    if (public_key.value.values.len != 1 or public_key.value.values[0].value != key.publicKey()) return error.WrongFixtureKey;
    var signer: Compat.ConnectedAccount.LocalStark = .{ .key = &key, .io = io };
    try checkContract(Compat, io, .{
        .provider = &provider,
        .address = address,
        .encoding = .cairo_1,
        .signer = signer.signer(),
    }, Compat.ConnectedAccount.udc_legacy, args[2], args[3], fixture);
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

fn checkContract(comptime Chain: type, io: std.Io, account: Chain.ConnectedAccount, udc: Chain.ConnectedAccount.Udc, sierra_path: []const u8, casm_path: []const u8, fixture: Fixture) !void {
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
        std.log.err("fixture deployment reverted: {s}", .{deployed.value.revert_reason orelse "unknown"});
        return error.DeploymentReverted;
    }
    if ((try provider.getClassHashAt(.latest, deployment.address)).felt().value != declaration.class_hash.felt().value)
        return error.WrongDeployedClass;
    std.log.info("SDK V3 Declare 0x{x} installed class 0x{x}, BLAKE2s V2 compiled hash 0x{x}", .{ declaration.transaction_hash.felt().value, declaration.class_hash.felt().value, compiled.felt().value });
    std.log.info("{s} UDC class 0x{x} at 0x{x} deployed {s} at 0x{x}", .{
        @tagName(udc.interface), udc_class.felt().value, udc.address.felt().value, @tagName(fixture), deployment.address.felt().value,
    });
    switch (fixture) {
        .counter => try checkCounter(Chain, io, account, deployment.address, options),
        .maps => try checkMaps(Chain, io, account, deployment.address, sierra_bytes, options),
        .account => unreachable,
    }
}

fn checkCounter(comptime Chain: type, io: std.Io, account: Chain.ConnectedAccount, contract: Chain.Address, options: Chain.ConnectedAccount.Options) !void {
    const provider = account.provider;
    const calls = [_]Chain.Call{
        .{ .to = contract, .selector = sz.selector("increment"), .calldata = &.{Felt.fromSmall(7)} },
        .{ .to = contract, .selector = sz.selector("increment_and_revert"), .calldata = &.{Felt.fromSmall(3)} },
    };
    const increment = account.execute(calls[0..1], options) catch |err| return report(provider, err);
    var accepted = try provider.waitForTransaction(io, increment.transaction_hash, .{ .max_polls = 5 });
    defer accepted.deinit();
    if (accepted.value.execution_status != .SUCCEEDED) return error.CounterIncrementReverted;
    for (accepted.value.events) |event| {
        if (event.from_address.felt().value == contract.felt().value and event.keys.len == 1 and
            event.keys[0].value == sz.selector("Incremented").value and event.data.len == 2 and
            event.data[0].value == 7 and event.data[1].value == 7) break;
    } else return error.CounterEventMissing;
    const increment_revert = account.execute(calls[1..2], options) catch |err| return report(provider, err);
    var reverted = try provider.waitForTransaction(io, increment_revert.transaction_hash, .{ .max_polls = 5 });
    defer reverted.deinit();
    if (reverted.value.execution_status != .REVERTED or reverted.value.revert_reason == null)
        return error.CounterRevertMissing;
    const slot = try Chain.storageKey("value", &.{});
    const storage = try provider.getStorageAt(.latest, contract, slot);
    var result = try provider.call(.latest, .{ .to = contract, .selector = sz.selector("get") });
    defer result.deinit();
    if (storage.value != 7 or result.value.values.len != 1 or result.value.values[0].value != 7)
        return error.CounterRollbackMismatch;
    std.log.info("Counter event, revert, storage and contract read passed", .{});
}

fn checkMaps(comptime Chain: type, io: std.Io, account: Chain.ConnectedAccount, contract: Chain.Address, sierra: []const u8, options: Chain.ConnectedAccount.Options) !void {
    const provider = account.provider;
    var scratch = std.heap.ArenaAllocator.init(provider.allocator);
    defer scratch.deinit();
    const allocator = scratch.allocator();
    var abi = try sz.CairoAbi.parse(allocator, sierra, .{});
    defer abi.deinit();

    const Case = struct { member: []const u8, setter: []const u8, getter: []const u8, args: []const u8, value: u128 };
    const cases: []const Case = &.{
        .{ .member = "single", .setter = "set_single", .getter = "get_single", .args = "[5,17]", .value = 17 },
        .{ .member = "single", .setter = "set_single", .getter = "get_single", .args = "[8,23]", .value = 23 },
        .{ .member = "nested", .setter = "set_nested", .getter = "get_nested", .args = "[5,8,43]", .value = 43 },
        .{ .member = "nested", .setter = "set_nested", .getter = "get_nested", .args = "[8,5,71]", .value = 71 },
        .{ .member = "text", .setter = "set_text", .getter = "get_text", .args = "[\"abcdefghijklmnopqrstuvwxyzABCDE\",83]", .value = 83 },
        .{ .member = "text", .setter = "set_text", .getter = "get_text", .args = "[\"abcdefghijklmnopqrstuvwxyzABCDE-tail\",97]", .value = 97 },
    };
    var calls: [cases.len]Chain.Call = undefined;
    var slots: [cases.len]Chain.StorageKey = undefined;
    for (cases, &calls, &slots, 0..) |sample, *call, *slot, i| {
        const words = try abi.encode(allocator, sample.setter, sample.args);
        call.* = .{ .to = contract, .selector = sz.selector(sample.setter), .calldata = words };
        slot.* = try Chain.storageKey(sample.member, words[0 .. words.len - 1]);
        for (slots[0..i]) |previous| {
            if (previous.felt().value == slot.felt().value) return error.DuplicateFixtureStorageKey;
        }
        if ((try provider.getStorageAt(.latest, contract, slot.*)).value != 0) return error.ExpectedEmptyMapSlot;
    }
    const sent = account.execute(&calls, options) catch |err| return report(provider, err);
    var receipt = try provider.waitForTransaction(io, sent.transaction_hash, .{ .max_polls = 5 });
    defer receipt.deinit();
    if (receipt.value.execution_status != .SUCCEEDED) {
        std.log.err("map writes reverted: {s}", .{receipt.value.revert_reason orelse "unknown"});
        return error.MapWritesReverted;
    }
    for (cases, calls, slots) |sample, call, slot| {
        const storage = try provider.getStorageAt(.latest, contract, slot);
        var result = try provider.call(.latest, .{ .to = contract, .selector = sz.selector(sample.getter), .calldata = call.calldata[0 .. call.calldata.len - 1] });
        defer result.deinit();
        if (storage.value != sample.value or result.value.values.len != 1 or result.value.values[0].value != sample.value)
            return error.MapSlotMismatch;
    }
    std.log.info("SDK derived six distinct slots and matched single, nested and ByteArray map getters after Invoke 0x{x}", .{sent.transaction_hash.felt().value});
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

const FalconSigner = struct {
    io: std.Io,
    executable: []const u8,
    public_key: sz.Falcon.PublicKey,
    key_path: []const u8,

    fn words(self: *const FalconSigner, allocator: std.mem.Allocator, command: []const u8, count: usize) ![]Felt {
        const output = try std.process.run(allocator, self.io, .{
            .argv = &.{ self.executable, command, self.key_path },
            .stdout_limit = .limited(4096),
            .stderr_limit = .limited(4096),
        });
        defer allocator.free(output.stdout);
        defer allocator.free(output.stderr);
        if (output.term != .exited or output.term.exited != 0) {
            std.log.err("external signer failed: {s}", .{output.stderr});
            return error.ExternalSignerFailed;
        }
        const parsed = try allocator.alloc(Felt, count);
        errdefer allocator.free(parsed);
        var tokens = std.mem.tokenizeAny(u8, output.stdout, " \t\r\n");
        for (parsed) |*value| value.* = try Felt.fromHex(tokens.next() orelse return error.MissingSignatureWord);
        if (tokens.next() != null) return error.UnexpectedSignatureWord;
        return parsed;
    }

    fn sign(ctx: *anyopaque, allocator: std.mem.Allocator, digest: Compat.TransactionHash) ![]const Felt {
        const self: *const FalconSigner = @ptrCast(@alignCast(ctx));
        var digest_buffer: [66]u8 = undefined;
        const hex = try std.fmt.bufPrint(&digest_buffer, "0x{x}", .{digest.felt().value});
        const signature = try self.words(allocator, hex, sz.Falcon.signature_words);
        errdefer allocator.free(signature);
        var raw: sz.Falcon.Words = undefined;
        for (&raw, signature) |*word, felt| word.* = felt.bytes();
        const decoded = try sz.Falcon.Signature.fromWords(&raw);
        try sz.Falcon.verify(&self.public_key, digest.bytes(), &decoded, .shake256);
        return signature;
    }

    fn checkKey(self: *FalconSigner, provider: *Compat.Provider, address: Compat.Address) !void {
        const allocator = provider.allocator;
        const constructor = try self.words(allocator, "constructor", 1 + sz.Falcon.packed_words);
        defer allocator.free(constructor);
        var packed_key: sz.Falcon.PackedPolynomial = undefined;
        for (&packed_key, constructor[1..]) |*word, felt| word.* = felt.bytes();
        self.public_key = try sz.Falcon.PublicKey.fromPacked(&packed_key);
        var response = try provider.call(.latest, .{ .to = address, .selector = sz.selector("get_public_key") });
        defer response.deinit();
        if (response.value.values.len != constructor.len) return error.WrongFixtureKey;
        for (response.value.values, constructor) |actual, expected| {
            if (actual.value != expected.value) return error.WrongFixtureKey;
        }
    }
};

fn checkPerseveranceFalcon(io: std.Io, allocator: std.mem.Allocator, url: []const u8, account_hex: []const u8, executable: []const u8, key_path: []const u8) !void {
    var http = try sz.Http.init(io, allocator, url);
    defer http.deinit();
    var provider = try Compat.Provider.open(allocator, http.transport());
    defer provider.deinit();
    const address = try Compat.Address.fromHex(account_hex);
    const class = try provider.getClassHashAt(.latest, address);
    const expected_class = try Compat.ClassHash.fromHex("0x06a2ec8ea4779cd8b7cb505ea5e7ae585c71a018628218b90c85372f575122ef");
    if (class.felt().value != expected_class.felt().value) return error.ClassHashMismatch;
    var signer: FalconSigner = .{ .io = io, .executable = executable, .key_path = key_path, .public_key = undefined };
    try signer.checkKey(&provider, address);
    const from: Compat.ConnectedAccount = .{ .address = address, .provider = &provider, .encoding = .cairo_1, .signer = .{ .context = &signer, .signFn = FalconSigner.sign } };
    const recipient = try Compat.Address.fromFelt(Felt.fromSmall(0x124));
    const token: Compat.Erc20 = .{ .address = try Compat.Address.fromHex("0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d") };
    const prior = try token.balanceOf(&provider, recipient, .latest);
    const sender_prior = try token.balanceOf(&provider, address, .latest);
    const first_nonce = try provider.getNonce(.latest, address);
    var bounds = fixtureOptions(Compat);
    bounds.resource_bounds.all.l2_gas.max_amount = 1 << 28;
    const tx = token.transfer(from, recipient, sz.U256.fromInt(37), bounds) catch |err| return report(&provider, err);
    var receipt = try provider.waitForTransaction(io, tx.transaction_hash, .{ .max_polls = 12 });
    defer receipt.deinit();
    if (receipt.value.execution_status != .SUCCEEDED) return error.TransferReverted;
    const current = try token.balanceOf(&provider, recipient, .latest);
    const sender_current = try token.balanceOf(&provider, address, .latest);
    const fee = std.math.cast(u128, receipt.value.actual_fee.amount.value) orelse return error.WrongFalconFee;
    const debit = try std.math.add(u128, fee, 37);
    if (receipt.value.actual_fee.unit != .FRI or sender_prior.low < debit or
        sender_current.high != sender_prior.high or sender_current.low != sender_prior.low - debit) return error.WrongFalconFee;
    if (current.low != prior.low + 37 or current.high != prior.high or (try provider.getNonce(.latest, address)).felt().value != first_nonce.felt().value + 1) return error.WrongFalconTransfer;
    for (receipt.value.events) |event| {
        const item = try token.decodeTransfer(event) orelse continue;
        if (item.from.felt().value == address.felt().value and item.to.felt().value == recipient.felt().value and item.amount.low == 37 and item.amount.high == 0) break;
    } else return error.ExpectedErc20TransferEvent;
    std.log.info("Mixed devnet Falcon SHAKE class 0x{x} at 0x{x} transferred 37 FRI via SDK Invoke 0x{x}, block {d}", .{ class.felt().value, address.felt().value, tx.transaction_hash.felt().value, receipt.value.block_number orelse return error.MissingBlock });
}

const SlhWitnessSigner = struct {
    const Relay = Compat.SlhRelay;
    io: std.Io,
    allocator: std.mem.Allocator,
    executable: []const u8,
    key_path: []const u8,
    cut: []const u8,

    const JsonCheckpoint = struct {
        layer: u32,
        tree: u64,
        leaf: u32,
        node: []const u8,

        fn decode(self: @This()) !Relay.Checkpoint {
            var node: [16]u8 = undefined;
            try decodeHex(&node, self.node);
            return .{ .layer = self.layer, .tree = self.tree, .leaf = self.leaf, .node = node };
        }
    };

    fn cutWitness(context: *anyopaque, digest: Relay.ApprovalDigest, key: [32]u8, witness: *Relay.Witness) !bool {
        const self: *const SlhWitnessSigner = @ptrCast(@alignCast(context));
        const digest_hex = "0x" ++ std.fmt.bytesToHex(digest.bytes(), .lower);
        const public_hex = "0x" ++ std.fmt.bytesToHex(key, .lower);
        const output = try std.process.run(self.allocator, self.io, .{
            .argv = &.{ self.executable, digest_hex, public_hex, self.key_path, self.cut },
            .stdout_limit = .limited(32 * 1024),
            .stderr_limit = .limited(4096),
        });
        defer self.allocator.free(output.stdout);
        defer self.allocator.free(output.stderr);
        if (output.term != .exited or output.term.exited != 0) {
            std.log.err("SLH witness signer failed: {s}", .{output.stderr});
            return error.ExternalSignerFailed;
        }
        const JsonWitness = struct {
            signature: []const u8,
            first_cut: JsonCheckpoint,
            second_cut: ?JsonCheckpoint,
            sha256_blocks: [3]u16,
        };
        var parsed = try std.json.parseFromSlice(?JsonWitness, self.allocator, output.stdout, .{});
        defer parsed.deinit();
        const value = parsed.value orelse return false;
        try decodeHex(&witness.signature, value.signature);
        witness.first_cut = try value.first_cut.decode();
        witness.second_cut = if (value.second_cut) |second| try second.decode() else null;
        witness.sha256_blocks = value.sha256_blocks;
        return true;
    }

    fn decodeHex(buffer: []u8, hex: []const u8) !void {
        if (hex.len != 2 + buffer.len * 2 or !std.mem.startsWith(u8, hex, "0x")) return error.InvalidWitnessHex;
        _ = try std.fmt.hexToBytes(buffer, hex[2..]);
    }
};

fn checkPerseveranceSlh(io: std.Io, allocator: std.mem.Allocator, args: []const []const u8) !void {
    const Relay = Compat.SlhRelay;
    var http = try sz.Http.init(io, allocator, args[0]);
    defer http.deinit();
    var provider = try Compat.Provider.open(allocator, http.transport());
    defer provider.deinit();
    const account = try Compat.Address.fromHex(args[1]);
    var slh: SlhWitnessSigner = .{ .io = io, .allocator = allocator, .executable = args[2], .key_path = args[3], .cut = args[8] };
    const address = try Compat.Address.fromHex(args[4]);
    var falcon: FalconSigner = .{ .io = io, .executable = args[5], .key_path = args[6], .public_key = undefined };
    try falcon.checkKey(&provider, address);
    const relayer: Compat.ConnectedAccount = .{ .address = address, .provider = &provider, .encoding = .cairo_1, .signer = .{ .context = &falcon, .signFn = FalconSigner.sign } };
    const form = std.meta.stringToEnum(Relay.Form, args[7]) orelse return error.InvalidRelayForm;
    const recipient = try Compat.Address.fromFelt(Felt.fromSmall(0x124));
    const token: Compat.Erc20 = .{ .address = try Compat.Address.fromHex("0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d") };
    const amount = 41;
    const prior = try token.balanceOf(&provider, recipient, .latest);
    const sender_before = try token.balanceOf(&provider, account, .latest);
    const relayer_before = try token.balanceOf(&provider, address, .latest);
    const nonce_before = try provider.getNonce(.latest, account);
    var progress: Relay.Progress = .{};
    const result = Relay.execute(io, account, relayer, .{ .context = &slh, .witnessFn = SlhWitnessSigner.cutWitness }, &.{.{
        .to = token.address,
        .selector = sz.selector("transfer"),
        .calldata = &.{ recipient.felt(), Felt.fromSmall(amount), .zero },
    }}, .{ .form = form, .pq_only = true, .wait = .{ .max_polls = 12 } }, &progress) catch |err| {
        for (progress.attempted()) |stage| std.log.err("SLH relay stage {s} {s} 0x{x}", .{ @tagName(stage.kind), @tagName(stage.state), stage.transaction_hash.felt().value });
        return report(&provider, err);
    };
    var account_fee: u128 = 0;
    var relayer_fees: u128 = 0;
    var last_block: u64 = 0;
    for (progress.attempted()) |stage| {
        const block = stage.block_number orelse return error.MissingBlock;
        if (stage.state != .succeeded or block <= last_block) return error.WrongRelayStageOrder;
        last_block = block;
        var receipt = try provider.getReceipt(stage.transaction_hash);
        defer receipt.deinit();
        const fee = std.math.cast(u128, receipt.value.actual_fee.amount.value) orelse return error.WrongSlhFee;
        if (receipt.value.actual_fee.unit != .FRI) return error.WrongSlhFee;
        if (stage.kind == .account_invoke) account_fee += fee else relayer_fees += fee;
        std.log.info("SDK SLH {s} 0x{x} block {d}", .{ @tagName(stage.kind), stage.transaction_hash.felt().value, block });
    }
    const current = try token.balanceOf(&provider, recipient, .latest);
    const sender_after = try token.balanceOf(&provider, account, .latest);
    const relayer_after = try token.balanceOf(&provider, address, .latest);
    const expected_nonce = nonce_before.felt().value + @intFromBool(form == .transaction);
    if (current.low != prior.low + amount or current.high != prior.high or
        sender_after.low != sender_before.low - result.refund_paid - amount - account_fee or sender_after.high != sender_before.high or
        relayer_after.low != relayer_before.low + result.refund_paid - relayer_fees or relayer_after.high != relayer_before.high or
        result.refund_paid != Relay.refund_fri or (try provider.getNonce(.latest, account)).felt().value != expected_nonce)
        return error.WrongSlhBalances;
    std.log.info("SDK SLH {s} verified 41 FRI transfer 0x{x} and exact 1 STRK refund", .{ @tagName(form), result.transaction_hash.felt().value });
}

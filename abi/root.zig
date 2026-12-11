const std = @import("std");
const sdk = @import("sdk");
const Allocator = std.mem.Allocator;
const allocator = std.heap.page_allocator;
const Digest = [32]u8;
const Genesis = [48]u8;
const max_bytes: u32 = 8 * 1024 * 1024;

const Status = enum(u32) {
    ok = 0,
    invalid_input = 1,
    buffer_too_small = 2,
    out_of_memory = 3,
    unsupported = 4,
    invalid_witness = 5,
};

const ExecutableRejection = enum(u8) {
    CasmTextBound = 1,
    BytecodeWordBound = 2,
    SegmentTableBound = 3,
    HintTableBound = 4,
    EntrypointTableBound = 5,
    InvalidCasm = 6,
    NonCanonicalCasm = 7,
    UnsupportedCompiler = 8,
    InvalidBytecodeWord = 9,
    InvalidSegmentTable = 10,
    InvalidHintTable = 11,
    UnsupportedHint = 12,
    UnsupportedHintOperand = 13,
    HintMirrorMismatch = 14,
    InvalidEntrypoint = 15,
    UnsupportedEntrypoint = 16,
    UnsupportedBuiltin = 17,
    MissingEntrypoint = 18,
};

const Prepare = struct {
    kind: u32,
    fields: *const [144]u8,
    data: []const u8,
    extra: []const u8,
    genesis: Genesis,
};

export fn sz_version() u32 {
    return 1;
}

export fn sz_alloc(size: u32) ?[*]u8 {
    if (size == 0 or size > max_bytes) return null;
    const data = allocator.alignedAlloc(u8, .@"16", size) catch return null;
    return data.ptr;
}

export fn sz_free(pointer: ?[*]align(16) u8, size: u32) void {
    if (pointer) |data| allocator.free(data[0..size]);
}

export fn sz_descriptor(suite: u32, out: *[14]u8) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    out.* = selected.descriptor();
    return .ok;
}

export fn sz_selector(name: ?[*]const u8, size: u32, out: *Digest) Status {
    const text = input(name, size) catch |err| return failure(err);
    out.* = sdk.selector(text).bytes();
    return .ok;
}

export fn sz_artifact(suite: u32, role: u32, data: ?[*]const u8, size: u32, out: *Digest) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const bytes = input(data, size) catch |err| return failure(err);
    switch (selected) {
        inline else => |value| {
            const Net = SizeOnly(value);
            out.* = switch (role) {
                1 => Net.sourceId(bytes).bytes,
                2 => Net.compiledId(bytes).bytes,
                else => return .unsupported,
            };
        },
    }
    return .ok;
}

export fn sz_slot(suite: u32, member: ?[*]const u8, member_len: u32, keys: ?[*]const u8, keys_len: u32, out: *Digest) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const name = input(member, member_len) catch |err| return failure(err);
    const words = wordsInput(keys, keys_len) catch |err| return failure(err);
    defer allocator.free(words);
    switch (selected) {
        inline else => |value| out.* = SizeOnly(value).slot(name, words).bytes,
    }
    return .ok;
}

export fn sz_address(suite: u32, deployer: *const Digest, source: *const Digest, salt: *const Digest, constructor: ?[*]const u8, constructor_len: u32, out: *Digest) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const words = wordsInput(constructor, constructor_len) catch |err| return failure(err);
    defer allocator.free(words);
    const salt_value = sdk.Felt.fromBytes(salt.*) catch |err| return failure(err);
    switch (selected) {
        inline else => |value| {
            const Net = SizeOnly(value);
            const address = Net.Address.fromBytes(deployer.*) catch |err| return failure(err);
            out.* = Net.addressOf(.{ .deployer = address, .source = .{ .bytes = source.* }, .salt = salt_value, .constructor = words }).bytes;
        },
    }
    return .ok;
}

export fn sz_calls(suite: u32, packed_calls: ?[*]const u8, size: u32, out: ?[*]u8, capacity: u32, written: *u32) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const bytes = input(packed_calls, size) catch |err| return failure(err);
    const words = switch (selected) {
        inline else => |value| encodeCalls(value, bytes) catch |err| return failure(err),
    };
    defer allocator.free(words);
    return writeWords(words, out, capacity, written);
}

export fn sz_deploy_calldata(suite: u32, source: *const Digest, salt: *const Digest, unique: u32, constructor: ?[*]const u8, constructor_len: u32, out: ?[*]u8, capacity: u32, written: *u32) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    if (unique > 1) return .invalid_input;
    const words = wordsInput(constructor, constructor_len) catch |err| return failure(err);
    defer allocator.free(words);
    const salt_value = sdk.Felt.fromBytes(salt.*) catch |err| return failure(err);
    const encoded = switch (selected) {
        inline else => |value| SizeOnly(value).Account.deployCalldata(allocator, .{ .bytes = source.* }, salt_value, unique == 1, words) catch |err| return failure(err),
    };
    defer allocator.free(encoded);
    return writeWords(encoded, out, capacity, written);
}

export fn sz_upgrade_calldata(suite: u32, source: *const Digest, out: *[128]u8) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const words = switch (selected) {
        inline else => |value| SizeOnly(value).Account.replaceCalldata(.{ .bytes = source.* }),
    };
    inline for (words, 0..) |word, i| out[i * 32 ..][0..32].* = word.bytes();
    return .ok;
}

export fn sz_prepare(suite: u32, genesis: *const Genesis, fields: *const [144]u8, kind: u32, data: ?[*]const u8, data_len: u32, extra: ?[*]const u8, extra_len: u32, digest: *Digest, out: ?[*]u8, capacity: u32, written: *u32) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const request: Prepare = .{
        .kind = kind,
        .fields = fields,
        .genesis = genesis.*,
        .data = input(data, data_len) catch |err| return failure(err),
        .extra = input(extra, extra_len) catch |err| return failure(err),
    };
    const body = switch (selected) {
        inline else => |value| makeFrame(value, request, digest) catch |err| return failure(err),
    };
    defer allocator.free(body);
    return write(body, out, capacity, written);
}

export fn sz_finish(suite: u32, genesis: *const Genesis, frame: ?[*]const u8, frame_len: u32, signature: ?[*]const u8, signature_len: u32, sierra: ?[*]const u8, sierra_len: u32, out: ?[*]u8, capacity: u32, written: *u32) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const unsigned = input(frame, frame_len) catch |err| return failure(err);
    const sig = input(signature, signature_len) catch |err| return failure(err);
    const source = input(sierra, sierra_len) catch |err| return failure(err);
    const record = switch (selected) {
        inline else => |value| sdk.RuntimeWire(value).finish(allocator, genesis.*, unsigned, sig, if (source.len == 0) null else source) catch |err| return failure(err),
    };
    defer allocator.free(record);
    return write(record, out, capacity, written);
}

export fn sz_inspect(suite: u32, genesis: *const Genesis, record: ?[*]const u8, size: u32, out: *Digest) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const bytes = input(record, size) catch |err| return failure(err);
    out.* = switch (selected) {
        inline else => |value| sdk.RuntimeWire(value).inspect(genesis.*, bytes) catch |err| return failure(err),
    };
    return .ok;
}

export fn sz_p256_constructor(secret: *const Digest, out: *[128]u8) Status {
    var key = sdk.P256Key.fromSecret(secret.*) catch |err| return failure(err);
    defer key.deinit();
    const sec1 = key.publicKey().toUncompressedSec1();
    out.* = @as([16]u8, @splat(0)) ++ sec1[17..33].* ++
        @as([16]u8, @splat(0)) ++ sec1[1..17].* ++
        @as([16]u8, @splat(0)) ++ sec1[49..65].* ++
        @as([16]u8, @splat(0)) ++ sec1[33..49].*;
    return .ok;
}

export fn sz_p256_sign(secret: *const Digest, digest: *const Digest, entropy: *const Digest, out: *[70]u8) Status {
    var key = sdk.P256Key.fromSecret(secret.*) catch |err| return failure(err);
    defer key.deinit();
    const signature = key.signWithEntropy(digest.*, entropy.*) catch |err| return failure(err);
    out.* = "PVS1\x00\x01".* ++ signature.toBytes();
    return .ok;
}

export fn sz_p384_public_key(secret: *const [48]u8, out: *[97]u8) Status {
    var key = sdk.P384.Key.fromSecret(secret.*) catch |err| return failure(err);
    defer key.deinit();
    out.* = key.publicKey().toUncompressedSec1();
    return .ok;
}

export fn sz_p384_sign(secret: *const [48]u8, digest: *const [48]u8, entropy: *const [48]u8, out: *[96]u8) Status {
    var key = sdk.P384.Key.fromSecret(secret.*) catch |err| return failure(err);
    defer key.deinit();
    const signature = key.signWithEntropy(digest.*, entropy.*) catch |err| return failure(err);
    out.* = signature.toBytes();
    return .ok;
}

export fn sz_p384_verify(public_key: ?[*]const u8, size: u32, digest: *const [48]u8, signature: *const [96]u8) Status {
    const encoded = input(public_key, size) catch |err| return failure(err);
    const key = sdk.P384.PublicKey.fromSec1(encoded) catch |err| return failure(err);
    const scalars = sdk.P384.Signature.fromBytes(signature) catch |err| return failure(err);
    sdk.P384.verify(key, digest.*, scalars) catch |err| return failure(err);
    return .ok;
}

export fn sz_falcon_constructor(public_key: ?[*]const u8, size: u32, out: *[960]u8) Status {
    const key = falconPublicKey(public_key, size) catch |err| return failure(err);
    out.* = @bitCast(key.constructor());
    return .ok;
}

export fn sz_falcon_verify(public_key: ?[*]const u8, key_size: u32, digest: *const Digest, signature: ?[*]const u8, signature_size: u32) Status {
    const key = falconPublicKey(public_key, key_size) catch |err| return failure(err);
    const wire = input(signature, signature_size) catch |err| return failure(err);
    const decoded = sdk.Falcon.Signature.decode(wire) catch |err| return failure(err);
    sdk.Falcon.verify(&key, digest.*, &decoded, .blake2s) catch |err| return failure(err);
    return .ok;
}

fn falconPublicKey(public_key: ?[*]const u8, size: u32) !sdk.Falcon.PublicKey {
    const bytes = try input(public_key, size);
    if (bytes.len == @sizeOf(sdk.Falcon.PackedPolynomial)) {
        const words: sdk.Falcon.PackedPolynomial = @bitCast(bytes[0..@sizeOf(sdk.Falcon.PackedPolynomial)].*);
        return sdk.Falcon.PublicKey.fromPacked(&words);
    }
    return sdk.Falcon.PublicKey.fromEncoded(bytes);
}

export fn sz_encode_calldata(abi: ?[*]const u8, abi_size: u32, name: ?[*]const u8, name_len: u32, args_json: ?[*]const u8, args_len: u32, out: ?[*]u8, capacity: u32, written: *u32) Status {
    const artifact = input(abi, abi_size) catch |err| return failure(err);
    const function = input(name, name_len) catch |err| return failure(err);
    const arguments = input(args_json, args_len) catch |err| return failure(err);
    var encoder = sdk.CairoAbi.parse(allocator, artifact, .{ .max_words = max_bytes / 32 }) catch |err| return failure(err);
    defer encoder.deinit();
    const data = encoder.encode(allocator, function, arguments) catch |err| return failure(err);
    defer allocator.free(data);
    return writeWords(data, out, capacity, written);
}

export fn sz_decode_calldata(abi: ?[*]const u8, abi_size: u32, name: ?[*]const u8, name_len: u32, kind: u32, keys: ?[*]const u8, keys_len: u32, data: ?[*]const u8, data_len: u32, out: ?[*]u8, capacity: u32, written: *u32) Status {
    const declarations = input(abi, abi_size) catch |err| return failure(err);
    const entry = input(name, name_len) catch |err| return failure(err);
    const key_words = wordsInput(keys, keys_len) catch |err| return failure(err);
    defer allocator.free(key_words);
    const data_words = wordsInput(data, data_len) catch |err| return failure(err);
    defer allocator.free(data_words);
    var decoder = sdk.CairoAbi.parse(allocator, declarations, .{ .max_words = max_bytes / 32 }) catch |err| return failure(err);
    defer decoder.deinit();
    const decoded = switch (kind) {
        0 => if (key_words.len == 0)
            decoder.decode(allocator, entry, data_words)
        else
            return .invalid_input,
        1 => decoder.decodeEvent(allocator, entry, key_words, data_words),
        else => return .unsupported,
    } catch |err| return failure(err);
    defer allocator.free(decoded);
    return write(decoded, out, capacity, written);
}

export fn sz_check_executable(casm: ?[*]const u8, casm_size: u32, selector: *const Digest, out: *[6]u8) Status {
    const bytes = input(casm, casm_size) catch |err| return failure(err);
    const entry = sdk.Felt.fromBytes(selector.*) catch |err| return failure(err);
    const image = sdk.checkExecutable(allocator, bytes, entry) catch |err| switch (err) {
        error.OutOfMemory => return .out_of_memory,
        inline else => |rejection| {
            out.* = .{ @backingInt(@field(ExecutableRejection, @errorName(rejection))), 0, 0, 0, 0, 0 };
            return .ok;
        },
    };
    out[0] = 0;
    out[1] = @intFromBool(image.has_syscall_hints);
    std.mem.writeInt(u16, out[2..4], image.entry_offset, .big);
    std.mem.writeInt(u16, out[4..6], image.bytecode_words, .big);
    return .ok;
}

export fn sz_verify_storage(suite: u32, genesis: *const Genesis, height_be: *const [8]u8, root: *const Digest, owner: *const Digest, slot: *const Digest, witness: ?[*]const u8, size: u32, out: *[65]u8) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const encoded = input(witness, size) catch |err| return failure(err);
    const height = std.mem.readInt(u64, height_be, .big);
    switch (selected) {
        inline else => |value| {
            const report = sdk.runtimeStorage(value, allocator, genesis.*, encoded, height, root.*, owner.*, slot.*, .{}) catch |err|
                return if (err == error.OutOfMemory) .out_of_memory else .invalid_witness;
            out.* = @splat(0);
            if (report.nonce) |nonce| {
                out[0] |= 1;
                out[1..33].* = nonce.bytes();
            }
            if (report.value) |field| {
                out[0] |= 2;
                out[33..65].* = field.bytes();
            }
        },
    }
    return .ok;
}

export fn sz_verify_storage_values(suite: u32, genesis: *const Genesis, height_be: *const [8]u8, root: *const Digest, owner: *const Digest, slots: ?[*]const u8, slots_size: u32, witness: ?[*]const u8, witness_size: u32, out: ?[*]u8, capacity: u32) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    if (slots_size == 0 or slots_size % 32 != 0 or slots_size / 32 > sdk.max_storage_keys) return .invalid_input;
    const keys = std.mem.bytesAsSlice(Digest, input(slots, slots_size) catch |err| return failure(err));
    const encoded = input(witness, witness_size) catch |err| return failure(err);
    const output_size = (1 + keys.len) * 33;
    if (out == null or capacity < output_size) return .buffer_too_small;
    const height = std.mem.readInt(u64, height_be, .big);
    var values: [sdk.max_storage_keys]?sdk.Felt = undefined;
    const fields = values[0..keys.len];
    const class_id = switch (selected) {
        inline else => |value| blk: {
            const report = sdk.runtimeStorageValues(value, allocator, genesis.*, encoded, height, root.*, owner.*, keys, fields, .{}) catch |err|
                return if (err == error.OutOfMemory) .out_of_memory else .invalid_witness;
            break :blk report.class_id;
        },
    };
    const rows = std.mem.bytesAsSlice([33]u8, out.?[0..output_size]);
    rows[0] = if (class_id) |id| [1]u8{1} ++ id else @splat(0);
    for (fields, rows[1..]) |field, *row| {
        row.* = if (field) |present| [1]u8{1} ++ present.bytes() else @splat(0);
    }
    return .ok;
}

export fn sz_verify_owner(suite: u32, genesis: *const Genesis, height_be: *const [8]u8, root: *const Digest, owner: *const Digest, witness: ?[*]const u8, size: u32, out: *[33]u8) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const encoded = input(witness, size) catch |err| return failure(err);
    const height = std.mem.readInt(u64, height_be, .big);
    const class_id = switch (selected) {
        inline else => |value| blk: {
            const report = sdk.runtimeStorage(value, allocator, genesis.*, encoded, height, root.*, owner.*, @splat(0), .{}) catch |err|
                return if (err == error.OutOfMemory) .out_of_memory else .invalid_witness;
            break :blk report.class_id;
        },
    };
    out.* = if (class_id) |id| [1]u8{1} ++ id else @splat(0);
    return .ok;
}

export fn sz_verify_class(suite: u32, genesis: *const Genesis, height_be: *const [8]u8, root: *const Digest, source: *const Digest, witness: ?[*]const u8, witness_size: u32, sierra: ?[*]const u8, sierra_size: u32, casm: ?[*]const u8, casm_size: u32, out: *Digest) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const encoded = input(witness, witness_size) catch |err| return failure(err);
    const source_bytes = input(sierra, sierra_size) catch |err| return failure(err);
    const executable_bytes = input(casm, casm_size) catch |err| return failure(err);
    const height = std.mem.readInt(u64, height_be, .big);
    out.* = switch (selected) {
        inline else => |value| sdk.runtimeVerifyClass(value, allocator, genesis.*, encoded, height, root.*, source.*, source_bytes, executable_bytes, .{}) catch |err|
            return if (err == error.OutOfMemory) .out_of_memory else .invalid_witness,
    };
    return .ok;
}

export fn sz_verify_checkpoint(suite: u32, genesis: *const Genesis, authority: *const Genesis, native_genesis: ?[*]const u8, native_size: u32, consensus_genesis: ?[*]const u8, consensus_size: u32, package: ?[*]const u8, package_size: u32, certificate: ?[*]const u8, certificate_size: u32, out: *[88]u8) Status {
    const selected = parseSuite(suite) catch |err| return failure(err);
    const native = input(native_genesis, native_size) catch |err| return failure(err);
    const consensus = input(consensus_genesis, consensus_size) catch |err| return failure(err);
    const context = input(package, package_size) catch |err| return failure(err);
    const proof = input(certificate, certificate_size) catch |err| return failure(err);
    const claims = sdk.runtimeVerifyCertificate(sdk.profiles.blakenet(selected, genesis.*), authority.*, .{ .native = native, .consensus = consensus }, context, proof) catch
        return .invalid_witness;
    std.mem.writeInt(u64, out[0..8], claims.height, .big);
    out[8..56].* = claims.decision;
    out[56..88].* = claims.root;
    return .ok;
}

fn SizeOnly(comptime suite: sdk.Suite) type {
    return sdk.Network(sdk.profiles.blakenet(suite, @splat(0)));
}

fn parseSuite(suite: u32) !sdk.Suite {
    return switch (suite) {
        1 => .blake3,
        2 => .blake2s,
        else => error.Unsupported,
    };
}

fn input(bytes: ?[*]const u8, size: u32) ![]const u8 {
    if (size > max_bytes) return error.InvalidInput;
    if (size == 0) return &.{};
    return (bytes orelse return error.InvalidInput)[0..size];
}

fn wordsInput(bytes: ?[*]const u8, size: u32) ![]sdk.Felt {
    return decodeWords(allocator, try input(bytes, size));
}

fn decodeWords(gpa: Allocator, bytes: []const u8) ![]sdk.Felt {
    if (bytes.len % 32 != 0) return error.InvalidInput;
    const words = try gpa.alloc(sdk.Felt, bytes.len / 32);
    errdefer gpa.free(words);
    for (words, 0..) |*word, i| word.* = try sdk.Felt.fromBytes(bytes[i * 32 ..][0..32].*);
    return words;
}

fn encodeCalls(comptime suite: sdk.Suite, bytes: []const u8) ![]sdk.Felt {
    const Net = SizeOnly(suite);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const temporary = arena.allocator();
    var rest = bytes;
    var calls: std.ArrayList(Net.Account.Call) = .empty;
    while (rest.len > 0) {
        if (rest.len < 68) return error.InvalidInput;
        const count = std.mem.readInt(u32, rest[64..68], .big);
        if (count > (rest.len - 68) / 32) return error.InvalidInput;
        const end = 68 + @as(usize, count) * 32;
        try calls.append(temporary, .{
            .to = try Net.ContractAddress.fromBytes(rest[0..32].*),
            .entrypoint = try sdk.Felt.fromBytes(rest[32..64].*),
            .calldata = try decodeWords(temporary, rest[68..end]),
        });
        rest = rest[end..];
    }
    return Net.Account.multicall(allocator, calls.items);
}

fn makeFrame(comptime suite: sdk.Suite, args: Prepare, digest: *Digest) ![]const u8 {
    const Net = SizeOnly(suite);
    const Runtime = sdk.RuntimeWire(suite);
    const fields: Runtime.Fields = .{
        .sender = try Net.Address.fromBytes(args.fields[0..32].*),
        .nonce = try sdk.Felt.fromBytes(args.fields[32..64].*),
        .bounds = .{ .l1_gas = bound(args.fields[64..88]), .l1_data_gas = bound(args.fields[88..112]), .l2_gas = bound(args.fields[112..136]) },
        .tip = std.mem.readInt(u64, args.fields[136..144], .big),
    };
    const prepared = switch (args.kind) {
        5 => blk: {
            if (args.extra.len != 0) return error.InvalidInput;
            const calldata = try decodeWords(allocator, args.data);
            defer allocator.free(calldata);
            break :blk try Runtime.prepare(allocator, args.genesis, fields, .{ .invoke = calldata }, null);
        },
        6 => blk: {
            try sdk.checkClass(allocator, args.data, args.extra, .{ .class_bytes = 4 * 1024 * 1024, .sierra_words = 1 << 20, .bytecode_words = 1 << 20 });
            break :blk try Runtime.prepare(allocator, args.genesis, fields, .{ .declare = .{
                .source = Net.sourceId(args.data),
                .compiled = Net.compiledId(args.extra),
            } }, args.data);
        },
        7 => blk: {
            if (args.data.len < 64 or args.extra.len != 0) return error.InvalidInput;
            const constructor = try decodeWords(allocator, args.data[64..]);
            defer allocator.free(constructor);
            break :blk try Runtime.prepare(allocator, args.genesis, fields, .{ .deploy_account = .{
                .source = .{ .bytes = args.data[0..32].* },
                .salt = try sdk.Felt.fromBytes(args.data[32..64].*),
                .constructor = constructor,
            } }, null);
        },
        else => return error.Unsupported,
    };
    digest.* = prepared.digest;
    return prepared.frame;
}

fn bound(bytes: *const [24]u8) @FieldType(@FieldType(sdk.RuntimeWire(.blake3).Fields, "bounds"), "l1_gas") {
    return .{ .amount = std.mem.readInt(u64, bytes[0..8], .big), .price = std.mem.readInt(u128, bytes[8..24], .big) };
}

fn write(bytes: []const u8, out: ?[*]u8, capacity: u32, written: *u32) Status {
    written.* = std.math.cast(u32, bytes.len) orelse return .invalid_input;
    if (bytes.len > capacity or out == null) return .buffer_too_small;
    @memcpy(out.?[0..bytes.len], bytes);
    return .ok;
}

fn writeWords(words: []const sdk.Felt, out: ?[*]u8, capacity: u32, written: *u32) Status {
    written.* = std.math.cast(u32, words.len * 32) orelse return .invalid_input;
    if (written.* > capacity or out == null) return .buffer_too_small;
    for (words, 0..) |word, i| out.?[i * 32 ..][0..32].* = word.bytes();
    return .ok;
}

fn failure(err: anyerror) Status {
    return switch (err) {
        error.OutOfMemory => .out_of_memory,
        error.Unsupported, error.UnsupportedSigner => .unsupported,
        else => .invalid_input,
    };
}

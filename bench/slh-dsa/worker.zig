const std = @import("std");
const slh = @import("slh-dsa");
const blake3 = slh.experimental_blake3;
const verify_batch = 16;
const max_samples = 31;

const Cursor = struct {
    bytes: []const u8,

    fn take(self: *Cursor, count: usize) ![]const u8 {
        if (count > self.bytes.len) return error.TruncatedFixture;
        defer self.bytes = self.bytes[count..];
        return self.bytes[0..count];
    }
};

const Case = struct {
    id: u16,
    secret: []const u8,
    public: []const u8,
    random: ?[]const u8,
    signature: []const u8,
    context: []const u8,
    message: []const u8,
};

fn pureCase(comptime Scheme: type, comptime experimental: bool, input: []const u8) !Case {
    var cursor: Cursor = .{ .bytes = input };
    const record_count = (try cursor.take(3))[2];
    _ = try cursor.take(Scheme.secret_key_bytes + Scheme.public_key_bytes);
    for (0..record_count) |_| {
        const header = try cursor.take(if (experimental) 6 else 8);
        const flags = header[if (experimental) 0 else 2];
        const context_len = if (experimental) header[1] else std.mem.readInt(u16, header[4..6], .big);
        const message_len = std.mem.readInt(u16, if (experimental) header[4..6] else header[6..8], .big);
        const secret = try cursor.take(Scheme.secret_key_bytes);
        const public = if (experimental) secret[2 * Scheme.seed_bytes ..] else try cursor.take(Scheme.public_key_bytes);
        const random = if (flags & 1 != 0) try cursor.take(Scheme.seed_bytes) else null;
        const signature = try cursor.take(Scheme.signature_bytes);
        const context = try cursor.take(context_len);
        const message = try cursor.take(message_len);
        // Suite B marks the pure interface. ACVP marks the prehashed interface.
        if ((flags & 2 != 0) == experimental) return .{
            .id = std.mem.readInt(u16, if (experimental) header[2..4] else header[0..2], .big),
            .secret = secret,
            .public = public,
            .random = random,
            .signature = signature,
            .context = context,
            .message = message,
        };
    }
    return error.NoPureFixture;
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 3) return error.ExpectedFixtureDirectoryAndSamples;
    const samples = try std.fmt.parseInt(usize, args[2], 10);
    if (samples == 0 or samples > max_samples) return error.InvalidSampleCount;
    var buffer: [4096]u8 = undefined;
    var file = std.Io.File.stdout().writer(init.io, &buffer);
    const writer = &file.interface;
    inline for (std.enums.values(slh.Variant)) |variant| {
        try run(slh.Fips205(variant), false, init.io, writer, allocator, args[1], samples);
    }
    inline for (std.enums.values(blake3.Variant)) |variant| {
        try run(blake3.Scheme(variant), true, init.io, writer, allocator, args[1], samples);
    }
    try writer.flush();
}

noinline fn sign(comptime Scheme: type, key: *const Scheme.SecretKey, item: *const Case, output: *Scheme.Signature) !void {
    std.mem.doNotOptimizeAway(item);
    if (item.random) |random| {
        try Scheme.sign(key, item.message, item.context, random[0..Scheme.seed_bytes], output);
    } else {
        try Scheme.signDeterministic(key, item.message, item.context, output);
    }
}

noinline fn verify(comptime Scheme: type, key: *const Scheme.PublicKey, item: *const Case, signature: *const Scheme.Signature, count: usize) !void {
    for (0..count) |_| {
        std.mem.doNotOptimizeAway(signature);
        if (!try Scheme.verify(key, item.message, item.context, signature)) return error.KnownSignatureMismatch;
    }
}

fn run(
    comptime Scheme: type,
    comptime experimental: bool,
    io: std.Io,
    writer: *std.Io.Writer,
    allocator: std.mem.Allocator,
    fixture_dir: []const u8,
    samples: usize,
) !void {
    const variant = comptime Scheme.parameter_set.name();
    const family = if (experimental) "blake3" else "acvp";
    const filename = try std.fs.path.join(allocator, &.{ fixture_dir, family, variant ++ ".kat" });
    const input = try std.Io.Dir.cwd().readFileAlloc(io, filename, allocator, .limited(1_000_000));
    const item = try pureCase(Scheme, experimental, input);
    const secret = try Scheme.secretKeyFromBytes(item.secret);
    const public = try Scheme.publicKeyFromBytes(item.public);
    var signature: Scheme.Signature = undefined;
    try sign(Scheme, &secret, &item, &signature);
    const output = if (experimental) &signature.bytes else &signature;
    if (!std.mem.eql(u8, item.signature, output)) return error.KnownSignatureMismatch;
    try verify(Scheme, &public, &item, &signature, verify_batch);

    var sign_samples: [max_samples]i96 = undefined;
    var verify_samples: [max_samples]i96 = undefined;
    const clock = std.Io.Clock.awake;
    for (0..samples) |i| {
        const sign_start = clock.now(io);
        try sign(Scheme, &secret, &item, &signature);
        sign_samples[i] = sign_start.durationTo(clock.now(io)).nanoseconds;
        if (!std.mem.eql(u8, item.signature, output)) return error.KnownSignatureMismatch;
        const verify_start = clock.now(io);
        try verify(Scheme, &public, &item, &signature, verify_batch);
        verify_samples[i] = verify_start.durationTo(clock.now(io)).nanoseconds;
    }
    try std.json.Stringify.value(.{
        .variant = variant,
        .vector = family ++ "/" ++ variant ++ ".kat",
        .test_id = item.id,
        .mode = if (item.random != null) "hedged, fixed fixture entropy" else "deterministic",
        .message_bytes = item.message.len,
        .context_bytes = item.context.len,
        .signature_bytes = item.signature.len,
        .sign_total_ns = sign_samples[0..samples],
        .verify_batch_total_ns = verify_samples[0..samples],
        .verify_calls_per_sample = verify_batch,
    }, .{}, writer);
    try writer.writeByte('\n');
    try writer.flush();
}

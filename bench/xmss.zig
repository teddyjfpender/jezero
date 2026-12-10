const std = @import("std");
const xmss = @import("xmss");

const Case = struct { message: []const u8, signature: []const u8 };
const header_bytes = 3 * xmss.seed_bytes + xmss.public_key_bytes;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 5) return error.ExpectedScenarioWorkloadIterationsSamples;
    const keygen = std.mem.eql(u8, args[1], "xmss_keygen");
    if (!keygen and !std.mem.eql(u8, args[1], "xmss_verify")) return error.InvalidRequest;
    const count = try std.fmt.parseInt(usize, args[3], 10);
    const samples = try std.fmt.parseInt(usize, args[4], 10);
    if (count == 0 or samples == 0 or (!keygen and count % 4 != 0)) return error.InvalidCounts;
    const input = try std.Io.Dir.cwd().readFileAlloc(init.io, args[2], init.arena.allocator(), .limited(16_384));
    if (input.len < header_bytes) return error.InvalidKnownAnswer;
    const seeds: xmss.Seeds = .{
        .secret_seed = input[0..32].*,
        .secret_prf = input[32..64].*,
        .public_seed = input[64..96].*,
    };
    const encoded = input[96..header_bytes];
    const public = try xmss.PublicKey.fromBytes(encoded);
    const cases = try parse(input[header_bytes..]);
    var tree: xmss.Tree = undefined;
    var key: xmss.SecretKey = undefined;
    defer key.clear();
    // This generation also warms keygen without counting setup time.
    xmss.keyGenFromSeed(&seeds, &tree, &key);
    if (!std.mem.eql(u8, encoded, &key.public_key.toBytes())) return error.KnownKeyMismatch;
    for (cases) |item| {
        if (!xmss.verify(&public, item.message, item.signature)) return error.KnownSignatureMismatch;
    }
    var altered = cases[0].signature[0..xmss.signature_bytes].*;
    altered[100] ^= 1;
    if (xmss.verify(&public, cases[0].message, &altered)) return error.UnexpectedAcceptance;

    if (!keygen) _ = try verify(cases, &public, 128);
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buffer);
    const clock = std.Io.Clock.awake;
    for (0..samples) |_| {
        const start = clock.now(init.io);
        const fingerprint = if (keygen) generate(&seeds, &tree, &key, count) else try verify(cases, &public, count);
        const elapsed = start.durationTo(clock.now(init.io)).nanoseconds;
        try stdout.interface.print("{d} {x:0>16}\n", .{ elapsed, fingerprint });
    }
    try stdout.interface.flush();
}

fn parse(input: []const u8) ![4]Case {
    var remaining = input;
    var cases: [4]Case = undefined;
    for (&cases) |*item| {
        if (remaining.len < 6) return error.InvalidKnownAnswer;
        const size: usize = std.mem.readInt(u16, remaining[4..6], .big);
        const end = 6 + size + xmss.signature_bytes;
        if (remaining.len < end) return error.InvalidKnownAnswer;
        item.* = .{ .message = remaining[6..][0..size], .signature = remaining[6 + size .. end] };
        if (!std.mem.eql(u8, remaining[0..4], item.signature[0..4])) return error.InvalidKnownAnswer;
        remaining = remaining[end..];
    }
    if (remaining.len != 0) return error.InvalidKnownAnswer;
    return cases;
}

noinline fn generate(seeds: *const xmss.Seeds, tree: *xmss.Tree, out: *xmss.SecretKey, count: usize) u64 {
    var fingerprint: u64 = 0;
    for (0..count) |_| {
        std.mem.doNotOptimizeAway(seeds);
        xmss.keyGenFromSeed(seeds, tree, out);
        std.mem.doNotOptimizeAway(tree);
        fingerprint +%= std.mem.readInt(u64, out.public_key.root[0..8], .big);
    }
    return fingerprint;
}

noinline fn verify(cases: [4]Case, key: *const xmss.PublicKey, count: usize) !u64 {
    for (0..count) |i| {
        const item = &cases[i % cases.len];
        std.mem.doNotOptimizeAway(item);
        if (!xmss.verify(key, item.message, item.signature)) return error.KnownSignatureMismatch;
    }
    return @intCast(count);
}

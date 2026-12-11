const std = @import("std");
const p256 = @import("p256");

const Digest = [32]u8;
const Signature = p256.Signature;
const workload_size = 32 + 32 + Signature.encoded_length;

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 5) return error.ExpectedScenarioWorkloadIterationsSamples;
    const sign = std.mem.eql(u8, args[1], "p256_sign_checked");
    if (!sign and !std.mem.eql(u8, args[1], "p256_verify")) return error.UnknownScenario;
    const iterations = try std.fmt.parseInt(usize, args[3], 10);
    const samples = try std.fmt.parseInt(usize, args[4], 10);
    if (iterations == 0 or iterations % 128 != 0 or samples == 0) return error.InvalidCounts;
    const input = try std.Io.Dir.cwd().readFileAlloc(init.io, args[2], allocator, .limited(workload_size + 1));
    if (input.len != workload_size) return error.InvalidWorkload;
    var key = try p256.Key.fromSecret(input[0..32].*);
    defer key.deinit();
    const digest: Digest = input[32..64].*;
    const signature = Signature.fromBytes(input[64..][0..Signature.encoded_length].*);
    try p256.verify(key.publicKey(), digest, signature);
    var altered = digest;
    altered[0] ^= 1;
    if (p256.verify(key.publicKey(), altered, signature)) |_| {
        return error.AcceptedAlteredDigest;
    } else |_| {}

    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buffer);
    const out = &stdout.interface;
    const clock = std.Io.Clock.awake;
    try run(init.io, &key, &digest, &signature, 128, sign);
    for (0..samples) |_| {
        const start = clock.now(init.io);
        try run(init.io, &key, &digest, &signature, iterations, sign);
        const elapsed = start.durationTo(clock.now(init.io)).nanoseconds;
        try out.print("{d} {x:0>16}\n", .{ elapsed, iterations });
    }
    try out.flush();
}

noinline fn run(io: std.Io, key: *const p256.Key, digest: *const Digest, signature: *const Signature, count: usize, sign: bool) !void {
    const public_key = key.publicKey();
    for (0..count) |_| {
        std.mem.doNotOptimizeAway(digest);
        if (sign) {
            std.mem.doNotOptimizeAway(try key.sign(io, digest.*));
        } else {
            std.mem.doNotOptimizeAway(signature);
            try p256.verify(public_key, digest.*, signature.*);
        }
    }
}

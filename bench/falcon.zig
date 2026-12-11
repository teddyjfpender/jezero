const std = @import("std");
const falcon = @import("falcon");

const packed_key_bytes = falcon.packed_words * 32;
const packed_signature_bytes = falcon.signature_words * 32;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 5) return error.InvalidRequest;
    const count = try std.fmt.parseInt(usize, args[3], 10);
    const samples = try std.fmt.parseInt(usize, args[4], 10);
    if (count == 0 or samples == 0) return error.InvalidCounts;
    if (std.mem.eql(u8, args[1], "falcon_shake_verify")) {
        try benchmark(.shake256, 32 + 40 + 2 * 2 * falcon.dimension, init, args[2], count, samples);
    } else if (std.mem.eql(u8, args[1], "falcon_blake2s_verify")) {
        try benchmark(.blake2s, 32, init, args[2], count, samples);
    } else {
        return error.InvalidRequest;
    }
}

fn benchmark(comptime hash: falcon.HashToPoint, wire_offset: usize, init: std.process.Init, path: []const u8, count: usize, samples: usize) !void {
    const len = wire_offset + packed_key_bytes + packed_signature_bytes;
    const input = try std.Io.Dir.cwd().readFileAlloc(init.io, path, init.arena.allocator(), .limited(len + 1));
    if (input.len != len) return error.InvalidFixture;

    const words = input[wire_offset..][0..packed_key_bytes];
    const signature = input[wire_offset + packed_key_bytes ..][0..packed_signature_bytes];
    const key = try falcon.PublicKey.fromPacked(@ptrCast(words));
    const sig = try falcon.Signature.fromWords(@ptrCast(signature));
    const digest = input[0..32].*;
    try falcon.verify(&key, digest, &sig, hash);
    var altered = digest;
    altered[31] ^= 1;
    if (falcon.verify(&key, altered, &sig, hash)) |_| {
        return error.TamperedFixtureAccepted;
    } else |err| {
        if (err != error.InvalidSignature) return err;
    }

    _ = try run(hash, &key, digest, &sig, 128);
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buffer);
    const clock = std.Io.Clock.awake;
    for (0..samples) |_| {
        const start = clock.now(init.io);
        const fingerprint = try run(hash, &key, digest, &sig, count);
        const elapsed = start.durationTo(clock.now(init.io)).nanoseconds;
        try stdout.interface.print("{d} {x:0>16}\n", .{ elapsed, fingerprint });
    }
    try stdout.interface.flush();
}

noinline fn run(comptime hash: falcon.HashToPoint, key: *const falcon.PublicKey, digest: [32]u8, signature: *const falcon.Signature, count: usize) !u64 {
    for (0..count) |_| {
        std.mem.doNotOptimizeAway(signature);
        try falcon.verify(key, digest, signature, hash);
    }
    return @intCast(count);
}

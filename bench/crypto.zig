const std = @import("std");
const stark = @import("starknet-hash");
const p384 = @import("p384");

const Scenario = enum {
    pedersen,
    pedersen_many8,
    poseidon,
    poseidon_many8,
    p384_sign_checked,
    p384_verify,
};

const Record = [8]u252;
const P384Case = struct { digest: p384.Digest, signature: p384.Signature };

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 5) return error.ExpectedScenarioWorkloadIterationsSamples;
    const scenario = std.meta.stringToEnum(Scenario, args[1]) orelse return error.UnknownScenario;
    const iterations = try std.fmt.parseInt(usize, args[3], 10);
    const samples = try std.fmt.parseInt(usize, args[4], 10);
    if (iterations == 0 or iterations % 128 != 0 or samples == 0) return error.InvalidCounts;
    const input = try std.Io.Dir.cwd().readFileAlloc(init.io, args[2], init.arena.allocator(), .limited(32_769));
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buffer);
    const out = &stdout.interface;
    switch (scenario) {
        .p384_sign_checked, .p384_verify => try benchmarkP384(
            init.io,
            out,
            input,
            iterations,
            samples,
            scenario == .p384_sign_checked,
        ),
        inline else => |operation| try benchmarkHash(operation, init.io, out, input, iterations, samples),
    }
    try out.flush();
}

fn benchmarkHash(
    comptime scenario: Scenario,
    io: std.Io,
    out: *std.Io.Writer,
    input: []const u8,
    iterations: usize,
    samples: usize,
) !void {
    var corpus: [128]Record = undefined;
    if (input.len != 128 * 8 * 32) return error.InvalidWorkload;
    for (&corpus, 0..) |*record, row| {
        for (record, 0..) |*felt, col| {
            const raw = std.mem.readInt(u256, input[(row * 8 + col) * 32 ..][0..32], .big);
            if (raw >= stark.modulus) return error.InvalidWorkload;
            felt.* = @intCast(raw);
        }
    }
    const clock = std.Io.Clock.awake;
    std.mem.doNotOptimizeAway(runHash(scenario, &corpus, corpus.len));
    for (0..samples) |_| {
        const start = clock.now(io);
        const fingerprint = runHash(scenario, &corpus, iterations);
        const elapsed = start.durationTo(clock.now(io)).nanoseconds;
        try out.print("{d} {x:0>16}\n", .{ elapsed, fingerprint });
    }
}

noinline fn runHash(comptime scenario: Scenario, corpus: *const [128]Record, iterations: usize) u64 {
    var fingerprint: u64 = 0;
    for (0..iterations) |i| {
        const record = &corpus[i % corpus.len];
        std.mem.doNotOptimizeAway(record);
        const result = switch (scenario) {
            .pedersen => stark.pedersen(record[0], record[1]),
            .pedersen_many8 => stark.pedersenMany(record),
            .poseidon => stark.poseidon(record[0], record[1]),
            .poseidon_many8 => stark.poseidonMany(record),
            else => unreachable,
        };
        var bytes: [32]u8 = undefined;
        std.mem.writeInt(u256, &bytes, result, .big);
        fingerprint +%= std.mem.readInt(u64, bytes[24..32], .big);
    }
    return fingerprint;
}

fn benchmarkP384(io: std.Io, out: *std.Io.Writer, input: []const u8, iterations: usize, samples: usize, sign: bool) !void {
    if (input.len != 48 + 97 + 2 * (48 + 96)) return error.InvalidWorkload;
    var key = try p384.Key.fromSecret(input[0..48].*);
    defer key.deinit();
    const public = try p384.PublicKey.fromSec1(input[48..145]);
    var cases: [2]P384Case = undefined;
    for (&cases, 0..) |*case, i| {
        const offset = 145 + i * 144;
        case.* = .{
            .digest = input[offset..][0..48].*,
            .signature = try p384.Signature.fromBytes(input[offset + 48 ..][0..96]),
        };
        try p384.verify(public, case.digest, case.signature);
    }
    const clock = std.Io.Clock.awake;
    try runP384(io, &key, public, cases, 128, sign);
    for (0..samples) |_| {
        const start = clock.now(io);
        try runP384(io, &key, public, cases, iterations, sign);
        const elapsed = start.durationTo(clock.now(io)).nanoseconds;
        try out.print("{d} {x:0>16}\n", .{ elapsed, iterations });
    }
}

noinline fn runP384(io: std.Io, key: *const p384.Key, public: p384.PublicKey, cases: [2]P384Case, count: usize, sign: bool) !void {
    for (0..count) |i| {
        const case = &cases[i % cases.len];
        std.mem.doNotOptimizeAway(case);
        if (sign) {
            std.mem.doNotOptimizeAway(try key.sign(io, case.digest));
        } else {
            try p384.verify(public, case.digest, case.signature);
        }
    }
}

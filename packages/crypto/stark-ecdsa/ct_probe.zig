const std = @import("std");
const ecdsa = @import("root.zig");
const audit = @import("signing.zig");

pub fn main(init: std.process.Init) !void {
    const argv = try init.minimal.args.toSlice(init.arena.allocator());
    const io = init.io;
    if (argv.len == 2 and std.mem.eql(u8, argv[1], "--memcheck")) {
        if (std.valgrind.runningOnValgrind() == 0) return error.ValgrindRequired;
        for (0..4) |index| {
            var secret = makeKey(io, @truncate(index));
            defer std.crypto.secureZero(u8, &secret);
            var key = try ecdsa.Key.fromSecret(secret);
            defer key.deinit();
            const signature = try key.sign(io, index);
            if (!(try ecdsa.verify(key.publicKey(), index, signature))) return error.VerificationFailed;
        }
        return;
    }
    const count = if (argv.len == 2) try std.fmt.parseInt(usize, argv[1], 10) else 1000;
    if (count < 50 or count > 50_000) return error.InvalidSampleCount;
    _ = try std.Io.Clock.cpu_thread.resolution(io);
    const clock = std.Io.Clock.cpu_thread;
    var samples = [2]Stats{ .{}, .{} };
    var visits = [2]usize{ 0, 0 };

    // Randomly interleave the classes until they each have the same sample count.
    while (visits[0] < count or visits[1] < count) {
        var random_byte: [1]u8 = undefined;
        io.random(&random_byte);
        const group: u1 = if (visits[0] == count) 1 else if (visits[1] == count) 0 else @truncate(random_byte[0]);
        var secret = makeKey(io, group);
        defer std.crypto.secureZero(u8, &secret);
        const begin = clock.now(io);
        var key = try ecdsa.Key.fromSecret(secret);
        defer key.deinit();
        try audit.sampleSecretSigningForAudit(&key);
        const end = clock.now(io);
        visits[group] += 1;
        // The first 20 operations preheat the implementation as well as the CPU.
        if (visits[group] > 10)
            samples[group].add(@floatFromInt(begin.durationTo(end).nanoseconds));
    }

    const t = Stats.welch(samples[0], samples[1]);
    var buffer: [1024]u8 = undefined;
    var output = std.Io.File.stdout().writer(io, &buffer);
    try output.interface.print("Stark ECDSA secret-phase timing n={d}+{d}, mean ns={d:.0}/{d:.0}, Welch t={d:.3}\n", .{
        samples[0].count,
        samples[1].count,
        samples[0].mean,
        samples[1].mean,
        t,
    });
    try output.interface.flush();
    if (@abs(t) > 4.5) return error.TimingDistinguishable;
}

fn makeKey(io: std.Io, group: u1) [32]u8 {
    var secret: [32]u8 = @splat(0);
    if (group == 1) io.random(&secret);
    secret[0] &= 7;
    secret[31] |= 1;
    return secret;
}

const Stats = struct {
    count: usize = 0,
    mean: f64 = 0,
    m2: f64 = 0,

    fn add(self: *Stats, value: f64) void {
        self.count += 1;
        const delta = value - self.mean;
        self.mean += delta / @as(f64, @floatFromInt(self.count));
        self.m2 += delta * (value - self.mean);
    }

    fn welch(a: Stats, b: Stats) f64 {
        const n1: f64 = @floatFromInt(a.count);
        const n2: f64 = @floatFromInt(b.count);
        const variance = a.m2 / (n1 * (n1 - 1)) + b.m2 / (n2 * (n2 - 1));
        return (a.mean - b.mean) / @sqrt(variance);
    }
};

const std = @import("std");
const ecdsa = @import("stark-ecdsa");

const fixture_count = 6;
const record_size = 5 * 32 + 1;
const Row = struct {
    key: ecdsa.Key,
    message: u252,
    public_x: u252,
    signature: ecdsa.Signature,

    fn parse(bytes: *const [record_size]u8) !Row {
        if (bytes[160] > 1) return error.InvalidFixture;
        return .{
            .key = try ecdsa.Key.fromSecret(bytes[0..32].*),
            .message = try readFelt(bytes[32..64]),
            .public_x = try readFelt(bytes[64..96]),
            .signature = .{
                .r = try readFelt(bytes[96..128]),
                .s = try readFelt(bytes[128..160]),
                .parity = if (bytes[160] == 0) .even else .odd,
            },
        };
    }

    fn check(row: *const Row) !void {
        if (row.key.publicKey() != row.public_x) return error.PublicKeyMismatch;
        const actual = try row.key.signDeterministic(row.message);
        if (!std.meta.eql(actual, row.signature)) return error.SignatureMismatch;
        if (!try ecdsa.verify(row.public_x, row.message, row.signature)) return error.InvalidKnownSignature;
        if (try ecdsa.verify(row.public_x, row.message ^ 1, row.signature)) return error.AcceptedAlteredMessage;
    }
};

fn readFelt(bytes: *const [32]u8) !u252 {
    const value = std.mem.readInt(u256, bytes, .big);
    if (value > std.math.maxInt(u252)) return error.InvalidFixture;
    return @intCast(value);
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 5) return error.ExpectedScenarioWorkloadIterationsSamples;
    const signing = std.mem.eql(u8, args[1], "sign_checked");
    if (!signing and !std.mem.eql(u8, args[1], "verify_compressed_x")) return error.UnknownScenario;
    const count = try std.fmt.parseInt(usize, args[3], 10);
    const samples = try std.fmt.parseInt(usize, args[4], 10);
    if (count == 0 or count % fixture_count != 0 or samples == 0) return error.InvalidCounts;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, args[2], allocator, .limited(fixture_count * record_size + 1));
    if (bytes.len != fixture_count * record_size) return error.InvalidFixture;
    var rows: [fixture_count]Row = undefined;
    var initialized: usize = 0;
    defer for (rows[0..initialized]) |*row| row.key.deinit();
    for (&rows, 0..) |*row, index| {
        row.* = try Row.parse(bytes[index * record_size ..][0..record_size]);
        initialized += 1;
        try row.check();
    }

    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buffer);
    const clock = std.Io.Clock.awake;
    std.mem.doNotOptimizeAway(try run(&rows, 24, signing));
    for (0..samples) |_| {
        const start = clock.now(init.io);
        const checksum = try run(&rows, count, signing);
        const elapsed = start.durationTo(clock.now(init.io)).nanoseconds;
        try stdout.interface.print("{d} {x:0>16}\n", .{ elapsed, checksum });
    }
    try stdout.interface.flush();
}

noinline fn run(rows: *const [fixture_count]Row, count: usize, signing: bool) !u64 {
    var checksum: u64 = 0;
    for (0..count / fixture_count) |_| {
        for (rows) |*row| {
            std.mem.doNotOptimizeAway(row);
            if (signing) {
                const signature = try row.key.signDeterministic(row.message);
                const parity: u64 = @backingInt(signature.parity orelse return error.MissingParity);
                checksum +%= @as(u64, @truncate(signature.r ^ signature.s)) ^ parity;
            } else {
                if (!try ecdsa.verify(row.public_x, row.message, row.signature)) return error.InvalidKnownSignature;
                checksum +%= @truncate(row.signature.r);
            }
        }
    }
    return checksum;
}

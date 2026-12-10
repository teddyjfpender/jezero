const std = @import("std");
const blake = @import("blake");
const sha2 = @import("sha2");
const keccak = @import("keccak");

const Algorithm = enum {
    blake2s,
    blake3,
    sha384,
    sha3_384,
    keccak256,

    fn implementation(comptime self: Algorithm) type {
        return switch (self) {
            .blake2s => blake.Blake2s256,
            .blake3 => blake.Blake3,
            .sha384 => sha2.Sha384,
            .sha3_384 => keccak.Sha3_384,
            .keccak256 => keccak.Keccak256,
        };
    }
};

const corpus_size = 128;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 5) return error.ExpectedScenarioWorkloadIterationsSamples;
    const split = std.mem.indexOfScalar(u8, args[1], ':') orelse return error.InvalidRequest;
    const algorithm = std.meta.stringToEnum(Algorithm, args[1][0..split]) orelse return error.InvalidRequest;
    const iterations = try std.fmt.parseInt(usize, args[3], 10);
    const samples = try std.fmt.parseInt(usize, args[4], 10);
    if (iterations == 0 or iterations % corpus_size != 0 or samples == 0) return error.InvalidCounts;
    const file = try std.Io.Dir.cwd().readFileAlloc(init.io, args[2], init.arena.allocator(), .limited(1024 * 1024));
    if (file.len < 12) return error.InvalidWorkload;
    const kat_len = std.mem.readInt(u32, file[0..4], .big);
    const digest_len = std.mem.readInt(u32, file[4..8], .big);
    const size = std.mem.readInt(u32, file[8..12], .big);
    if (size != 64 and size != 4096) return error.InvalidWorkload;
    const fields = 12 + @as(usize, kat_len) + digest_len;
    if (fields + size * corpus_size != file.len) return error.InvalidWorkload;
    const kat = file[12..][0..kat_len];
    const expected = file[12 + kat_len .. fields];
    const corpus = file[fields..];
    var buffer: [4096]u8 = undefined;
    var output = std.Io.File.stdout().writer(init.io, &buffer);
    const clock = std.Io.Clock.awake;

    switch (algorithm) {
        inline else => |mode| {
            const Hash = mode.implementation();
            var known: [Hash.digest_length]u8 = undefined;
            Hash.hash(kat, &known, .{});
            if (!std.mem.eql(u8, &known, expected)) return error.KnownAnswerMismatch;
            std.mem.doNotOptimizeAway(run(Hash, corpus, size, corpus_size));
            for (0..samples) |_| {
                const start = clock.now(init.io);
                const fingerprint = run(Hash, corpus, size, iterations);
                const elapsed = start.durationTo(clock.now(init.io)).nanoseconds;
                try output.interface.print("{d} {x:0>16}\n", .{ elapsed, fingerprint });
            }
        },
    }
    try output.interface.flush();
}

noinline fn run(comptime Hash: type, corpus: []const u8, size: usize, count: usize) u64 {
    var fingerprint: u64 = 0;
    for (0..count) |index| {
        const input = corpus[index % corpus_size * size ..][0..size];
        std.mem.doNotOptimizeAway(input.ptr);
        var digest: [Hash.digest_length]u8 = undefined;
        Hash.hash(input, &digest, .{});
        fingerprint +%= std.mem.readInt(u64, digest[0..8], .big);
    }
    return fingerprint;
}

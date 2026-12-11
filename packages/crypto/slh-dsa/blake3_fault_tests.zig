const builtin = @import("builtin");
const std = @import("std");
const fault = @import("fastslhdsa").fault;
const Scheme = @import("blake3.zig").Scheme(.blake3_128f);

test "hardened BLAKE3 signer detects transient faults and clears output" {
    // The upstream fault injector counts hits with 64-bit atomics.
    if (builtin.target.cpu.arch == .wasm32) return error.SkipZigTest;

    const seeds: Scheme.KeySeeds = .{
        .secret_seed = @splat(1),
        .secret_prf = @splat(2),
        .public_seed = @splat(3),
    };
    var keys: Scheme.KeyPair = undefined;
    Scheme.keyGenFromSeed(&seeds, &keys);
    const extra: Scheme.Seed = @splat(4);
    var signature: Scheme.Signature = undefined;
    try Scheme.sign(&keys.secret_key, "message", "test context", &extra, &signature);
    try std.testing.expect(try Scheme.verify(&keys.public_key, "message", "test context", &signature));

    for ([_]fault.Point{ .randomizer, .fors_node, .xmss_node }) |point| {
        fault.begin(.{ .point = point, .occurrence = 0, .bit = 7 });
        const result = Scheme.sign(&keys.secret_key, "message", "test context", &extra, &signature);
        const report = fault.end();
        try std.testing.expect(report.fired);
        try std.testing.expectError(error.FaultDetected, result);
        try std.testing.expect(std.mem.allEqual(u8, &signature.bytes, 0));
    }
}

test "packed BLAKE3 F, H and PRF match the streaming transcript" {
    const upstream = @import("fastslhdsa").slhdsa;
    const Blake3 = std.crypto.hash.Blake3;
    var prng = std.Random.DefaultPrng.init(0x439b);
    const random = prng.random();
    const address: upstream.address.Address = .{
        .layer = 2,
        .tree = 0x1020_3040_5060_7080,
        .type = .wots_hash,
        .key_pair = 17,
        .chain_or_height = 8,
        .hash_or_index = 3,
    };
    var encoded: [upstream.address.bytes_full]u8 = undefined;
    address.toBytes(&encoded);
    inline for (.{ "shake_128s", "shake_192s", "shake_256s" }) |name| {
        const params = comptime blk: {
            var params = @field(upstream.params, name);
            params.family = .blake3;
            break :blk params;
        };
        const n = params.n;
        const Hash = upstream.hash.Hash(params);
        for (0..32) |_| {
            var seed: [n]u8 = undefined;
            var left: [n]u8 = undefined;
            var right: [n]u8 = undefined;
            random.bytes(&seed);
            random.bytes(&left);
            random.bytes(&right);
            const context = Hash.init(&seed);

            var oracle = Blake3.init(.{});
            oracle.update(&seed);
            oracle.update(&encoded);
            oracle.update(&left);
            var expected: [n]u8 = undefined;
            oracle.final(&expected);
            var in_place = left;
            context.f(&address, &in_place, &in_place);
            try std.testing.expectEqual(expected, in_place);
            var actual: [n]u8 = undefined;
            context.prf(&address, &left, &actual);
            try std.testing.expectEqual(expected, actual);

            oracle.update(&right);
            oracle.final(&expected);
            context.h(&address, &left, &right, &actual);
            try std.testing.expectEqual(expected, actual);
        }
    }
}

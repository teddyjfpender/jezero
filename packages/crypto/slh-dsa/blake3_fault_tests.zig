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

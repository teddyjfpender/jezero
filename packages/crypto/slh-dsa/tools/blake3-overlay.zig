//! Build-only extension of the pinned fastslhdsa source. The dependency
//! checkout is read-only. All edited sources go to the build cache.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Dir = std.Io.Dir;

const routes = [_]struct { path: []const u8, patch: *const fn (Allocator, []const u8) anyerror![]const u8 }{
    .{ .path = "slhdsa/params.zig", .patch = patchParams },
    .{ .path = "slhdsa/hash.zig", .patch = patchHash },
    .{ .path = "slhdsa/kernels/root.zig", .patch = patchKernels },
};

pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(a);
    if (args.len != 3 or std.mem.eql(u8, args[1], args[2])) return error.ExpectedSourceAndOutput;
    const input = try Dir.cwd().openDir(io, args[1], .{ .iterate = true });
    defer input.close(io);
    const output = try Dir.cwd().createDirPathOpen(io, args[2], .{});
    defer output.close(io);
    var walker = try input.walk(a);
    defer walker.deinit();
    var changed: usize = 0;
    while (try walker.next(io)) |entry| switch (entry.kind) {
        .directory => try output.createDirPath(io, entry.path),
        .file => {
            for (routes) |route| {
                if (std.mem.eql(u8, entry.path, route.path)) {
                    const source = try entry.dir.readFileAlloc(io, entry.basename, a, .limited(128 * 1024));
                    try output.writeFile(io, .{ .sub_path = entry.path, .data = try route.patch(a, source) });
                    changed += 1;
                    break;
                }
            } else {
                try entry.dir.copyFile(entry.basename, output, entry.path, io, .{ .replace = true });
            }
        },
        else => return error.UnexpectedDependencyEntry,
    };
    if (changed != routes.len) return error.IncompleteOverlay;
}

fn replace(a: Allocator, input: []const u8, original: []const u8, with: []const u8) ![]const u8 {
    if (std.mem.count(u8, input, original) != 1) {
        std.debug.print("fastslhdsa overlay expected one match for {s}\n", .{original});
        return error.UpstreamSourceMismatch;
    }
    return std.mem.replaceOwned(u8, a, input, original, with);
}

fn patchParams(a: Allocator, source: []const u8) ![]const u8 {
    return replace(a, source, "enum { sha2, shake }", "enum { sha2, shake, blake3 }");
}

fn patchKernels(a: Allocator, source: []const u8) ![]const u8 {
    return replace(a, source, ".shake => shake.enabled,", ".shake => shake.enabled,\n        .blake3 => false,");
}

fn patchHash(a: Allocator, source: []const u8) ![]const u8 {
    var changed = try replace(a, source, "const Shake256 = keccak.Shake256;", "const Shake256 = keccak.Shake256;\nconst Blake3 = std.crypto.hash.Blake3;");
    inline for (.{ .{ "input", "1" }, .{ " left, right ", "2" }, .{ "sk_seed", "1" } }) |call| {
        const inputs = call[0];
        const original = ".shake => self.shake(address, &.{" ++ inputs ++ "}, out),";
        const extra = "\n                .blake3 => self.blake3FixedTweak(" ++ call[1] ++ ", address, .{" ++ inputs ++ "}, out),";
        changed = try replace(a, changed, original, original ++ extra);
    }
    const shake_stream = ".shake => {\n                    var hasher = Shake256.init();\n                    ";
    changed = try replace(a, changed, shake_stream ++ "var full:", ".blake3 => self.blake3Tweak(address, &.{input}, out),\n                " ++ shake_stream ++ "var full:");
    inline for (.{
        .{ "sk_prf", "sk_prf, opt_rand" },
        .{ "randomizer", "randomizer, pk_seed, pk_root" },
    }) |fields| {
        const original = shake_stream ++ "hasher.update(" ++ fields[0] ++ ");";
        const extra = ".blake3 => blake3Hash(&.{ " ++ fields[1] ++ " }, message.slices(), out),\n                ";
        changed = try replace(a, changed, original, extra ++ original);
    }
    const anchor = "        /// F, H or PRF: PK.seed || ADRS || inputs";
    return replace(a, changed, anchor, blake3_helpers ++ anchor);
}

const blake3_helpers =
    \\        fn blake3FixedTweak(self: *const Self, comptime input_count: usize, address: *const Address, inputs: [input_count]*const [n]u8, out: *[n]u8) void {
    \\            const prefix_length = n + address_mod.bytes_full;
    \\            var bytes: [prefix_length + input_count * n]u8 = undefined;
    \\            bytes[0..n].* = self.pk_seed;
    \\            address.toBytes(bytes[n..prefix_length]);
    \\            inline for (0..input_count) |i| bytes[prefix_length + i * n ..][0..n].* = inputs[i].*;
    \\            Blake3.hash(&bytes, out, .{});
    \\            std.crypto.secureZero(u8, bytes[prefix_length..]);
    \\        }
    \\
    \\        fn blake3Tweak(self: *const Self, address: *const Address, inputs: []const []const u8, out: *[n]u8) void {
    \\            var encoded: [address_mod.bytes_full]u8 = undefined;
    \\            address.toBytes(&encoded);
    \\            blake3Hash(&.{ &self.pk_seed, &encoded }, inputs, out);
    \\        }
    \\
    \\        fn blake3Hash(prefix: []const []const u8, parts: []const []const u8, out: []u8) void {
    \\            var state = Blake3.init(.{});
    \\            for (prefix) |part| state.update(part);
    \\            for (parts) |part| state.update(part);
    \\            state.final(out);
    \\        }
    \\
++ "\n";

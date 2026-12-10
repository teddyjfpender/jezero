const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const imports = [_]std.Build.Module.Import{
        .{ .name = "calldata-abi", .module = b.dependency("calldata_abi", .{ .target = target, .optimize = optimize }).module("calldata-abi") },
        .{ .name = "state-proof", .module = b.dependency("state_proof", .{ .target = target, .optimize = optimize }).module("state-proof") },
        .{ .name = "identifiers", .module = b.dependency("identifiers", .{ .target = target, .optimize = optimize }).module("identifiers") },
        .{ .name = "primitives", .module = b.dependency("primitives", .{ .target = target, .optimize = optimize }).module("primitives") },
        .{ .name = "profiles", .module = b.dependency("profiles", .{ .target = target, .optimize = optimize }).module("profiles") },
        .{ .name = "transactions", .module = b.dependency("transactions", .{ .target = target, .optimize = optimize }).module("transactions") },
        .{ .name = "accounts", .module = b.dependency("accounts", .{ .target = target, .optimize = optimize }).module("accounts") },
        .{ .name = "p384", .module = b.dependency("p384", .{ .target = target, .optimize = optimize }).module("p384") },
        .{ .name = "keccak", .module = b.dependency("keccak", .{ .target = target, .optimize = optimize }).module("keccak") },
        .{ .name = "stark-ecdsa", .module = b.dependency("stark_ecdsa", .{ .target = target, .optimize = optimize }).module("stark-ecdsa") },
        .{ .name = "starknet-hash", .module = b.dependency("starknet_hash", .{ .target = target, .optimize = optimize }).module("starknet-hash") },
        .{ .name = "starknet-rpc", .module = b.dependency("starknet_rpc", .{ .target = target, .optimize = optimize }).module("starknet-rpc") },
        .{ .name = "wallet-rpc", .module = b.dependency("wallet_rpc", .{ .target = target, .optimize = optimize }).module("wallet-rpc") },
        .{ .name = "jsonrpc", .module = b.dependency("jsonrpc", .{ .target = target, .optimize = optimize }).module("jsonrpc") },
        .{ .name = "admission", .module = b.dependency("admission", .{ .target = target, .optimize = optimize }).module("admission") },
    };
    const module = b.addModule("sdk", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &imports,
    });
    const tests = b.addTest(.{ .root_module = module });
    b.step("test", "Run package tests").dependOn(&b.addRunArtifact(tests).step);
    const live = b.addExecutable(.{
        .name = "starknet-account-live",
        .root_module = b.createModule(.{
            .root_source_file = b.path("live_starknet.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &imports,
        }),
    });
    b.step("live-starknet", "Install the live Starknet account test executable").dependOn(&b.addInstallArtifact(live, .{}).step);
}

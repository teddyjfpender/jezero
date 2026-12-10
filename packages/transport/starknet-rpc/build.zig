const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const imports = [_]std.Build.Module.Import{
        .{ .name = "jsonrpc", .module = b.dependency("jsonrpc", .{ .target = target, .optimize = optimize }).module("jsonrpc") },
        .{ .name = "profiles", .module = b.dependency("profiles", .{ .target = target, .optimize = optimize }).module("profiles") },
        .{ .name = "starknet-transactions", .module = b.dependency("starknet_transactions", .{ .target = target, .optimize = optimize }).module("starknet-transactions") },
        .{ .name = "starknet-identifiers", .module = b.dependency("starknet_identifiers", .{ .target = target, .optimize = optimize }).module("starknet-identifiers") },
        .{ .name = "primitives", .module = b.dependency("primitives", .{ .target = target, .optimize = optimize }).module("primitives") },
    };
    const module = b.addModule("starknet-rpc", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &imports,
    });
    const tests = b.addTest(.{ .root_module = module });
    b.step("test", "Run package tests").dependOn(&b.addRunArtifact(tests).step);
    const live = b.addExecutable(.{
        .name = "starknet-rpc-live",
        .root_module = b.createModule(.{
            .root_source_file = b.path("live.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &imports,
        }),
    });
    b.installArtifact(live);
}

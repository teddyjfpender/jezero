const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("wallet-rpc", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "state-proof", .module = b.dependency("state_proof", .{ .target = target, .optimize = optimize }).module("state-proof") },
            .{ .name = "primitives", .module = b.dependency("primitives", .{ .target = target, .optimize = optimize }).module("primitives") },
            .{ .name = "jsonrpc", .module = b.dependency("jsonrpc", .{ .target = target, .optimize = optimize }).module("jsonrpc") },
            .{ .name = "profiles", .module = b.dependency("profiles", .{ .target = target, .optimize = optimize }).module("profiles") },
            .{ .name = "identifiers", .module = b.dependency("identifiers", .{ .target = target, .optimize = optimize }).module("identifiers") },
            .{ .name = "transactions", .module = b.dependency("transactions", .{ .target = target, .optimize = optimize }).module("transactions") },
        },
    });
    const tests = b.addTest(.{ .root_module = module });
    b.step("test", "Run package tests").dependOn(&b.addRunArtifact(tests).step);
}

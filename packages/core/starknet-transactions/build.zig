const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("starknet-transactions", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "starknet-hash", .module = b.dependency("starknet_hash", .{ .target = target, .optimize = optimize }).module("starknet-hash") },
            .{ .name = "starknet-identifiers", .module = b.dependency("starknet_identifiers", .{ .target = target, .optimize = optimize }).module("starknet-identifiers") },
            .{ .name = "primitives", .module = b.dependency("primitives", .{ .target = target, .optimize = optimize }).module("primitives") },
            .{ .name = "profiles", .module = b.dependency("profiles", .{ .target = target, .optimize = optimize }).module("profiles") },
        },
    });
    const tests = b.addTest(.{ .root_module = module });
    b.step("test", "Run package tests").dependOn(&b.addRunArtifact(tests).step);
}

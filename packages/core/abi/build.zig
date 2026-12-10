const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("calldata-abi", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "keccak", .module = b.dependency("keccak", .{ .target = target, .optimize = optimize }).module("keccak") },
            .{ .name = "primitives", .module = b.dependency("primitives", .{ .target = target, .optimize = optimize }).module("primitives") },
        },
    });
    const tests = b.addTest(.{ .root_module = module });
    b.step("test", "Run package tests").dependOn(&b.addRunArtifact(tests).step);
}

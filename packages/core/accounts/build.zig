const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("accounts", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "falcon", .module = b.dependency("falcon", .{ .target = target, .optimize = optimize }).module("falcon") },
            .{ .name = "p256", .module = b.dependency("p256", .{ .target = target, .optimize = optimize }).module("p256") },
            .{ .name = "identifiers", .module = b.dependency("identifiers", .{ .target = target, .optimize = optimize }).module("identifiers") },
            .{ .name = "primitives", .module = b.dependency("primitives", .{ .target = target, .optimize = optimize }).module("primitives") },
            .{ .name = "profiles", .module = b.dependency("profiles", .{ .target = target, .optimize = optimize }).module("profiles") },
            .{ .name = "transactions", .module = b.dependency("transactions", .{ .target = target, .optimize = optimize }).module("transactions") },
            .{ .name = "keccak", .module = b.dependency("keccak", .{ .target = target, .optimize = optimize }).module("keccak") },
        },
    });
    const tests = b.addTest(.{ .root_module = module });
    b.step("test", "Run package tests").dependOn(&b.addRunArtifact(tests).step);
}

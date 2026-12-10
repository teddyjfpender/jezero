const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("stark-ecdsa", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "starknet-hash", .module = b.dependency("starknet_hash", .{ .target = target, .optimize = optimize }).module("starknet-hash") },
        },
    });
    const probe_module = b.createModule(.{
        .root_source_file = b.path("ct_probe.zig"),
        .target = target,
        .optimize = optimize,
        .valgrind = target.result.os.tag == .linux,
        .imports = &.{
            .{ .name = "starknet-hash", .module = b.dependency("starknet_hash", .{ .target = target, .optimize = optimize }).module("starknet-hash") },
        },
    });
    const probe = b.addExecutable(.{ .name = "stark-ecdsa-ct", .root_module = probe_module });
    const install_probe = b.addInstallArtifact(probe, .{});
    b.step("ct-probe", "Build the side-channel probe executable").dependOn(&install_probe.step);
    const run_probe = b.addRunArtifact(probe);
    if (b.option(usize, "ct-samples", "Number of tests per timing class")) |samples|
        run_probe.addArg(b.fmt("{d}", .{samples}));
    b.step("ct-check", "Sample fixed-versus-random secret-phase timing").dependOn(&run_probe.step);
    const tests = b.addTest(.{ .root_module = module });
    b.step("test", "Run package tests").dependOn(&b.addRunArtifact(tests).step);
}

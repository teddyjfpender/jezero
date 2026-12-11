const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const dependency = b.dependency("slh_dsa", .{
        .target = target,
        .optimize = optimize,
        .experimental_blake3 = true,
    });
    const worker = b.addExecutable(.{
        .name = "slh-dsa-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("worker.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "slh-dsa", .module = dependency.module("slh-dsa") }},
        }),
    });
    b.installArtifact(worker);
}

const std = @import("std");

const Sha256Backend = enum { auto, portable, sha_ni, avx2, avx512, aarch64 };

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const backend = b.option(Sha256Backend, "sha256_backend", "fastslhdsa SHA-256 backend") orelse .auto;
    _ = b.addModule("slh-dsa", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{
            .name = "fastslhdsa",
            .module = b.dependency("fastslhdsa", .{
                .target = target,
                .optimize = optimize,
                .sha256_backend = backend,
            }).module("fastslhdsa"),
        }},
    });
}

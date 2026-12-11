const std = @import("std");

const Sha256Backend = enum { auto, portable, sha_ni, avx2, avx512, aarch64 };

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const backend = b.option(Sha256Backend, "sha256_backend", "fastslhdsa SHA-256 backend") orelse .auto;
    const experimental_blake3 = b.option(bool, "experimental_blake3", "Include experimental PQC Suite B SLH-DSA-BLAKE3") orelse false;
    const config = .{ .target = target, .optimize = optimize, .sha256_backend = backend };
    const module = b.addModule("slh-dsa", .{
        .root_source_file = b.path("root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{
            .name = "fastslhdsa",
            .module = b.dependency("fastslhdsa", config).module("fastslhdsa"),
        }},
    });
    if (!experimental_blake3) return;

    const patcher = b.addExecutable(.{
        .name = "fastslhdsa-blake3-overlay",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/blake3-overlay.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
        }),
    });
    const run = b.addRunArtifact(patcher);
    run.addDirectoryArg2(b.dependency("fastslhdsa", config).path("src"), .{});
    const source = run.addOutputDirectoryArg2("fastslhdsa-src", .{}).path(b, "root.zig");
    module.addImport("fastslhdsa", overlayModule(b, source, target, optimize, backend, false));
    const faults = b.addModule("slh-dsa-blake3-fault-tests", .{
        .root_source_file = b.path("blake3_fault_tests.zig"),
        .target = target,
        .optimize = optimize,
    });
    faults.addImport("fastslhdsa", overlayModule(b, source, target, optimize, backend, true));
    const fault_tests = b.addTest(.{ .root_module = faults });
    b.step("test", "Run experimental BLAKE3 signing fault checks").dependOn(&b.addRunArtifact(fault_tests).step);
}

fn overlayModule(
    b: *std.Build,
    source: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    backend: Sha256Backend,
    faults: bool,
) *std.Build.Module {
    const module = b.createModule(.{ .root_source_file = source, .target = target, .optimize = optimize });
    const fault_options = b.addOptions();
    fault_options.addOption(bool, "enabled", faults);
    module.addOptions("fault_options", fault_options);
    const test_options = b.addOptions();
    test_options.addOption(bool, "small_sets", true);
    module.addOptions("test_options", test_options);
    const sha256_options = b.addOptions();
    sha256_options.addOption(Sha256Backend, "backend", backend);
    module.addOptions("sha256_options", sha256_options);
    return module;
}

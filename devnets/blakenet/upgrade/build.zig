const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const suite = b.option(enum { blake2s, blake3 }, "suite", "Blakenet suite") orelse @panic("provide a suite");
    const genesis = b.option([]const u8, "genesis", "Trusted 96-digit genesis pin") orelse @panic("provide a genesis pin");
    const options = b.addOptions();
    options.addOption([]const u8, "suite", @tagName(suite));
    options.addOption([]const u8, "genesis", genesis);
    const client = b.addExecutable(.{ .name = "blakenet-upgrade", .root_module = b.createModule(.{
        .root_source_file = b.path("client.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "jezero", .module = b.dependency("sdk", .{ .target = target, .optimize = optimize }).module("sdk") }},
    }) });
    client.root_module.addOptions("example_options", options);
    b.installArtifact(client);
}

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const falcon = b.dependency("falcon", .{ .target = target, .optimize = optimize }).module("falcon");
    const enable_slh_dsa = b.option(bool, "slh-dsa", "Include the optional SLH-DSA package in workspace tests") orelse false;
    const enable_slh_blake3 = b.option(bool, "slh-blake3", "Include experimental SLH-DSA-BLAKE3 tests") orelse false;
    const enable_xmss = b.option(bool, "xmss", "Include the optional XMSS package in workspace tests") orelse false;
    const sha2 = b.dependency("sha2", .{ .target = target, .optimize = optimize }).module("sha2");
    const blake = b.dependency("blake", .{ .target = target, .optimize = optimize }).module("blake");
    const keccak = b.dependency("keccak", .{ .target = target, .optimize = optimize }).module("keccak");
    const p256 = b.dependency("p256", .{ .target = target, .optimize = optimize }).module("p256");
    const p384 = b.dependency("p384", .{ .target = target, .optimize = optimize }).module("p384");
    const primitives = b.dependency("primitives", .{ .target = target, .optimize = optimize }).module("primitives");
    const profiles = b.dependency("profiles", .{ .target = target, .optimize = optimize }).module("profiles");
    const identifiers = b.dependency("identifiers", .{ .target = target, .optimize = optimize }).module("identifiers");
    const state_proof = b.dependency("state_proof", .{ .target = target, .optimize = optimize }).module("state-proof");
    const calldata_abi = b.dependency("calldata_abi", .{ .target = target, .optimize = optimize }).module("calldata-abi");
    const admission = b.dependency("admission", .{ .target = target, .optimize = optimize }).module("admission");
    const transactions = b.dependency("transactions", .{ .target = target, .optimize = optimize }).module("transactions");
    const accounts = b.dependency("accounts", .{ .target = target, .optimize = optimize }).module("accounts");
    const jsonrpc = b.dependency("jsonrpc", .{ .target = target, .optimize = optimize }).module("jsonrpc");
    const stark_ecdsa = b.dependency("stark_ecdsa", .{ .target = target, .optimize = optimize }).module("stark-ecdsa");
    const starknet_hash = b.dependency("starknet_hash", .{ .target = target, .optimize = optimize }).module("starknet-hash");
    const starknet_identifiers = b.dependency("starknet_identifiers", .{ .target = target, .optimize = optimize }).module("starknet-identifiers");
    const starknet_transactions = b.dependency("starknet_transactions", .{ .target = target, .optimize = optimize }).module("starknet-transactions");
    const starknet_rpc = b.dependency("starknet_rpc", .{ .target = target, .optimize = optimize }).module("starknet-rpc");
    const wallet_rpc = b.dependency("wallet_rpc", .{ .target = target, .optimize = optimize }).module("wallet-rpc");
    const sdk = b.dependency("sdk", .{ .target = target, .optimize = optimize }).module("sdk");
    b.modules.put(b.allocator, b.dupe("jezero"), sdk) catch @panic("unable to register Jezero SDK module");
    b.modules.put(b.allocator, b.dupe("starknet_zig"), sdk) catch @panic("unable to register SDK module");
    const abi = b.dependency("abi", .{ .target = target, .optimize = optimize });
    const library = b.addLibrary(.{ .name = "starknet_zig", .linkage = .dynamic, .root_module = abi.module("sz_abi") });
    library.installHeader(abi.path("include/starknet_zig.h"), "starknet_zig.h");
    b.step("abi", "Build and install the native C ABI").dependOn(&b.addInstallArtifact(library, .{}).step);
    const wasm_target = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .freestanding });
    const wasm_module = b.dependency("abi", .{ .target = wasm_target, .optimize = optimize }).module("sz_abi");
    const wasm = b.addExecutable(.{ .name = "starknet_zig", .root_module = wasm_module });
    wasm.entry = .disabled;
    wasm.rdynamic = true;
    b.step("wasm", "Build and install the WASM ABI").dependOn(&b.addInstallArtifact(wasm, .{}).step);

    const suite_option = b.option(enum { blake2s, blake3 }, "example-suite", "Suite for the Blakenet example");
    const genesis_option = b.option([]const u8, "example-genesis", "Trusted 96-digit genesis pin for the Blakenet example");
    const falcon_example = b.option(bool, "example-falcon", "Build the external Falcon Blakenet smoke client") orelse false;
    const deploy_account_example = b.option(bool, "example-deploy-account", "Build the Blakenet DeployAccount smoke client") orelse false;
    if (suite_option != null or genesis_option != null or falcon_example or deploy_account_example) {
        if (suite_option == null or genesis_option == null or genesis_option.?.len != 96)
            @panic("the example requires both the suite and a 96-digit genesis pin");
        if (falcon_example and deploy_account_example) @panic("choose one Blakenet smoke client");
        const options = b.addOptions();
        // Use a string so the runtime example can resolve the exported Suite type.
        options.addOption([]const u8, "suite", @tagName(suite_option.?));
        options.addOption([]const u8, "genesis", genesis_option.?);
        const client: struct { []const u8, []const u8 } = if (falcon_example)
            .{ "blakenet-falcon", "devnets/blakenet/falcon.zig" }
        else if (deploy_account_example)
            .{ "blakenet-deploy-account", "devnets/blakenet/deploy-account.zig" }
        else
            .{ "blakenet", "examples/blakenet.zig" };
        const example = b.addExecutable(.{ .name = client[0], .root_module = b.createModule(.{
            .root_source_file = b.path(client[1]),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "jezero", .module = sdk }},
        }) });
        example.root_module.addOptions("example_options", options);
        b.installArtifact(example);
    }
    const test_vectors = b.createModule(.{ .root_source_file = b.path("vectors/embed.zig") });
    const test_contracts = b.createModule(.{ .root_source_file = b.path("contracts/fixtures.zig") });
    const suite = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("tests/acceptance/blakenet.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "jezero", .module = sdk },
            .{ .name = "test-vectors", .module = test_vectors },
            .{ .name = "test-contracts", .module = test_contracts },
        },
    }) });
    const test_step = b.step("test", "Run SDK and package tests");
    const compile_step = b.step("test-build", "Compile tests for the selected target");
    const starknet_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("tests/acceptance/starknet.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "starknet-hash", .module = starknet_hash },
            .{ .name = "test-vectors", .module = test_vectors },
            .{ .name = "test-contracts", .module = test_contracts },
            .{ .name = "stark-ecdsa", .module = stark_ecdsa },
            .{ .name = "starknet-identifiers", .module = starknet_identifiers },
            .{ .name = "starknet-transactions", .module = starknet_transactions },
            .{ .name = "profiles", .module = profiles },
            .{ .name = "primitives", .module = primitives },
        },
    }) });
    test_step.dependOn(&b.addRunArtifact(starknet_tests).step);
    compile_step.dependOn(&starknet_tests.step);
    const hash_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("tests/acceptance/hashes.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "blake", .module = blake },
            .{ .name = "test-vectors", .module = test_vectors },
            .{ .name = "keccak", .module = keccak },
            .{ .name = "sha2", .module = sha2 },
        },
    }) });
    test_step.dependOn(&b.addRunArtifact(hash_tests).step);
    compile_step.dependOn(&hash_tests.step);
    const falcon_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("tests/acceptance/falcon.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "falcon", .module = falcon },
            .{ .name = "test-vectors", .module = test_vectors },
        },
    }) });
    test_step.dependOn(&b.addRunArtifact(falcon_tests).step);
    compile_step.dependOn(&falcon_tests.step);
    const p384_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("tests/acceptance/p384.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "p384", .module = p384 },
            .{ .name = "test-vectors", .module = test_vectors },
        },
    }) });
    test_step.dependOn(&b.addRunArtifact(p384_tests).step);
    compile_step.dependOn(&p384_tests.step);
    if (enable_slh_dsa or enable_slh_blake3) {
        if (b.lazyDependency("slh_dsa", .{ .target = target, .optimize = optimize, .experimental_blake3 = enable_slh_blake3 })) |dependency| {
            const slh = dependency.module("slh-dsa");
            if (enable_slh_dsa) {
                const fips_tests = b.addTest(.{ .root_module = b.createModule(.{
                    .root_source_file = b.path("tests/acceptance/slh_dsa.zig"),
                    .target = target,
                    .optimize = optimize,
                    .imports = &.{
                        .{ .name = "slh-dsa", .module = slh },
                        .{ .name = "test-vectors", .module = test_vectors },
                    },
                }) });
                test_step.dependOn(&b.addRunArtifact(fips_tests).step);
                compile_step.dependOn(&fips_tests.step);
            }
            if (enable_slh_blake3) {
                const blake3_tests = b.addTest(.{ .root_module = b.createModule(.{
                    .root_source_file = b.path("tests/acceptance/slh_dsa_blake3.zig"),
                    .target = target,
                    .optimize = optimize,
                    .imports = &.{
                        .{ .name = "slh-dsa", .module = slh },
                        .{ .name = "test-vectors", .module = test_vectors },
                    },
                }) });
                const fault_tests = b.addTest(.{ .root_module = dependency.module("slh-dsa-blake3-fault-tests") });
                for ([_]*std.Build.Step.Compile{ blake3_tests, fault_tests }) |tests| {
                    test_step.dependOn(&b.addRunArtifact(tests).step);
                    compile_step.dependOn(&tests.step);
                }
            }
        }
    }
    if (enable_xmss) {
        const xmss = b.dependency("xmss", .{ .target = target, .optimize = optimize }).module("xmss");
        const xmss_tests = b.addTest(.{ .root_module = b.createModule(.{
            .root_source_file = b.path("tests/acceptance/xmss.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "xmss", .module = xmss },
                .{ .name = "test-vectors", .module = test_vectors },
            },
        }) });
        const xmss_package_tests = b.addTest(.{ .root_module = xmss });
        for ([_]*std.Build.Step.Compile{ xmss_tests, xmss_package_tests }) |tests| {
            test_step.dependOn(&b.addRunArtifact(tests).step);
            compile_step.dependOn(&tests.step);
        }
    }
    for ([_]*std.Build.Module{ blake, keccak, sha2, falcon, p256, primitives, profiles, identifiers, admission, calldata_abi, state_proof, transactions, accounts, jsonrpc, wallet_rpc, stark_ecdsa, starknet_hash, starknet_identifiers, starknet_transactions, starknet_rpc, sdk }) |module| {
        const package_tests = b.addTest(.{ .root_module = module });
        compile_step.dependOn(&package_tests.step);
        test_step.dependOn(&b.addRunArtifact(package_tests).step);
    }
    const wrong_profile = b.addObject(.{ .name = "profile-mismatch", .root_module = b.createModule(.{
        .root_source_file = b.path("tests/acceptance/profile_mismatch.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "jezero", .module = sdk }},
    }) });
    wrong_profile.expect_errors = .{ .contains = "tests/acceptance/profile_mismatch.zig:/?/.address)'" };
    test_step.dependOn(&wrong_profile.step);
    test_step.dependOn(&b.addRunArtifact(suite).step);
    compile_step.dependOn(&suite.step);
}

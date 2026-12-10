const std = @import("std");

/// Algorithm numbers in the PSTC v1 suite registry.
pub const Suite = enum(u16) {
    blake3 = 1,
    blake2s = 2,

    pub fn descriptor(self: Suite) [14]u8 {
        var out = "PSTC\x00\x01\x00\x00\x00\x20\x01\x00\x00\x01".*;
        std.mem.writeInt(u16, out[6..8], @backingInt(self), .big);
        return out;
    }
};

pub const Blakenet = struct {
    suite: Suite,
    genesis_id: [48]u8,
};

pub fn blakenet(suite: Suite, genesis_id: [48]u8) Blakenet {
    return .{ .suite = suite, .genesis_id = genesis_id };
}

/// Release RPC versions with wire shapes supported by the Starknet provider.
pub const StarknetRpcVersion = struct {
    minor: u8,
    patch: u8,

    pub fn parse(value: []const u8) error{InvalidRpcVersion}!StarknetRpcVersion {
        const parsed = std.SemanticVersion.parse(value) catch return error.InvalidRpcVersion;
        if (parsed.major != 0 or parsed.minor > 255 or parsed.patch > 255 or
            parsed.pre != null or parsed.build != null) return error.InvalidRpcVersion;
        return .{ .minor = @intCast(parsed.minor), .patch = @intCast(parsed.patch) };
    }
};

pub const StarknetRpcVersions = packed struct {
    v0_7_1: bool = false,
    v0_8: bool = false,
    v0_9_0: bool = false,
    v0_10_0: bool = false,
    v0_10_1: bool = false,
    v0_10_2: bool = false,

    pub fn allows(self: StarknetRpcVersions, version: StarknetRpcVersion) bool {
        return switch (version.minor) {
            7 => version.patch == 1 and self.v0_7_1,
            8 => version.patch <= 1 and self.v0_8,
            9 => version.patch == 0 and self.v0_9_0,
            10 => switch (version.patch) {
                0 => self.v0_10_0,
                1 => self.v0_10_1,
                2 => self.v0_10_2,
                else => false,
            },
            else => false,
        };
    }
};

pub const Starknet = struct {
    pub const Family = enum { mainnet, sepolia, devnet, perseverance, custom };

    family: Family,
    /// Exact Starknet replay domain from starknet_chainId, represented as the canonical integer.
    chain_id: u252,
    rpc_versions: StarknetRpcVersions,

    pub fn validate(self: Starknet) error{InvalidStarknetProfile}!void {
        const prime: u252 = (1 << 251) + (17 << 192) + 1;
        if (self.chain_id >= prime or
            @as(u6, @bitCast(self.rpc_versions)) == 0) return error.InvalidStarknetProfile;
    }
};

const starknet_public_rpc: StarknetRpcVersions = .{
    .v0_8 = true,
    .v0_9_0 = true,
    .v0_10_0 = true,
    .v0_10_1 = true,
    .v0_10_2 = true,
};

pub const starknet_mainnet: Starknet = .{
    .family = .mainnet,
    .chain_id = chainId("SN_MAIN"),
    .rpc_versions = starknet_public_rpc,
};

pub const starknet_sepolia: Starknet = .{
    .family = .sepolia,
    .chain_id = chainId("SN_SEPOLIA"),
    .rpc_versions = starknet_public_rpc,
};

pub const starknet_devnet: Starknet = .{
    .family = .devnet,
    .chain_id = chainId("SN_SEPOLIA"),
    .rpc_versions = blk: {
        var versions = starknet_public_rpc;
        versions.v0_7_1 = true;
        break :blk versions;
    },
};

pub const perseverance_devnet: Starknet = .{
    .family = .perseverance,
    .chain_id = chainId("MADARA_DEVNET"),
    .rpc_versions = .{ .v0_9_0 = true, .v0_10_2 = true },
};

/// Describe a custom Starknet endpoint explicitly.
pub fn starknet(chain_id: u252, versions: StarknetRpcVersions) error{InvalidStarknetProfile}!Starknet {
    const profile: Starknet = .{ .family = .custom, .chain_id = chain_id, .rpc_versions = versions };
    try profile.validate();
    return profile;
}

fn chainId(comptime name: []const u8) u252 {
    var value: u252 = 0;
    for (name) |byte| value = (value << 8) | byte;
    return value;
}

test "Starknet profiles admit only their declared RPC releases and chain domains" {
    try std.testing.expectEqual(@as(u252, 0x534e5f4d41494e), starknet_mainnet.chain_id);
    try std.testing.expectEqual(@as(u252, 0x534e5f5345504f4c4941), starknet_sepolia.chain_id);
    try std.testing.expectEqual(@as(u252, 0x4d41444152415f4445564e4554), perseverance_devnet.chain_id);
    try std.testing.expect(starknet_devnet.rpc_versions.allows(try StarknetRpcVersion.parse("0.7.1")));
    try std.testing.expect(perseverance_devnet.rpc_versions.allows(try StarknetRpcVersion.parse("0.10.2")));
    try std.testing.expect(!perseverance_devnet.rpc_versions.allows(try StarknetRpcVersion.parse("0.10.0")));
    try std.testing.expect(!starknet_mainnet.rpc_versions.allows(try StarknetRpcVersion.parse("0.10.3")));
    try std.testing.expectError(error.InvalidRpcVersion, StarknetRpcVersion.parse("0.10.2-rc.1"));
    try std.testing.expectError(error.InvalidStarknetProfile, starknet(5, .{}));
}

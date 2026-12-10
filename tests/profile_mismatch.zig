const sz = @import("starknet_zig");

const First = sz.Network(sz.profiles.blakenet(.blake3, @splat(1)));
const Second = sz.Network(sz.profiles.blakenet(.blake3, @splat(2)));

// The suite is identical, so this test specifically checks the genesis brand.
export fn reject_other_genesis() void {
    _ = First.addressOf(.{ .deployer = Second.Address.zero, .source = First.SourceId.zero, .salt = .zero, .constructor = &.{} });
}

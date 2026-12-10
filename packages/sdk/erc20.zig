const std = @import("std");
const profiles = @import("profiles");
const primitives = @import("primitives");
const Felt = primitives.Felt;
const U256 = primitives.U256;
const Client = @import("starknet-rpc").Client;
const Account = @import("starknet_account.zig").Account;
const selector = @import("accounts").selector;

pub fn Contract(comptime profile: profiles.Starknet) type {
    const Rpc = Client(profile);
    const ConnectedAccount = Account(profile);
    return struct {
        const Self = @This();
        pub const Transfer = struct { from: Rpc.Address, to: Rpc.Address, amount: U256 };

        address: Rpc.Address,
        balance_entrypoint: enum { camel_case, snake_case } = .camel_case,

        pub fn balanceOf(self: Self, provider: *Rpc, owner: Rpc.Address, block: Rpc.BlockId) !U256 {
            _ = try Rpc.Address.fromFelt(owner.felt());
            const entrypoint = switch (self.balance_entrypoint) {
                .camel_case => selector("balanceOf"),
                .snake_case => selector("balance_of"),
            };
            var result = try provider.call(block, .{
                .to = self.address,
                .selector = entrypoint,
                .calldata = &.{owner.felt()},
            });
            defer result.deinit();
            return decodeUint256(result.value.values);
        }

        pub fn transfer(self: Self, account: ConnectedAccount, to: Rpc.Address, amount: U256, options: ConnectedAccount.Options) !Rpc.InvokeSubmission {
            _ = try Rpc.Address.fromFelt(to.felt());
            const calldata = [1]Felt{to.felt()} ++ amount.calldata();
            return account.execute(&.{.{ .to = self.address, .selector = selector("transfer"), .calldata = &calldata }}, options);
        }

        /// Decode the token's indexed or legacy Transfer event. Other events return null.
        pub fn decodeTransfer(self: Self, event: Rpc.Event) !?Transfer {
            if (event.from_address.felt().value != self.address.felt().value or event.keys.len == 0 or
                event.keys[0].value != selector("Transfer").value) return null;
            if (event.keys.len == 3 and event.data.len == 2) return .{
                .from = try Rpc.Address.fromFelt(event.keys[1]),
                .to = try Rpc.Address.fromFelt(event.keys[2]),
                .amount = try decodeUint256(event.data),
            };
            if (event.keys.len == 1 and event.data.len == 4) return .{
                .from = try Rpc.Address.fromFelt(event.data[0]),
                .to = try Rpc.Address.fromFelt(event.data[1]),
                .amount = try decodeUint256(event.data[2..]),
            };
            return error.InvalidTransferEvent;
        }
    };
}

fn decodeUint256(words: []const Felt) !U256 {
    if (words.len != 2) return error.InvalidUint256;
    return .{
        .low = std.math.cast(u128, words[0].value) orelse return error.InvalidUint256,
        .high = std.math.cast(u128, words[1].value) orelse return error.InvalidUint256,
    };
}

test "typed ERC20 Transfer decodes modern indexing and legacy non-indexed fields" {
    const Net = Client(profiles.starknet_devnet);
    const token: Contract(profiles.starknet_devnet) = .{ .address = try Net.Address.fromFelt(Felt.fromSmall(1)) };
    const from = Felt.fromSmall(2);
    const to = Felt.fromSmall(3);
    const low = Felt.fromSmall(4);
    const high = Felt.fromSmall(5);
    const modern = (try token.decodeTransfer(.{
        .from_address = token.address,
        .keys = &.{ selector("Transfer"), from, to },
        .data = &.{ low, high },
    })).?;
    const legacy = (try token.decodeTransfer(.{
        .from_address = token.address,
        .keys = &.{selector("Transfer")},
        .data = &.{ from, to, low, high },
    })).?;
    try std.testing.expectEqual(modern, legacy);
    try std.testing.expectEqual(@as(u252, 2), modern.from.felt().value);
    try std.testing.expectEqual(@as(u252, 3), modern.to.felt().value);
    try std.testing.expectEqual(U256{ .low = 4, .high = 5 }, modern.amount);
    try std.testing.expectError(error.InvalidTransferEvent, token.decodeTransfer(.{
        .from_address = token.address,
        .keys = &.{selector("Transfer")},
        .data = &.{from},
    }));
}

const std = @import("std");
const profiles = @import("profiles");
const Felt = @import("primitives").Felt;
const StarkKey = @import("stark-ecdsa").Key;
const selector = @import("accounts").selector;
const Client = @import("starknet-rpc").Client;
const Allocator = std.mem.Allocator;

pub fn Account(comptime profile: profiles.Starknet) type {
    const Provider = Client(profile);
    const Net = Provider.Identifiers;
    const Tx = Provider.Transaction;
    return struct {
        const Self = @This();

        pub const Encoding = enum { cairo_0, cairo_1 };

        /// The signer returns a signature allocated with the supplied allocator.
        pub const Signer = struct {
            context: *anyopaque,
            signFn: *const fn (*anyopaque, Allocator, Net.TransactionHash) anyerror![]const Felt,
        };

        /// Opt-in software signer. Keep the key alive and deinitialize it when finished.
        pub const LocalStark = struct {
            key: *const StarkKey,
            io: std.Io,

            pub fn signer(self: *LocalStark) Signer {
                return .{ .context = self, .signFn = signCallback };
            }

            fn signCallback(context: *anyopaque, allocator: Allocator, digest: Net.TransactionHash) ![]const Felt {
                const self: *const LocalStark = @ptrCast(@alignCast(context));
                const signature = try self.key.sign(self.io, digest.felt().value);
                return allocator.dupe(Felt, &.{ try Felt.fromInt(signature.r), try Felt.fromInt(signature.s) });
            }
        };

        pub const Udc = struct { address: Net.Address, interface: enum { modern, legacy } };
        pub const udc_modern: Udc = .{
            .address = Net.Address.fromFelt(Felt.fromInt(0x02ceed65a4bd731034c01113685c831b01c15d7d432f71afb1cf1634b53a2125) catch unreachable) catch unreachable,
            .interface = .modern,
        };
        pub const udc_legacy: Udc = .{
            .address = Net.Address.fromFelt(Felt.fromInt(0x041a78e741e5af2fec34b695679bc6891742439f7afb8484ecd7766661ad02bf) catch unreachable) catch unreachable,
            .interface = .legacy,
        };
        pub const Deployment = struct { address: Net.Address, transaction_hash: Net.TransactionHash };

        pub const Options = struct {
            resource_bounds: Provider.ResourceBounds,
            /// By default a connected account reads the endpoint's pending nonce for each request.
            nonce: ?Net.Nonce = null,
            tip: u64 = 0,
        };

        provider: *Provider,
        address: Net.Address,
        encoding: Encoding,
        signer: Signer,

        pub fn execute(self: Self, calls: []const Provider.Call, options: Options) !Provider.InvokeSubmission {
            try self.provider.verifyEndpoint();
            const allocator = self.provider.allocator;
            const calldata = try encodeCalls(allocator, self.encoding, calls);
            defer allocator.free(calldata);
            const invoke: Tx.Invoke = .{
                .common = try self.common(.pending, options),
                .sender_address = self.address,
                .calldata = calldata,
            };
            const signature = try self.signDigest(invoke.digest());
            defer allocator.free(signature);
            var signed = try invoke.signed(allocator, signature);
            defer signed.deinit();
            return self.provider.addInvokeTransaction(.fromSigned(&signed));
        }

        pub fn estimateFee(self: Self, block: Provider.BlockId, calls: []const Provider.Call, options: Options) !Provider.FeeEstimate {
            const allocator = self.provider.allocator;
            const calldata = try encodeCalls(allocator, self.encoding, calls);
            defer allocator.free(calldata);
            var transaction = try self.common(block, options);
            transaction.version = .query;
            const invoke: Tx.Invoke = .{
                .common = transaction,
                .sender_address = self.address,
                .calldata = calldata,
            };
            var signed = try invoke.signed(allocator, &.{});
            defer signed.deinit();
            var result = try self.provider.estimateFee(block, &.{.fromSigned(&signed)}, &.{.SKIP_VALIDATE});
            defer result.deinit();
            return result.value[0];
        }

        /// Compile the class first and pass its network-appropriate compiled class hash.
        pub fn declare(self: Self, class: Provider.Sierra, compiled: Net.CompiledClassHash, options: Options) !Provider.DeclareSubmission {
            try self.provider.verifyEndpoint();
            const allocator = self.provider.allocator;
            const class_hash = try Net.sierraClassHash(class);
            const transaction: Tx.Declare = .{
                .common = try self.common(.pending, options),
                .sender_address = self.address,
                .class_hash = class_hash,
                .compiled_class_hash = compiled,
            };
            const signature = try self.signDigest(transaction.digest());
            defer allocator.free(signature);
            var signed = try transaction.signed(allocator, signature, class);
            defer signed.deinit();
            const result = try self.provider.addDeclareTransaction(.fromSigned(&signed));
            if (result.class_hash.felt().value != class_hash.felt().value) return error.ClassHashMismatch;
            return result;
        }

        /// Deploy an already declared contract through the selected OpenZeppelin UDC.
        pub fn deploy(self: Self, udc: Udc, class: Net.ClassHash, salt: Felt, constructor: []const Felt, origin_dependent: bool, options: Options) !Deployment {
            const allocator = self.provider.allocator;
            const calldata = try allocator.alloc(Felt, try std.math.add(usize, constructor.len, 4));
            defer allocator.free(calldata);
            calldata[0..4].* = .{ class.felt(), salt, Felt.fromSmall(@intFromBool(origin_dependent)), Felt.fromSmall(constructor.len) };
            @memcpy(calldata[4..], constructor);
            const entrypoint = switch (udc.interface) {
                .modern => selector("deploy_contract"),
                .legacy => selector("deployContract"),
            };
            const result = try self.execute(&.{.{ .to = udc.address, .selector = entrypoint, .calldata = calldata }}, options);
            return .{
                .address = Net.udcAddress(udc.address, if (origin_dependent) self.address else null, salt, class, constructor),
                .transaction_hash = result.transaction_hash,
            };
        }

        /// Deploy the prefunded account at the address calculated from its class, salt and constructor.
        pub fn deployAccount(self: Self, class: Net.ClassHash, salt: Felt, constructor: []const Felt, options: Options) !Provider.DeployAccountSubmission {
            try self.provider.verifyEndpoint();
            _ = try Net.ClassHash.fromFelt(class.felt());
            _ = try Felt.fromInt(salt.value);
            if (options.nonce) |nonce| _ = try Net.Nonce.fromFelt(nonce.felt());
            for (constructor) |word| _ = try Felt.fromInt(word.value);
            const transaction: Tx.DeployAccount = .{
                .common = .{
                    .nonce = options.nonce orelse .zero,
                    .resource_bounds = options.resource_bounds,
                    .tip = options.tip,
                },
                .class_hash = class,
                .contract_address_salt = salt,
                .constructor_calldata = constructor,
            };
            if (transaction.address().felt().value != self.address.felt().value)
                return error.DeployAccountAddressMismatch;
            const allocator = self.provider.allocator;
            const signature = try self.signDigest(transaction.digest());
            defer allocator.free(signature);
            var signed = try transaction.signed(allocator, signature);
            defer signed.deinit();
            const result = try self.provider.addDeployAccountTransaction(.fromSigned(&signed));
            if (result.contract_address.felt().value != self.address.felt().value)
                return error.DeployAccountAddressMismatch;
            return result;
        }

        fn common(self: Self, block: Provider.BlockId, options: Options) !Tx.Common {
            _ = try Net.Address.fromFelt(self.address.felt());
            const nonce = options.nonce orelse try self.provider.getNonce(block, self.address);
            _ = try Net.Nonce.fromFelt(nonce.felt());
            return .{
                .nonce = nonce,
                .resource_bounds = options.resource_bounds,
                .tip = options.tip,
            };
        }

        /// Sign a profile-branded digest. The caller owns the signature using the provider allocator.
        pub fn signDigest(self: Self, hash: Net.TransactionHash) ![]const Felt {
            const allocator = self.provider.allocator;
            const signature = try self.signer.signFn(self.signer.context, allocator, hash);
            errdefer allocator.free(signature);
            for (signature) |word| _ = try Felt.fromInt(word.value);
            return signature;
        }

        pub fn encodeCalls(allocator: Allocator, encoding: Encoding, calls: []const Provider.Call) ![]Felt {
            var output: std.ArrayList(Felt) = .empty;
            defer output.deinit(allocator);
            try output.append(allocator, Felt.fromSmall(calls.len));
            var offset: usize = 0;
            for (calls) |call| {
                _ = try Net.Address.fromFelt(call.to.felt());
                _ = try Felt.fromInt(call.selector.value);
                for (call.calldata) |word| _ = try Felt.fromInt(word.value);
                try output.appendSlice(allocator, &.{ call.to.felt(), call.selector });
                if (encoding == .cairo_0) {
                    try output.append(allocator, Felt.fromSmall(offset));
                    offset = try std.math.add(usize, offset, call.calldata.len);
                }
                try output.append(allocator, Felt.fromSmall(call.calldata.len));
                if (encoding == .cairo_1) try output.appendSlice(allocator, call.calldata);
            }
            if (encoding == .cairo_0) {
                try output.append(allocator, Felt.fromSmall(offset));
                for (calls) |call| try output.appendSlice(allocator, call.calldata);
            }
            return output.toOwnedSlice(allocator);
        }
    };
}

test "Starknet connected account preserves calldata in Cairo 0 and Cairo 1 encodings" {
    const Net = Account(profiles.starknet_devnet);
    const Rpc = Client(profiles.starknet_devnet);
    const alloc = std.testing.allocator;
    const calls = [_]Rpc.Call{
        .{ .to = try Rpc.Address.fromFelt(Felt.fromSmall(0x10)), .selector = Felt.fromSmall(0x20), .calldata = &.{Felt.fromSmall(0x30)} },
        .{ .to = try Rpc.Address.fromFelt(Felt.fromSmall(0x11)), .selector = Felt.fromSmall(0x21), .calldata = &.{ Felt.fromSmall(0x31), Felt.fromSmall(0x32) } },
    };
    const cairo_0 = try Net.encodeCalls(alloc, .cairo_0, &calls);
    defer alloc.free(cairo_0);
    const cairo_1 = try Net.encodeCalls(alloc, .cairo_1, &calls);
    defer alloc.free(cairo_1);
    const expected_0 = forWords(&.{ 2, 0x10, 0x20, 0, 1, 0x11, 0x21, 1, 2, 3, 0x30, 0x31, 0x32 });
    const expected_1 = forWords(&.{ 2, 0x10, 0x20, 1, 0x30, 0x11, 0x21, 2, 0x31, 0x32 });
    try std.testing.expectEqualSlices(Felt, &expected_0, cairo_0);
    try std.testing.expectEqualSlices(Felt, &expected_1, cairo_1);
}

fn forWords(comptime input: []const u128) [input.len]Felt {
    var output: [input.len]Felt = undefined;
    for (input, &output) |word, *dest| dest.* = Felt.fromSmall(word);
    return output;
}

const std = @import("std");
const profiles = @import("profiles");
const AccountRules = @import("accounts").Accounts;
const Identifiers = @import("identifiers").Network;
const Wire = @import("transactions").Wire;
const Bounds = @import("transactions").Bounds;
const Provider = @import("wallet-rpc").Client;
const admission = @import("admission");
const Felt = @import("primitives").Felt;

pub fn Account(comptime profile: profiles.Blakenet) type {
    const Net = Identifiers(profile);
    const Rules = AccountRules(profile);
    const Tx = Wire(profile);
    const Rpc = Provider(profile);
    return struct {
        const Self = @This();
        provider: *Rpc,
        address: Net.Address,
        signer: Rules.Signer,

        pub const Options = struct {
            nonce: Felt,
            bounds: Bounds,
            tip: u64 = 0,
            expected_head: ?Rpc.Head = null,
        };
        pub const Deployment = struct {
            address: Net.Address,
            transaction: Rpc.Submission,
        };
        pub const Declaration = struct {
            source: Net.SourceId,
            compiled: Net.CompiledId,
            transaction: Rpc.Submission,
        };

        /// Verify the account nonce against an independently authenticated checkpoint.
        /// Any transaction using these options keeps that parent through submission.
        pub fn optionsAt(self: Self, checkpoint: Rpc.Checkpoint, bounds: Bounds, tip: u64) !Options {
            const head = try self.provider.getHead();
            const nonce = try self.provider.getNonce(head, checkpoint, self.address);
            return .{ .nonce = nonce, .bounds = bounds, .tip = tip, .expected_head = head };
        }

        pub fn execute(self: Self, calls: []const Rules.Call, options: Options) !Rpc.Submission {
            const allocator = self.provider.allocator;
            const calldata = try Rules.multicall(allocator, calls);
            defer allocator.free(calldata);
            return self.send(options, .{ .invoke = calldata }, null);
        }

        /// CASM is the exact output expected by the node's compiler.
        pub fn declare(self: Self, sierra: []const u8, casm: []const u8, limits: admission.Limits, options: Options) !Declaration {
            try admission.check(self.provider.allocator, sierra, casm, limits);
            const source = Net.sourceId(sierra);
            const compiled = Net.compiledId(casm);
            return .{
                .source = source,
                .compiled = compiled,
                .transaction = try self.send(options, .{ .declare = .{ .source = source, .compiled = compiled } }, sierra),
            };
        }

        pub fn deploy(self: Self, source: Net.SourceId, salt: Felt, unique: bool, constructor: []const Felt, options: Options) !Deployment {
            const allocator = self.provider.allocator;
            const calldata = try Rules.deployCalldata(allocator, source, salt, unique, constructor);
            defer allocator.free(calldata);
            const address = Net.addressOf(.{
                .deployer = if (unique) self.address else .zero,
                .source = source,
                .salt = salt,
                .constructor = constructor,
            });
            const submitted = try self.execute(&.{Rules.Call.named(Net.contractAddress(Rules.udc_address), "deploy", calldata)}, options);
            return .{ .address = address, .transaction = submitted };
        }

        pub fn deployAccount(self: Self, source: Net.SourceId, salt: Felt, constructor: []const Felt, options: Options) !Rpc.Submission {
            return self.send(options, .{ .deploy_account = .{ .source = source, .salt = salt, .constructor = constructor } }, null);
        }

        pub fn upgrade(self: Self, address: Net.ContractAddress, entrypoint: []const u8, source: Net.SourceId, options: Options) !Rpc.Submission {
            const calldata = Rules.replaceCalldata(source);
            return self.execute(&.{Rules.Call.named(address, entrypoint, &calldata)}, options);
        }

        fn send(self: Self, options: Options, operation: Tx.Operation, sierra: ?[]const u8) !Rpc.Submission {
            const allocator = self.provider.allocator;
            const current_head = try self.provider.getHead();
            if (options.expected_head) |expected| {
                if (!std.meta.eql(expected, current_head)) return error.SubmissionHeadChanged;
            }
            const prepared = try Tx.prepare(allocator, .{
                .sender = self.address,
                .nonce = options.nonce,
                .bounds = options.bounds,
                .tip = options.tip,
            }, operation, sierra);
            defer prepared.deinit(allocator);
            const signed = try self.signer.sign(allocator, prepared);
            defer signed.deinit(allocator);
            if (options.expected_head) |head| return self.provider.submitAt(signed, head);
            return self.provider.submit(signed);
        }
    };
}

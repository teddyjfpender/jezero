//! SLH-DSA-SHA2-128s account relay for the Perseverance Starknet-compatible devnet.
const std = @import("std");
const poseidon = @import("starknet-hash");
const profiles = @import("profiles");
const primitives = @import("primitives");
const selector = @import("accounts").selector;
const Felt = primitives.Felt;
const Allocator = std.mem.Allocator;

pub fn Relay(comptime profile: profiles.Starknet) type {
    if (!std.meta.eql(profile, profiles.perseverance_devnet))
        @compileError("SLH relay requires the explicit Perseverance devnet profile");

    const Account = @import("starknet_account.zig").Account(profile);
    const Provider = @import("starknet-rpc").Client(profile);
    const Erc20 = @import("erc20.zig").Contract(profile);
    const Id = Provider.Identifiers;
    const Tx = Provider.Transaction;
    return struct {
        pub const refund_fri: u128 = 1_000_000_000_000_000_000;
        pub const signature_length = lower_fixed_bytes + 7 * layer_bytes;
        pub const part_budget = 1250;
        const lower_fixed_bytes = 16 + 14 * 13 * 16;
        const layer_bytes = 44 * 16;
        const expiry_slack = 60;
        const attempts = 8;
        const strk: Id.Address = .{ .value = .{ .value = 0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d } };
        const slh_class = 0x0103cd6c7a6b4a24ca3c9e1199ed434a28d46d146caeb314050f53a6ef99c0d1;
        const ecdsa_stark_class = 0x031a9bfeee91378741cbf47a41a4328780e6f0aa9f8ba8e8f2d323119ef5895b;
        const falcon_shake_class = 0x06a2ec8ea4779cd8b7cb505ea5e7ae585c71a018628218b90c85372f575122ef;
        const falcon_direct_class = 0x04916072375da17b9c6b318c5f68006a68f0ae573fce4346ad002933d4f9c0cd;

        pub const Form = enum { transaction, outside };
        pub const Options = struct {
            form: Form = .transaction,
            pq_only: bool = false,
            approval_window: u64 = 3600,
            resource_bounds: Provider.ResourceBounds = .{ .all = .{
                .l1_gas = .{ .max_amount = 30_000, .max_price_per_unit = 100_000 },
                .l2_gas = .{ .max_amount = 1_000_000_000_000, .max_price_per_unit = 200_000 },
                .l1_data_gas = .{ .max_amount = 30_000, .max_price_per_unit = 100_000 },
            } },
            wait: Provider.Wait = .{},
        };

        pub const ApprovalDigest = struct {
            pub const network = profile;
            value: Felt,

            pub fn bytes(self: @This()) [32]u8 {
                return self.value.bytes();
            }
        };

        pub const Checkpoint = struct { layer: u32, tree: u64, leaf: u32, node: [16]u8 };
        pub const Witness = struct {
            signature: [signature_length]u8,
            first_cut: Checkpoint,
            second_cut: ?Checkpoint,
            /// SHA-256 compression counts in call order. For two parts the last entry is unused.
            sha256_blocks: [3]u16,
        };

        /// Sign the digest bytes as SHA2-128s pure SLH-DSA with empty context, verify it
        /// under the supplied on-chain key, and compute the checkpoints and SHA-256 counts.
        /// Return false when the verified signature has neither supported cut within the budget.
        pub const Signer = struct {
            context: *anyopaque,
            witnessFn: *const fn (*anyopaque, ApprovalDigest, [32]u8, *Witness) anyerror!bool,
        };

        pub const StageKind = enum { verify_lower, verify_middle, verify_upper, execute_from_outside, account_invoke };
        pub const Stage = struct {
            kind: StageKind,
            transaction_hash: Id.TransactionHash,
            state: enum { attempted, submitted, succeeded, reverted } = .attempted,
            block_number: ?u64 = null,
        };
        pub const Progress = struct {
            stages: [4]Stage = undefined,
            len: usize = 0,
            execute_before: ?u64 = null,

            pub fn attempted(self: *const Progress) []const Stage {
                return self.stages[0..self.len];
            }
        };

        pub const Result = struct {
            transaction_hash: Id.TransactionHash,
            block_number: u64,
            execute_before: u64,
            refund_paid: u128,
        };

        const Terms = struct {
            form: Form,
            account: Id.Address,
            caller: Id.Address,
            nonce_or_hash: Felt,
            execute_after: u64 = 0,
            execute_before: u64,
            calls: []const Felt,

            fn digest(self: Terms) ApprovalDigest {
                const tx_domain = 0x534c485f4453415f504c41494e5f54585f5632;
                const outside_domain = 0x534c485f4453415f504c41494e5f4f5554534944455f5632;
                var hash: poseidon.PoseidonSponge = .{};
                hash.update(if (self.form == .transaction) tx_domain else outside_domain);
                hash.update(profile.chain_id);
                hash.update(self.account.felt().value);
                switch (self.form) {
                    .transaction => {
                        hash.update(self.nonce_or_hash.value);
                        hash.update(self.caller.felt().value);
                    },
                    .outside => {
                        hash.update(self.caller.felt().value);
                        hash.update(self.nonce_or_hash.value);
                        hash.update(self.execute_after);
                    },
                }
                hash.update(self.execute_before);
                hash.update(refund_fri);
                hash.update(0);
                if (self.form == .outside) {
                    var calldata_hash: poseidon.PoseidonSponge = .{};
                    for (self.calls) |word| calldata_hash.update(word.value);
                    hash.update(calldata_hash.finalize());
                }
                return .{ .value = .{ .value = hash.finalize() } };
            }

            fn appendFinalHead(self: Terms, output: *std.ArrayList(Felt), allocator: Allocator) !void {
                switch (self.form) {
                    .transaction => try output.appendSlice(allocator, &.{
                        self.nonce_or_hash, self.caller.felt(), Felt.fromSmall(self.execute_before), Felt.fromSmall(refund_fri), .zero,
                    }),
                    .outside => {
                        try output.appendSlice(allocator, &.{
                            self.caller.felt(), self.nonce_or_hash, Felt.fromSmall(self.execute_after), Felt.fromSmall(self.execute_before), Felt.fromSmall(refund_fri), .zero,
                        });
                        try output.appendSlice(allocator, self.calls);
                    },
                }
            }
        };

        /// Prepare every signature and preflight the calls before submitting the first relay part.
        /// Inspect progress on failure. Submitted stages are never replayed by this call.
        pub fn execute(io: std.Io, account: Id.Address, relayer: Account, signer: Signer, calls: []const Provider.Call, options: Options, progress: *Progress) !Result {
            if (progress.len != 0) return error.RelayAlreadyStarted;
            progress.* = .{};
            if (calls.len == 0 or options.approval_window == 0 or options.approval_window > 3600 or options.wait.max_polls == 0 or
                options.resource_bounds != .all or relayer.encoding != .cairo_1 or relayer.address.felt().value == account.felt().value)
                return error.InvalidRelayOptions;
            const provider = relayer.provider;
            const allocator = provider.allocator;
            const calldata = try Account.encodeCalls(allocator, .cairo_1, calls);
            defer allocator.free(calldata);
            try provider.verifyEndpoint();
            try checkClasses(provider, account, relayer.address, options.pq_only);
            const now = try timestamp(provider);
            var invoke: Tx.Invoke = .{
                .sender_address = account,
                .calldata = calldata,
                .common = .{ .nonce = try provider.getNonce(.pending, account), .resource_bounds = options.resource_bounds },
            };
            const until = if (options.form == .transaction) try selectTip(provider, now, &invoke) else 0;
            const outside_nonce = if (options.form == .outside) try viewWord(provider, account, "get_outside_nonce", &.{}) else Felt.zero;
            var terms: Terms = .{
                .form = options.form,
                .account = account,
                .caller = relayer.address,
                .nonce_or_hash = if (options.form == .transaction) invoke.digest().felt() else outside_nonce,
                .execute_after = now -| expiry_slack,
                .execute_before = if (until == 0) try std.math.add(u64, now, options.approval_window) else until,
                .calls = calldata,
            };
            var witness: Witness = undefined;
            const part_count = if (until == 0) try prepareWitness(provider, signer, &terms, &witness) else 0;
            const refund_paid = if (part_count != 0) refund_fri else 0;
            try preflight(provider, account, relayer.address, calls, invoke, options, part_count, refund_paid);

            var pending: [4]Tx.Signed = undefined;
            var kinds: [4]StageKind = undefined;
            var prepared_count: usize = 0;
            defer for (pending[0..prepared_count]) |*signed| signed.deinit();
            const relayer_nonce = if (part_count != 0) try provider.getNonce(.pending, relayer.address) else Id.Nonce.zero;
            for (0..part_count) |index| {
                const kind = try preparePart(allocator, terms, &witness, index, part_count);
                defer allocator.free(kind.calldata);
                const encoded = try Account.encodeCalls(allocator, relayer.encoding, &.{.{
                    .to = account,
                    .selector = selector(@tagName(kind.stage)),
                    .calldata = kind.calldata,
                }});
                defer allocator.free(encoded);
                const part: Tx.Invoke = .{
                    .sender_address = relayer.address,
                    .calldata = encoded,
                    .common = .{ .nonce = try nextNonce(relayer_nonce, index), .resource_bounds = options.resource_bounds },
                };
                const signature = try relayer.signDigest(part.digest());
                defer allocator.free(signature);
                if (signature.len == 0) return error.MissingRelayerSignature;
                pending[index] = try part.signed(allocator, signature);
                kinds[index] = kind.stage;
                prepared_count += 1;
            }
            if (options.form == .transaction) {
                pending[prepared_count] = try invoke.signed(allocator, &.{});
                kinds[prepared_count] = .account_invoke;
                prepared_count += 1;
            }

            progress.execute_before = terms.execute_before;
            for (pending[0..prepared_count], kinds[0..prepared_count], 0..) |*signed, kind, index| {
                const current_time = try timestamp(provider);
                if (current_time >= terms.execute_before) return error.ApprovalExpired;
                if (options.form == .transaction) {
                    if ((try provider.getNonce(.pending, account)).felt().value != invoke.common.nonce.felt().value)
                        return error.RelayNonceChanged;
                } else {
                    if (current_time < terms.execute_after) return error.OutsideWindowNotOpen;
                    if ((try viewWord(provider, account, "get_outside_nonce", &.{})).value != outside_nonce.value)
                        return error.RelayNonceChanged;
                }
                if (kind == .account_invoke) {
                    if (try approvedUntil(provider, account, invoke.digest()) != terms.execute_before) return error.ApprovalMissing;
                } else if ((try provider.getNonce(.pending, relayer.address)).felt().value != (try nextNonce(relayer_nonce, index)).felt().value) {
                    return error.RelayNonceChanged;
                }
                const stage = &progress.stages[progress.len];
                stage.* = .{ .kind = kind, .transaction_hash = signed.hash_value };
                progress.len += 1;
                _ = try provider.submitSigned(signed);
                stage.state = .submitted;
                var receipt = try provider.waitForTransaction(io, signed.hash_value, options.wait);
                defer receipt.deinit();
                stage.block_number = receipt.value.block_number;
                if (receipt.value.execution_status != .SUCCEEDED) {
                    stage.state = .reverted;
                    return error.RelayStageReverted;
                }
                stage.state = .succeeded;
            }
            const final = progress.stages[progress.len - 1];
            return .{
                .transaction_hash = final.transaction_hash,
                .block_number = final.block_number orelse return error.RelayReceiptMissingBlock,
                .execute_before = terms.execute_before,
                .refund_paid = refund_paid,
            };
        }

        fn checkClasses(provider: *Provider, account: Id.Address, relayer: Id.Address, pq_only: bool) !void {
            if ((try provider.getClassHashAt(.latest, account)).felt().value != slh_class) return error.WrongSlhAccountClass;
            switch ((try provider.getClassHashAt(.latest, relayer)).felt().value) {
                falcon_shake_class, falcon_direct_class => {},
                ecdsa_stark_class => if (pq_only) return error.WrongRelayerClass,
                else => return error.WrongRelayerClass,
            }
        }

        fn timestamp(provider: *Provider) !u64 {
            var block = try provider.getBlock(.latest);
            defer block.deinit();
            return block.value.timestamp;
        }

        fn viewWord(provider: *Provider, account: Id.Address, name: []const u8, calldata: []const Felt) !Felt {
            var response = try provider.call(.latest, .{ .to = account, .selector = selector(name), .calldata = calldata });
            defer response.deinit();
            if (response.value.values.len != 1) return error.InvalidRelayView;
            return response.value.values[0];
        }

        fn approvedUntil(provider: *Provider, account: Id.Address, hash: Id.TransactionHash) !u64 {
            const word = try viewWord(provider, account, "approved_until", &.{hash.felt()});
            return std.math.cast(u64, word.value) orelse error.InvalidRelayView;
        }

        fn selectTip(provider: *Provider, now: u64, invoke: *Tx.Invoke) !u64 {
            for (0..attempts) |tip| {
                invoke.common.tip = tip;
                const until = try approvedUntil(provider, invoke.sender_address, invoke.digest());
                if (until == 0 or until > now +| expiry_slack) return until;
            }
            return error.AllApprovalTipsExpired;
        }

        fn prepareWitness(provider: *Provider, signer: Signer, terms: *Terms, witness: *Witness) !usize {
            var response = try provider.call(.latest, .{ .to = terms.account, .selector = selector("get_public_key") });
            defer response.deinit();
            const words = response.value.values;
            var public_key: [32]u8 = undefined;
            if (words.len != 9 or words[0].value != 8) return error.InvalidRelayPublicKey;
            for (words[1..], 0..) |word, index| {
                const value = std.math.cast(u32, word.value) orelse return error.InvalidRelayPublicKey;
                std.mem.writeInt(u32, public_key[4 * index ..][0..4], value, .big);
            }
            for (0..attempts) |attempt| {
                if (try signer.witnessFn(signer.context, terms.digest(), public_key, witness)) return validateWitness(witness);
                if (attempt + 1 < attempts) terms.execute_before = try std.math.add(u64, terms.execute_before, 1);
            }
            return error.NoRelaySignatureCutFits;
        }

        fn validateWitness(witness: *const Witness) !usize {
            const has_middle = witness.second_cut != null;
            const count: usize = if (has_middle) 3 else 2;
            const first = witness.first_cut;
            try validateCheckpoint(first, if (has_middle) 2 else 3);
            if (witness.second_cut) |second| {
                try validateCheckpoint(second, 5);
            }
            for (witness.sha256_blocks[0..count]) |blocks| {
                if (blocks == 0 or blocks > part_budget) return error.InvalidRelayWitness;
            }
            return count;
        }

        fn validateCheckpoint(cp: Checkpoint, layer: u32) !void {
            const tree_bits: u6 = @intCast(9 * (6 - layer));
            if (cp.layer != layer or cp.leaf >= 512 or cp.tree >= (@as(u64, 1) << tree_bits))
                return error.InvalidRelayWitness;
        }

        const Part = struct { stage: StageKind, calldata: []Felt };

        fn preparePart(allocator: Allocator, terms: Terms, witness: *const Witness, index: usize, count: usize) !Part {
            var data: std.ArrayList(Felt) = .empty;
            defer data.deinit(allocator);
            const first = witness.first_cut;
            const first_end = lower_fixed_bytes + layer_bytes * first.layer;
            const message = terms.digest().value;
            if (index == 0) {
                try data.append(allocator, message);
                try appendSignatureSpan(&data, allocator, witness.signature[0..first_end]);
                try data.append(allocator, Felt.fromSmall(first.layer));
                return .{ .stage = .verify_lower, .calldata = try data.toOwnedSlice(allocator) };
            }
            if (index + 1 != count) {
                const second = witness.second_cut orelse unreachable;
                const second_end = lower_fixed_bytes + layer_bytes * second.layer;
                try data.append(allocator, message);
                try appendCheckpoint(&data, allocator, first);
                try appendSignatureSpan(&data, allocator, witness.signature[first_end..second_end]);
                try data.append(allocator, Felt.fromSmall(second.layer));
                return .{ .stage = .verify_middle, .calldata = try data.toOwnedSlice(allocator) };
            }
            const last_cut = witness.second_cut orelse first;
            const start = lower_fixed_bytes + layer_bytes * last_cut.layer;
            try terms.appendFinalHead(&data, allocator);
            try appendCheckpoint(&data, allocator, last_cut);
            try appendSignatureSpan(&data, allocator, witness.signature[start..]);
            return .{
                .stage = if (terms.form == .transaction) .verify_upper else .execute_from_outside,
                .calldata = try data.toOwnedSlice(allocator),
            };
        }

        fn appendCheckpoint(data: *std.ArrayList(Felt), allocator: Allocator, cp: Checkpoint) !void {
            try data.appendSlice(allocator, &.{ Felt.fromSmall(cp.layer), Felt.fromSmall(cp.tree), Felt.fromSmall(cp.leaf) });
            for (0..4) |index| {
                const word = std.mem.readInt(u32, cp.node[4 * index ..][0..4], .big);
                try data.append(allocator, Felt.fromSmall(word));
            }
        }

        fn appendSignatureSpan(data: *std.ArrayList(Felt), allocator: Allocator, bytes: []const u8) !void {
            try data.append(allocator, Felt.fromSmall(bytes.len / 4));
            var offset: usize = 0;
            while (offset < bytes.len) : (offset += 4) {
                const word = std.mem.readInt(u32, bytes[offset..][0..4], .big);
                try data.append(allocator, Felt.fromSmall(word));
            }
        }

        fn nextNonce(base: Id.Nonce, offset: usize) !Id.Nonce {
            return Id.Nonce.fromFelt(try Felt.fromInt(@as(u256, base.felt().value) + offset));
        }

        fn preflight(provider: *Provider, account: Id.Address, relayer: Id.Address, calls: []const Provider.Call, invoke: Tx.Invoke, options: Options, part_count: usize, refund_paid: u128) !void {
            const bounds = options.resource_bounds.all;
            const max_fee = @as(u256, bounds.l1_gas.max_amount) * bounds.l1_gas.max_price_per_unit +
                @as(u256, bounds.l2_gas.max_amount) * bounds.l2_gas.max_price_per_unit +
                @as(u256, bounds.l1_data_gas.max_amount) * bounds.l1_data_gas.max_price_per_unit;
            const token: Erc20 = .{ .address = strk, .balance_entrypoint = .snake_case };
            const held = try token.balanceOf(provider, account, .latest);
            const relay_held = try token.balanceOf(provider, relayer, .latest);
            const own_fee = if (options.form == .transaction) max_fee else 0;
            if (uint256(held) < own_fee +| refund_paid +| strkSent(calls)) return error.InsufficientSlhBalance;
            if (uint256(relay_held) < part_count * max_fee) return error.InsufficientRelayerBalance;
            var prepared = try invoke.signed(provider.allocator, &.{});
            defer prepared.deinit();
            var simulated = try provider.simulateTransactions(.latest, &.{.fromSigned(&prepared)}, &.{ .SKIP_VALIDATE, .SKIP_FEE_CHARGE });
            defer simulated.deinit();
            const trace = simulated.value[0].transaction_trace;
            if (trace != .object) return error.InvalidRelaySimulation;
            const invocation = trace.object.get("execute_invocation") orelse return error.InvalidRelaySimulation;
            if (invocation != .object) return error.InvalidRelaySimulation;
            if (invocation.object.contains("revert_reason")) return error.RelaySimulationReverted;
        }

        fn uint256(value: primitives.U256) u256 {
            return (@as(u256, value.high) << 128) | value.low;
        }

        fn strkSent(calls: []const Provider.Call) u256 {
            var total: u256 = 0;
            for (calls) |call| {
                if (call.to.felt().value == strk.felt().value and call.selector.value == selector("transfer").value and call.calldata.len == 3) {
                    const low = std.math.cast(u128, call.calldata[1].value) orelse return std.math.maxInt(u256);
                    const high = std.math.cast(u128, call.calldata[2].value) orelse return std.math.maxInt(u256);
                    total +|= uint256(.{ .low = low, .high = high });
                }
            }
            return total;
        }
    };
}

test "SLH relay frames both approval domains and rejects an out-of-budget cut" {
    const R = Relay(profiles.perseverance_devnet);
    const Address = @import("starknet-rpc").Client(profiles.perseverance_devnet).Address;
    const allocator = std.testing.allocator;
    const account = try Address.fromFelt(Felt.fromSmall(0xacc0));
    const caller = try Address.fromFelt(Felt.fromSmall(0x4e1a));
    const nonce_or_hash = Felt.fromSmall(0x7c0ffee);
    const calls = [_]Felt{ Felt.fromSmall(1), Felt.fromSmall(0x7a46e7), selector("set"), Felt.fromSmall(1), Felt.fromSmall(42) };
    var terms: R.Terms = .{
        .form = .transaction,
        .account = account,
        .caller = caller,
        .nonce_or_hash = nonce_or_hash,
        .execute_after = 100,
        .execute_before = 3700,
        .calls = &calls,
    };
    const profile_chain = profiles.perseverance_devnet.chain_id;
    const tx_domain = std.mem.readInt(u152, "SLH_DSA_PLAIN_TX_V2", .big);
    const tx_digest = poseidon.poseidonMany(&.{ tx_domain, profile_chain, 0xacc0, 0x7c0ffee, 0x4e1a, 3700, R.refund_fri, 0 });
    try std.testing.expectEqual(tx_digest, terms.digest().value.value);
    var witness: R.Witness = .{
        .signature = @splat(0x43),
        .first_cut = .{ .layer = 2, .tree = 3, .leaf = 4, .node = @splat(0x19) },
        .second_cut = .{ .layer = 5, .tree = 2, .leaf = 10, .node = @splat(0x20) },
        .sha256_blocks = .{ 650, 700, 950 },
    };
    try std.testing.expectEqual(@as(usize, 3), try R.validateWitness(&witness));
    const lower = try R.preparePart(allocator, terms, &witness, 0, 3);
    defer allocator.free(lower.calldata);
    try std.testing.expectEqual(R.StageKind.verify_lower, lower.stage);
    try std.testing.expectEqual(tx_digest, lower.calldata[0].value);
    try std.testing.expectEqual(@as(u252, (R.lower_fixed_bytes + 2 * R.layer_bytes) / 4), lower.calldata[1].value);
    try std.testing.expectEqual(@as(u252, 2), lower.calldata[lower.calldata.len - 1].value);
    const middle = try R.preparePart(allocator, terms, &witness, 1, 3);
    defer allocator.free(middle.calldata);
    try std.testing.expectEqual(R.StageKind.verify_middle, middle.stage);
    try std.testing.expectEqual(@as(u252, 0x19191919), middle.calldata[4].value);
    try std.testing.expectEqual(@as(u252, 5), middle.calldata[middle.calldata.len - 1].value);
    const upper = try R.preparePart(allocator, terms, &witness, 2, 3);
    defer allocator.free(upper.calldata);
    try std.testing.expectEqual(R.StageKind.verify_upper, upper.stage);
    try std.testing.expectEqual(nonce_or_hash, upper.calldata[0]);
    try std.testing.expectEqual(@as(u252, R.refund_fri), upper.calldata[3].value);
    try std.testing.expectEqual(@as(u252, 5), upper.calldata[5].value);

    terms.form = .outside;
    const outside_domain = std.mem.readInt(u192, "SLH_DSA_PLAIN_OUTSIDE_V2", .big);
    var call_words: [calls.len]u252 = undefined;
    for (calls, &call_words) |felt, *word| word.* = felt.value;
    const outside_digest = poseidon.poseidonMany(&.{ outside_domain, profile_chain, 0xacc0, 0x4e1a, 0x7c0ffee, 100, 3700, R.refund_fri, 0, poseidon.poseidonMany(&call_words) });
    try std.testing.expectEqual(outside_digest, terms.digest().value.value);
    const outside = try R.preparePart(allocator, terms, &witness, 2, 3);
    defer allocator.free(outside.calldata);
    try std.testing.expectEqual(R.StageKind.execute_from_outside, outside.stage);
    try std.testing.expectEqualSlices(Felt, &calls, outside.calldata[6 .. 6 + calls.len]);
    try std.testing.expectEqual(@as(u252, 5), outside.calldata[6 + calls.len].value);
    witness.sha256_blocks[2] = R.part_budget + 1;
    try std.testing.expectError(error.InvalidRelayWitness, R.validateWitness(&witness));
}

const std = @import("std");
const profiles = @import("profiles");
const ids = @import("identifiers");
const transactions = @import("transactions");
const Felt = @import("primitives").Felt;
const U256 = @import("primitives").U256;
const snKeccak = @import("keccak").snKeccak;
const p256 = @import("p256");
const Allocator = std.mem.Allocator;

pub const P256Key = p256.Key;
pub const Falcon = @import("falcon");
pub const max_signature_size = Falcon.wire_bytes;

pub fn selector(name: []const u8) Felt {
    if (std.mem.eql(u8, name, "__default__") or std.mem.eql(u8, name, "__l1_default__")) return .zero;
    return Felt.fromBytes(snKeccak(name)) catch unreachable;
}

pub fn Accounts(comptime profile: profiles.Blakenet) type {
    const Net = ids.Network(profile);
    const Tx = transactions.Wire(profile);
    return struct {
        pub const Call = struct {
            to: Net.ContractAddress,
            entrypoint: Felt,
            calldata: []const Felt = &.{},

            pub fn named(to: Net.ContractAddress, entrypoint: []const u8, calldata: []const Felt) Call {
                return .{ .to = to, .entrypoint = selector(entrypoint), .calldata = calldata };
            }
        };

        pub fn multicall(allocator: Allocator, calls: []const Call) ![]Felt {
            var calldata: std.ArrayList(Felt) = .empty;
            defer calldata.deinit(allocator);
            try calldata.append(allocator, Felt.fromSmall(calls.len));
            for (calls) |call| {
                _ = try Net.ContractAddress.fromBytes(call.to.bytes);
                try calldata.appendSlice(allocator, &.{ call.to.felt(), call.entrypoint, Felt.fromSmall(call.calldata.len) });
                try calldata.appendSlice(allocator, call.calldata);
            }
            return calldata.toOwnedSlice(allocator);
        }

        /// Callback writes a complete PVS1 signature into out and returns its length.
        pub const Signer = struct {
            context: *anyopaque,
            signFn: *const fn (*anyopaque, Tx.Digest, *[max_signature_size]u8) anyerror!usize,

            pub fn sign(self: Signer, allocator: Allocator, prepared: Tx.Prepared) !Tx.Signed {
                var signature: [max_signature_size]u8 = undefined;
                const len = try self.signFn(self.context, prepared.id, &signature);
                if (len > signature.len) return error.InvalidSignature;
                return prepared.finish(allocator, signature[0..len]);
            }
        };

        pub const LocalP256 = struct {
            key: *const p256.Key,
            io: std.Io,

            pub fn signer(self: *LocalP256) Signer {
                return .{ .context = self, .signFn = signCallback };
            }

            fn signCallback(context: *anyopaque, digest: Tx.Digest, out: *[max_signature_size]u8) !usize {
                const self: *LocalP256 = @ptrCast(@alignCast(context));
                const signature = try self.key.sign(self.io, digest.bytes);
                @memcpy(out[0..70], &("PVS1\x00\x01".* ++ signature.toBytes()));
                return 70;
            }

            pub fn constructor(self: LocalP256) [4]Felt {
                const sec1 = self.key.publicKey().toUncompressedSec1();
                const x = U256.fromInt(std.mem.readInt(u256, sec1[1..33], .big)).calldata();
                const y = U256.fromInt(std.mem.readInt(u256, sec1[33..65], .big)).calldata();
                return x ++ y;
            }
        };

        /// Verifies a remote Falcon-512 signature against the account key before attaching it.
        pub const ExternalFalcon = struct {
            public_key: Falcon.PublicKey,
            context: *anyopaque,
            signFn: *const fn (*anyopaque, Tx.Digest) anyerror!Falcon.Signature,

            pub fn signer(self: *ExternalFalcon) Signer {
                return .{ .context = self, .signFn = signCallback };
            }

            pub fn constructor(self: *const ExternalFalcon) ![1 + Falcon.packed_words]Felt {
                var calldata: [1 + Falcon.packed_words]Felt = undefined;
                for (&calldata, self.public_key.constructor()) |*felt, word| felt.* = try Felt.fromBytes(word);
                return calldata;
            }

            fn signCallback(context: *anyopaque, digest: Tx.Digest, out: *[max_signature_size]u8) !usize {
                const self: *ExternalFalcon = @ptrCast(@alignCast(context));
                const signature = try self.signFn(self.context, digest);
                try Falcon.verify(&self.public_key, digest.bytes, &signature, .blake2s);
                out.* = signature.encode();
                return out.len;
            }
        };

        pub const udc_address = Net.Address.fromBytes(padded("PVID_UDC")) catch unreachable;

        pub fn deployCalldata(allocator: Allocator, source: Net.SourceId, salt: Felt, unique: bool, constructor: []const Felt) ![]Felt {
            const calldata = try allocator.alloc(Felt, try std.math.add(usize, 6, constructor.len));
            const limbs = sourceLimbs(source);
            calldata[0..6].* = .{
                Net.classHandle(source).felt(),       limbs[0],                        limbs[1], salt,
                Felt.fromSmall(@intFromBool(unique)), Felt.fromSmall(constructor.len),
            };
            @memcpy(calldata[6..], constructor);
            return calldata;
        }

        pub fn replaceCalldata(source: Net.SourceId) [4]Felt {
            const limbs = sourceLimbs(source);
            return .{ Felt.fromBytes(padded("PVID_REPLACE_V1")) catch unreachable, limbs[0], limbs[1], Net.classHandle(source).felt() };
        }

        fn sourceLimbs(source: Net.SourceId) [2]Felt {
            return .{ Felt.fromSmall(std.mem.readInt(u128, source.bytes[0..16], .big)), Felt.fromSmall(std.mem.readInt(u128, source.bytes[16..32], .big)) };
        }
    };
}

fn padded(comptime text: []const u8) [32]u8 {
    return @as([32 - text.len]u8, @splat(0)) ++ text[0..text.len].*;
}

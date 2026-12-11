//! Experimental SLH-DSA-B from PQC Suite B. Raw key and signature encodings.

const upstream = @import("fastslhdsa").slhdsa;
const builtin = @import("builtin");
const std = @import("std");

pub const Variant = enum {
    blake3_128s,
    blake3_128f,
    blake3_192s,
    blake3_192f,
    blake3_256s,
    blake3_256f,

    pub fn name(self: Variant) []const u8 {
        return switch (self) {
            inline else => |variant| comptime "SLH-DSA-BLAKE3-" ++ suffix(variant),
        };
    }

    fn suffix(comptime self: Variant) []const u8 {
        return @tagName(self)["blake3_".len..];
    }
};

pub fn Scheme(comptime variant: Variant) type {
    if (!@hasField(upstream.params.HashFamily, "blake3"))
        @compileError("enable experimental_blake3 when building the slh-dsa module");
    const params: upstream.Params = comptime blk: {
        var params = @field(upstream.params, "shake_" ++ variant.suffix());
        params.family = .blake3;
        params.name = variant.name();
        break :blk params;
    };
    const Impl = upstream.SlhDsa(params);
    return struct {
        pub const parameter_set = variant;
        pub const seed_bytes = Impl.n;
        pub const public_key_bytes = Impl.public_key_bytes;
        pub const secret_key_bytes = Impl.secret_key_bytes;
        pub const signature_bytes = Impl.signature_bytes;
        pub const Seed = Impl.Seed;
        pub const PublicKey = struct { bytes: Impl.PublicKey };
        pub const SecretKey = struct { bytes: Impl.SecretKey };
        pub const Signature = struct { bytes: Impl.Signature };
        pub const KeyPair = struct { public_key: PublicKey, secret_key: SecretKey };
        pub const KeySeeds = struct { secret_seed: Seed, secret_prf: Seed, public_seed: Seed };

        pub fn publicKeyFromBytes(bytes: []const u8) upstream.KeyError!PublicKey {
            return .{ .bytes = try Impl.publicKeyFromBytes(bytes) };
        }

        pub fn secretKeyFromBytes(bytes: []const u8) upstream.KeyError!SecretKey {
            return .{ .bytes = try Impl.secretKeyFromBytes(bytes) };
        }

        pub fn publicKeyFromSecretKey(secret: *const SecretKey) PublicKey {
            return .{ .bytes = Impl.publicKeyFromSecretKey(&secret.bytes) };
        }

        pub fn signatureFromBytes(bytes: []const u8) error{SignatureLength}!Signature {
            if (bytes.len != signature_bytes) return error.SignatureLength;
            return .{ .bytes = bytes[0..signature_bytes].* };
        }

        pub fn keyGen(random: std.Random, out: *KeyPair) void {
            out.* = wrap(Impl.keyGen(random));
        }

        pub fn keyGenFromSeed(seeds: *const KeySeeds, out: *KeyPair) void {
            out.* = wrap(Impl.keyGenInternal(&seeds.secret_seed, &seeds.secret_prf, &seeds.public_seed));
        }

        fn wrap(pair: Impl.KeyPair) KeyPair {
            return .{ .public_key = .{ .bytes = pair.public_key }, .secret_key = .{ .bytes = pair.secret_key } };
        }

        /// The caller supplies fresh cryptographic randomness for every call.
        pub fn sign(secret: *const SecretKey, message: []const u8, context: []const u8, randomness: *const Seed, out: *Signature) upstream.SignError!void {
            return Impl.sign(&secret.bytes, message, context, randomness, &out.bytes);
        }

        pub fn signDeterministic(secret: *const SecretKey, message: []const u8, context: []const u8, out: *Signature) upstream.SignError!void {
            return Impl.sign(&secret.bytes, message, context, null, &out.bytes);
        }

        pub fn verify(public: *const PublicKey, message: []const u8, context: []const u8, signature: *const Signature) upstream.VerifyError!bool {
            return Impl.verify(&public.bytes, message, context, &signature.bytes);
        }

        /// Raw M' operations for the published Suite B internal-function vectors.
        pub const vectors = if (builtin.is_test) struct {
            pub fn sign(secret: *const SecretKey, message: []const u8, randomness: ?*const Seed, out: *Signature) upstream.SignError!void {
                return Impl.signInternal(message, &secret.bytes, randomness, &out.bytes);
            }

            pub fn verify(public: *const PublicKey, message: []const u8, signature: *const Signature) bool {
                return Impl.verifyInternal(message, &signature.bytes, &public.bytes);
            }
        } else void;
    };
}

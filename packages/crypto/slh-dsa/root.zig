//! Allocation-free FIPS 205 adapter for the pinned fastslhdsa implementation.

const upstream = @import("fastslhdsa").slhdsa;
const std = @import("std");

pub const PreHash = upstream.PreHash;
pub const SignError = upstream.SignError;
pub const VerifyError = upstream.VerifyError;
pub const KeyError = upstream.KeyError;
pub const context_bytes_max = upstream.context_bytes_max;
pub const experimental_blake3 = @import("blake3.zig");

pub const Variant = enum {
    sha2_128s,
    sha2_128f,
    sha2_192s,
    sha2_192f,
    sha2_256s,
    sha2_256f,
    shake_128s,
    shake_128f,
    shake_192s,
    shake_192f,
    shake_256s,
    shake_256f,

    pub fn name(self: Variant) []const u8 {
        return switch (self) {
            .sha2_128s => "SLH-DSA-SHA2-128s",
            .sha2_128f => "SLH-DSA-SHA2-128f",
            .sha2_192s => "SLH-DSA-SHA2-192s",
            .sha2_192f => "SLH-DSA-SHA2-192f",
            .sha2_256s => "SLH-DSA-SHA2-256s",
            .sha2_256f => "SLH-DSA-SHA2-256f",
            .shake_128s => "SLH-DSA-SHAKE-128s",
            .shake_128f => "SLH-DSA-SHAKE-128f",
            .shake_192s => "SLH-DSA-SHAKE-192s",
            .shake_192f => "SLH-DSA-SHAKE-192f",
            .shake_256s => "SLH-DSA-SHAKE-256s",
            .shake_256f => "SLH-DSA-SHAKE-256f",
        };
    }
};

/// Selects one FIPS 205 parameter set. Both signing modes use upstream fault
/// checks before releasing a signature. Output buffers belong to the caller.
pub fn Fips205(comptime variant: Variant) type {
    const Scheme = upstream.SlhDsa(@field(upstream.params, @tagName(variant)));
    return struct {
        pub const parameter_set = variant;
        pub const security_category: u8 = switch (Scheme.n) {
            16 => 1,
            24 => 3,
            32 => 5,
            else => @compileError("unknown FIPS 205 seed length"),
        };
        /// FIPS 205 §11. Key owners coordinate the limit across all signers.
        pub const signature_limit: u65 = 1 << 64;
        pub const seed_bytes = Scheme.n;
        pub const public_key_bytes = Scheme.public_key_bytes;
        pub const secret_key_bytes = Scheme.secret_key_bytes;
        pub const signature_bytes = Scheme.signature_bytes;
        pub const Seed = Scheme.Seed;
        pub const PublicKey = Scheme.PublicKey;
        pub const SecretKey = Scheme.SecretKey;
        pub const Signature = Scheme.Signature;
        pub const KeyPair = Scheme.KeyPair;
        pub const KeySeeds = struct {
            secret_seed: Seed,
            secret_prf: Seed,
            public_seed: Seed,
        };

        pub const secretKeyFromBytes = Scheme.secretKeyFromBytes;
        pub const publicKeyFromBytes = Scheme.publicKeyFromBytes;
        pub const publicKeyFromSecretKey = Scheme.publicKeyFromSecretKey;
        pub const verify = Scheme.verify;
        pub const verifyPrehash = Scheme.verifyPrehash;

        /// Use a cryptographically secure random source.
        pub fn keyGen(random: std.Random, out: *KeyPair) void {
            out.* = Scheme.keyGen(random);
        }

        /// FIPS 205 key generation from three independent seeds.
        pub fn keyGenFromSeed(seeds: *const KeySeeds, out: *KeyPair) void {
            out.* = Scheme.keyGenInternal(&seeds.secret_seed, &seeds.secret_prf, &seeds.public_seed);
        }

        /// Pure SLH-DSA. Provide fresh cryptographically secure randomness for each call.
        pub fn sign(secret_key: *const SecretKey, message: []const u8, context: []const u8, random: *const Seed, out: *Signature) SignError!void {
            return Scheme.sign(secret_key, message, context, random, out);
        }

        pub fn signDeterministic(secret_key: *const SecretKey, message: []const u8, context: []const u8, out: *Signature) SignError!void {
            return Scheme.sign(secret_key, message, context, null, out);
        }

        /// HashSLH-DSA. The chosen prehash processes the original message.
        pub fn signPrehash(secret_key: *const SecretKey, message: []const u8, context: []const u8, prehash: PreHash, random: *const Seed, out: *Signature) SignError!void {
            return Scheme.signPrehash(secret_key, message, context, prehash, random, out);
        }

        pub fn signPrehashDeterministic(secret_key: *const SecretKey, message: []const u8, context: []const u8, prehash: PreHash, out: *Signature) SignError!void {
            return Scheme.signPrehash(secret_key, message, context, prehash, null, out);
        }
    };
}

//! Authenticate a native state checkpoint under Perseverance's pinned static Ed25519 authority.
const std = @import("std");
const profiles = @import("profiles");
const Felt = @import("primitives").Felt;
const Ed25519 = std.crypto.sign.Ed25519;
const Edwards25519 = std.crypto.ecc.Edwards25519;
const Sha3_384 = std.crypto.hash.sha3.Sha3_384;
const Hash = [48]u8;
const l1_header = "L1PQ\x00\x01\x00\x02";
const max_validators = 128;
const ed25519 = "\x00\x01";
const package_magic = "MDAR/CANDIDATE-CONTEXT/v1\x00";
const max_context_bytes = 4096;
const max_result_bytes = 1024 * 1024;
pub const max_certificate_bytes = 172 + max_validators * 112;
pub const max_package_bytes = package_magic.len + 12 + 304 + 231 + max_context_bytes + 72 + max_result_bytes;

pub const GenesisFrames = struct {
    native: []const u8,
    consensus: []const u8,
};

pub const Claims = struct {
    height: u64,
    decision: Hash,
    root: [32]u8,
};

pub const Error = error{
    GenesisPinMismatch,
    AuthorityPinMismatch,
    AuthorityBinding,
    InvalidGenesis,
    InvalidCertificate,
    InvalidPackage,
    CandidateBinding,
    InvalidValidator,
    InvalidSignature,
    InsufficientVotingPower,
};

pub fn verify(profile: profiles.Blakenet, authority_pin: Hash, genesis: GenesisFrames, package: []const u8, certificate: []const u8) Error!Claims {
    const authority = try readAuthority(profile, authority_pin, genesis);
    const candidate = try readCandidate(profile, authority, package);
    try verifyCertificate(authority_pin, authority, candidate, certificate);
    return candidate.claims;
}

const Authority = struct {
    initial_height: u64,
    manifest: Hash,
    set_id: Hash,
    set: []const u8,
};

fn readAuthority(profile: profiles.Blakenet, pin: Hash, genesis: GenesisFrames) Error!Authority {
    const native_genesis_len = 144 + 10 + 4 * (32 + 8 + 61);
    if (genesis.native.len != native_genesis_len) return error.InvalidGenesis;
    var native = Cursor{ .remaining = genesis.native };
    native.expect(l1_header) catch return error.InvalidGenesis;
    const facts = readGenesisFacts(&native) catch return error.InvalidGenesis;
    if (!equal(&digest("genesis", genesis.native), &profile.genesis_id)) return error.GenesisPinMismatch;

    if (genesis.consensus.len > 155 + 16 + max_validators * 72) return error.InvalidGenesis;
    var consensus = Cursor{ .remaining = genesis.consensus };
    consensus.expect("PSCP/GENESIS\x00\x00\x01") catch return error.InvalidGenesis;
    const consensus_facts = readGenesisFacts(&consensus) catch return error.InvalidGenesis;
    const set = consensus.span() catch return error.InvalidGenesis;
    consensus.end() catch return error.InvalidGenesis;
    if (!equal(&digest("genesis", genesis.consensus), &pin)) return error.AuthorityPinMismatch;
    if (!std.meta.eql(facts, consensus_facts)) return error.AuthorityBinding;
    return .{ .initial_height = facts.height, .manifest = facts.manifest, .set_id = digest("set", set), .set = set };
}

const GenesisFacts = struct { network: [32]u8, height: u64, manifest: Hash, state: Hash };

fn readGenesisFacts(cursor: *Cursor) DecodeError!GenesisFacts {
    const network = (try cursor.fixed(32)).*;
    const height = try cursor.int(u64);
    if (equal(&network, &@as([32]u8, @splat(0))) or height == 0) return error.Malformed;
    return .{ .network = network, .height = height, .manifest = (try cursor.fixed(48)).*, .state = (try cursor.fixed(48)).* };
}

const Candidate = struct { claims: Claims, id: [144]u8 };

fn readCandidate(profile: profiles.Blakenet, authority: Authority, bytes: []const u8) Error!Candidate {
    if (bytes.len > max_package_bytes) return error.InvalidPackage;
    return decodeCandidate(profile, authority, bytes) catch |err| switch (err) {
        error.Malformed => error.InvalidPackage,
        error.CandidateBinding => error.CandidateBinding,
    };
}

fn decodeCandidate(profile: profiles.Blakenet, authority: Authority, bytes: []const u8) (DecodeError || error{CandidateBinding})!Candidate {
    var package = Cursor{ .remaining = bytes };
    try package.expect(package_magic);
    const value_bytes = try package.span();
    const inputs_bytes = try package.span();
    const result_bytes = try package.span();
    try package.end();

    var value = Cursor{ .remaining = value_bytes };
    try value.expect(l1_header);
    const genesis = try value.fixed(48);
    const height = try value.int(u64);
    const parent = try value.fixed(48);
    const manifest = try value.fixed(48);
    const payload = try value.fixed(48);
    const execution = try value.fixed(48);
    const result = try value.fixed(48);
    try value.end();
    if (height < authority.initial_height or !equal(genesis, &profile.genesis_id) or !equal(manifest, &authority.manifest) or
        (height == authority.initial_height and !equal(parent, &profile.genesis_id))) return error.CandidateBinding;
    if (!equal(&digest("execution", inputs_bytes), execution) or !equal(&digest("result", result_bytes), result))
        return error.CandidateBinding;

    const descriptor = profile.suite.descriptor();
    var inputs = Cursor{ .remaining = inputs_bytes };
    try inputs.expect("PSTC/INPUT\x00\x00\x01");
    try inputs.expect(&descriptor);
    if (!equal(try inputs.fixed(48), genesis) or !equal(try inputs.fixed(48), parent) or try inputs.int(u64) != height or
        !equal(try inputs.fixed(48), manifest) or !equal(try inputs.fixed(48), payload)) return error.CandidateBinding;
    if ((try inputs.span()).len > max_context_bytes) return error.Malformed;
    try inputs.end();

    var output = Cursor{ .remaining = result_bytes };
    try output.expect("PSTC/RESULT\x00\x00\x01");
    try output.expect(&descriptor);
    if (try output.int(u64) != height) return error.CandidateBinding;
    const root = (try output.fixed(32)).*;
    if ((try output.span()).len > max_result_bytes) return error.Malformed;
    try output.end();

    return .{ .claims = .{ .height = height, .decision = digest("value", value_bytes), .root = root }, .id = payload.* ++ execution.* ++ result.* };
}

const Validator = struct { address: Hash, power: u64, key: Ed25519.PublicKey };

fn verifyCertificate(pin: Hash, authority: Authority, candidate: Candidate, bytes: []const u8) Error!void {
    return decodeCertificate(pin, authority, candidate, bytes) catch |err| switch (err) {
        error.Malformed => error.InvalidCertificate,
        else => |verification_error| verification_error,
    };
}

fn decodeCertificate(pin: Hash, authority: Authority, candidate: Candidate, bytes: []const u8) (DecodeError || Error)!void {
    if (bytes.len > max_certificate_bytes) return error.Malformed;
    var certificate = Cursor{ .remaining = bytes };
    try certificate.expect("PSCP/CERT\x00\x00\x01" ++ ed25519);
    const height = (try certificate.fixed(8)).*;
    const round = (try certificate.fixed(4)).*;
    const id = try certificate.fixed(144);
    if (std.mem.readInt(u32, &round, .big) == 0xffff_ffff) return error.Malformed;
    if (std.mem.readInt(u64, &height, .big) != candidate.claims.height or !equal(id, &candidate.id)) return error.CandidateBinding;
    const signer_count = try certificate.int(u16);
    if (signer_count == 0 or signer_count > max_validators or certificate.remaining.len != @as(usize, signer_count) * 112)
        return error.Malformed;

    var validators: [max_validators]Validator = undefined;
    const set = readSet(authority.set, &validators) catch |err| switch (err) {
        error.Malformed => return error.InvalidGenesis,
        error.InvalidValidator => return error.InvalidValidator,
    };
    const preimage = "perseverance/consensus/v1/precommit\x00".* ++ pin ++ ed25519.* ++ authority.set_id ++ height ++ round ++ [1]u8{1} ++ id.*;
    var signed: u64 = 0;
    var next: usize = 0;
    for (0..signer_count) |_| {
        const address = try certificate.fixed(48);
        const encoded = (try certificate.fixed(64)).*;
        while (next < set.count and std.mem.order(u8, &validators[next].address, address) == .lt) next += 1;
        if (next == set.count or !equal(&validators[next].address, address)) return error.InvalidValidator;
        const validator = validators[next];
        const signature = Ed25519.Signature.fromBytes(encoded);
        if (!admissiblePoint(signature.r)) return error.InvalidSignature;
        signature.verifyStrict(&(preimage ++ address.*), validator.key) catch return error.InvalidSignature;
        signed += validator.power;
        next += 1;
    }
    if (3 * signed <= 2 * set.total) return error.InsufficientVotingPower;
}

fn readSet(bytes: []const u8, validators: *[max_validators]Validator) (DecodeError || error{InvalidValidator})!struct { count: usize, total: u64 } {
    var set = Cursor{ .remaining = bytes };
    try set.expect("PSCP/VSET\x00\x00\x01" ++ ed25519);
    const count = try set.int(u16);
    if (count == 0 or count > max_validators or set.remaining.len != @as(usize, count) * 72) return error.Malformed;
    var total: u64 = 0;
    for (validators[0..count], 0..) |*validator, i| {
        const key = (try set.fixed(32)).*;
        const power = try set.int(u64);
        const fee_address = (try set.fixed(32)).*;
        _ = Felt.fromBytes(fee_address) catch return error.InvalidValidator;
        if (power == 0 or power > std.math.maxInt(u64) / 3 - total) return error.InvalidValidator;
        total += power;
        if (!admissiblePoint(key)) return error.InvalidValidator;
        const address = digest("key", &("PSCP/KEY\x00".* ++ ed25519.* ++ key));
        if (i != 0 and std.mem.order(u8, &validators[i - 1].address, &address) != .lt) return error.InvalidValidator;
        validator.* = .{ .address = address, .power = power, .key = Ed25519.PublicKey.fromBytes(key) catch return error.InvalidValidator };
    }
    return .{ .count = count, .total = total };
}

fn admissiblePoint(bytes: [32]u8) bool {
    Edwards25519.rejectNonCanonical(bytes) catch return false;
    const point = Edwards25519.fromBytes(bytes) catch return false;
    if (!equal(&point.toBytes(), &bytes)) return false;
    point.rejectUnexpectedSubgroup() catch return false;
    return true;
}

fn digest(comptime label: []const u8, bytes: []const u8) Hash {
    var hash: Sha3_384 = .init(.{});
    hash.update("L1PQ/v1/" ++ label ++ "\x00");
    hash.update(bytes);
    return hash.finalResult();
}

fn equal(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

const DecodeError = error{Malformed};

const Cursor = struct {
    remaining: []const u8,

    fn take(self: *Cursor, size: usize) DecodeError![]const u8 {
        if (size > self.remaining.len) return error.Malformed;
        const bytes = self.remaining[0..size];
        self.remaining = self.remaining[size..];
        return bytes;
    }

    fn fixed(self: *Cursor, comptime size: usize) DecodeError!*const [size]u8 {
        return (try self.take(size))[0..size];
    }

    fn int(self: *Cursor, comptime T: type) DecodeError!T {
        return std.mem.readInt(T, try self.fixed(@sizeOf(T)), .big);
    }

    fn span(self: *Cursor) DecodeError![]const u8 {
        return self.take(try self.int(u32));
    }

    fn expect(self: *Cursor, bytes: []const u8) DecodeError!void {
        if (!equal(try self.take(bytes.len), bytes)) return error.Malformed;
    }

    fn end(self: Cursor) DecodeError!void {
        if (self.remaining.len != 0) return error.Malformed;
    }
};

test "weighted precommits require strictly more than two thirds and unique ordered signers" {
    const Signer = struct {
        key: Ed25519.KeyPair,
        address: Hash,

        fn lessThan(_: void, a: @This(), b: @This()) bool {
            return std.mem.order(u8, &a.address, &b.address) == .lt;
        }
    };
    const pin: Hash = @splat(17);
    const candidate: Candidate = .{ .claims = .{ .height = 42, .decision = @splat(29), .root = @splat(33) }, .id = @splat(7) };
    const height = "\x00\x00\x00\x00\x00\x00\x00\x2a".*;
    const round = "\x00\x00\x00\x05".*;
    const header = "PSCP/CERT\x00\x00\x01".* ++ ed25519.* ++ height ++ round ++ candidate.id;
    const set_header = "PSCP/VSET\x00\x00\x01".* ++ ed25519.* ++ [2]u8{ 0, 3 };
    var set = set_header ++ @as([3 * 72]u8, @splat(0));
    var signers: [3]Signer = undefined;
    for (&signers, 1..) |*signer, seed| {
        const key = try Ed25519.KeyPair.generateDeterministic(@splat(@intCast(seed)));
        signer.* = .{ .key = key, .address = digest("key", &("PSCP/KEY\x00".* ++ ed25519.* ++ key.public_key.toBytes())) };
    }
    std.mem.sort(Signer, &signers, {}, Signer.lessThan);
    for (signers, 0..) |signer, i| {
        const offset = set_header.len + 72 * i;
        set[offset..][0..32].* = signer.key.public_key.toBytes();
        std.mem.writeInt(u64, set[offset + 32 ..][0..8], i + 1, .big);
    }
    const authority: Authority = .{ .initial_height = 1, .manifest = @splat(0), .set_id = digest("set", &set), .set = &set };
    var entries: [3][112]u8 = undefined;
    const preimage = "perseverance/consensus/v1/precommit\x00".* ++ pin ++ ed25519.* ++ authority.set_id ++ height ++ round ++ [1]u8{1} ++ candidate.id;
    for (signers, &entries) |signer, *entry| {
        const signature = try signer.key.sign(&(preimage ++ signer.address), null);
        entry.* = signer.address ++ signature.toBytes();
    }
    const two_signers = header ++ [2]u8{ 0, 2 };
    try std.testing.expectError(error.InsufficientVotingPower, verifyCertificate(pin, authority, candidate, &(two_signers ++ entries[0] ++ entries[2])));
    try verifyCertificate(pin, authority, candidate, &(two_signers ++ entries[1] ++ entries[2]));
    try std.testing.expectError(error.InvalidValidator, verifyCertificate(pin, authority, candidate, &(two_signers ++ entries[2] ++ entries[2])));
    try std.testing.expectError(error.InvalidValidator, verifyCertificate(pin, authority, candidate, &(two_signers ++ entries[2] ++ entries[1])));
}

//! Public Stark ECDSA verification and key recovery.
const math = @import("starknet-hash");
const Field = math.Field;
const Affine = math.PublicCurve.Affine;
const Jacobian = math.PublicCurve.Jacobian;
const Scalar = math.Montgomery(order);

pub const order: u256 = 0x0800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2f;
const element_bound: u252 = 1 << 251;
const generator = Affine.fromCanonical(
    0x01ef15c18599971b7beced415a40f0c7deacfd9b0d1819e03d723d8bc943cfca,
    0x005668060aa49730b7be4801df46ec62de53ecd11abe43a32873000c36e8dc1f,
);
const beta = Field.fromCanonical(0x06f21413efbe40de150e596d72f7a8c5609ad26c15c915c1f4cdfcb99cee9e89);
const odd_part = (math.modulus - 1) >> 192;
// The same Stark base field has 192 powers of two in p - 1. Three is a nonsquare.
const nonsquare_power = Field.fromCanonical(3).pow(odd_part);

pub const Key = @import("signing.zig").Key;
pub const Signature = struct { r: u252, s: u252, parity: ?Parity = null };
pub const Parity = enum(u1) { even, odd };
pub const Error = error{ InvalidPublicKey, InvalidMessageHash, InvalidR, InvalidS, PointAtInfinity };

/// Verify against the Stark wallet's compressed x-coordinate. Either sign of y is accepted.
pub fn verify(public_key_x: u252, message: u252, signature: Signature) Error!bool {
    if (message >= element_bound) return error.InvalidMessageHash;
    if (signature.r == 0 or signature.r >= element_bound) return error.InvalidR;
    if (signature.s == 0 or signature.s >= element_bound) return error.InvalidS;
    const key = liftX(public_key_x) orelse return error.InvalidPublicKey;
    const factor = Scalar.fromCanonical(signature.s).inverse();
    if (factor.canonical() >= element_bound) return error.InvalidS;

    const lhs = Jacobian.mulPublic(generator, Scalar.fromCanonical(message).mul(factor).canonical());
    const rhs = Jacobian.mulPublic(key, Scalar.fromCanonical(signature.r).mul(factor).canonical());
    const expected = Field.fromCanonical(signature.r);
    return lhs.add(rhs).xMatches(expected) or lhs.add(rhs.negate()).xMatches(expected);
}

/// Recover the Stark wallet public x-coordinate from a signature and R's y parity.
pub fn recover(message: u252, signature: Signature, parity: Parity) Error!u252 {
    if (message >= element_bound) return error.InvalidMessageHash;
    if (signature.r == 0 or signature.r >= element_bound) return error.InvalidR;
    if (signature.s == 0 or signature.s >= order) return error.InvalidS;
    var point = liftX(signature.r) orelse return error.InvalidR;
    if (@as(u1, @truncate(point.y.canonical())) != @backingInt(parity))
        point.y = Field.zero.sub(point.y);
    const factor = Scalar.fromCanonical(signature.r).inverse();
    const lhs = Jacobian.mulPublic(point, Scalar.fromCanonical(signature.s).mul(factor).canonical());
    const rhs = Jacobian.mulPublic(generator, Scalar.fromCanonical(message).mul(factor).canonical());
    const result = lhs.add(rhs.negate());
    if (result.z.limbs == 0) return error.PointAtInfinity;
    return result.affine().x.canonical();
}

fn liftX(value: u252) ?Affine {
    if (value >= math.modulus) return null;
    const x = Field.fromCanonical(value);
    return .{ .x = x, .y = sqrt(x.cube().add(x).add(beta)) orelse return null };
}

/// Tonelli-Shanks on public inputs with decreasing two-adic order.
fn sqrt(value: Field) ?Field {
    if (value.limbs == 0) return .zero;
    var root = value.pow((odd_part + 1) >> 1);
    var residue = value.pow(odd_part);
    var power = nonsquare_power;
    var order_two: usize = 192;
    while (residue.limbs != Field.one.limbs) {
        var test_residue = residue;
        var i: usize = 0;
        while (test_residue.limbs != Field.one.limbs and i < order_two) : (i += 1)
            test_residue = test_residue.square();
        if (i == order_two) return null;
        var adjusted = power;
        for (0..order_two - i - 1) |_| adjusted = adjusted.square();
        power = adjusted.square();
        root = root.mul(adjusted);
        residue = residue.mul(power);
        order_two = i;
    }
    return root;
}

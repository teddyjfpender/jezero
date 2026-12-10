//! Montgomery arithmetic with radix 2^256. Specializations use odd moduli below 2^252.
pub const modulus: u256 = (1 << 251) + (17 << 192) + 1;
pub const Field = Montgomery(modulus);

pub fn Montgomery(comptime prime: u256) type {
    if (prime & 1 == 0 or prime >= 1 << 252) @compileError("expected an odd modulus below 2^252");
    const negative_inverse = comptime blk: {
        var inverse: u256 = 1;
        for (0..8) |_| inverse *%= 2 -% (prime *% inverse);
        break :blk 0 -% inverse;
    };
    const r_squared: u256 = @intCast((@as(u513, 1) << 512) % prime);

    return struct {
        const Self = @This();

        limbs: u256,

        pub const zero: Self = .{ .limbs = 0 };
        pub const one: Self = .fromCanonical(1);

        pub fn fromCanonical(value: u252) Self {
            return .{ .limbs = reduce(@as(u512, value) *% r_squared) };
        }

        pub fn canonical(self: Self) u252 {
            return @truncate(reduce(self.limbs));
        }

        pub fn add(self: Self, rhs: Self) Self {
            return .{ .limbs = subtractModulus(self.limbs +% rhs.limbs) };
        }

        pub fn sub(self: Self, rhs: Self) Self {
            const difference = @subWithOverflow(self.limbs, rhs.limbs);
            const mask = @as(u256, 0) -% @as(u256, difference[1]);
            return .{ .limbs = difference[0] +% (mask & prime) };
        }

        pub fn mul(self: Self, rhs: Self) Self {
            return .{ .limbs = reduce(@as(u512, self.limbs) *% rhs.limbs) };
        }

        pub fn square(self: Self) Self {
            return self.mul(self);
        }

        pub fn cube(self: Self) Self {
            return self.square().mul(self);
        }

        pub fn pow(self: Self, exponent: u256) Self {
            var accumulator: Self = .one;
            var base = self;
            var remaining = exponent;
            while (remaining != 0) : (remaining >>= 1) {
                if (remaining & 1 != 0) accumulator = accumulator.mul(base);
                base = base.square();
            }
            return accumulator;
        }

        pub fn inverse(self: Self) Self {
            return self.pow(prime - 2);
        }

        fn reduce(product: u512) u256 {
            const cancelled: u256 = @as(u256, @truncate(product)) *% negative_inverse;
            // A canonical Montgomery product plus 2^256 * p fits because p < 2^252.
            const upper: u256 = @truncate((product +% @as(u512, cancelled) *% prime) >> 256);
            return subtractModulus(upper);
        }

        fn subtractModulus(value: u256) u256 {
            const difference = @subWithOverflow(value, prime);
            const mask = @as(u256, 0) -% @as(u256, difference[1]);
            return difference[0] +% (mask & prime);
        }
    };
}

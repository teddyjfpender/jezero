const Field = @import("field.zig").Field;

pub const Affine = struct {
    x: Field,
    y: Field,

    pub fn fromCanonical(x: u252, y: u252) Affine {
        return .{ .x = .fromCanonical(x), .y = .fromCanonical(y) };
    }
};

pub const Jacobian = struct {
    x: Field,
    y: Field,
    z: Field,

    pub const identity: Jacobian = .{ .x = .zero, .y = .one, .z = .zero };

    pub fn fromAffine(point: Affine) Jacobian {
        return .{ .x = point.x, .y = point.y, .z = .one };
    }

    pub fn affine(self: Jacobian) Affine {
        const inverse_z = self.z.inverse();
        const inverse_z2 = inverse_z.square();
        return .{
            .x = self.x.mul(inverse_z2),
            .y = self.y.mul(inverse_z2.mul(inverse_z)),
        };
    }

    pub fn double(self: Jacobian) Jacobian {
        if (self.z.limbs == 0 or self.y.limbs == 0) return .identity;
        const xx = self.x.square();
        const yy = self.y.square();
        const yyyy = yy.square();
        const xyy = self.x.mul(yy);
        const s2 = xyy.add(xyy);
        const s4 = s2.add(s2);
        const m = xx.add(xx).add(xx).add(self.z.square().square());
        const x = m.square().sub(s4.add(s4));
        const yyyy2 = yyyy.add(yyyy);
        const yyyy4 = yyyy2.add(yyyy2);
        return .{
            .x = x,
            .y = m.mul(s4.sub(x)).sub(yyyy4.add(yyyy4)),
            .z = self.y.add(self.y).mul(self.z),
        };
    }

    pub fn addAffine(self: Jacobian, point: Affine) Jacobian {
        if (self.z.limbs == 0) return .fromAffine(point);
        const zz = self.z.square();
        const u = point.x.mul(zz);
        const s = point.y.mul(zz).mul(self.z);
        const h = u.sub(self.x);
        const r = s.sub(self.y);
        if (h.limbs == 0) return if (r.limbs == 0) self.double() else .identity;

        const h2 = h.square();
        const h3 = h2.mul(h);
        const xh2 = self.x.mul(h2);
        const x = r.square().sub(h3).sub(xh2.add(xh2));
        return .{
            .x = x,
            .y = r.mul(xh2.sub(x)).sub(self.y.mul(h3)),
            .z = self.z.mul(h),
        };
    }
    pub fn negate(self: Jacobian) Jacobian {
        return .{ .x = self.x, .y = Field.zero.sub(self.y), .z = self.z };
    }

    pub fn add(self: Jacobian, point: Jacobian) Jacobian {
        if (self.z.limbs == 0) return point;
        if (point.z.limbs == 0) return self;
        const zz = self.z.square();
        const pp = point.z.square();
        const u = self.x.mul(pp);
        const v = point.x.mul(zz);
        const s = self.y.mul(pp).mul(point.z);
        const t = point.y.mul(zz).mul(self.z);
        const h = v.sub(u);
        const r = t.sub(s);
        if (h.limbs == 0) return if (r.limbs == 0) self.double() else .identity;

        const h2 = h.square();
        const h3 = h2.mul(h);
        const xh2 = u.mul(h2);
        const x = r.square().sub(h3).sub(xh2.add(xh2));
        return .{
            .x = x,
            .y = r.mul(xh2.sub(x)).sub(s.mul(h3)),
            .z = self.z.mul(point.z).mul(h),
        };
    }

    /// Public-scalar multiplication. Secret values require different group formulas.
    pub fn mulPublic(base: Affine, scalar: u252) Jacobian {
        var point: Jacobian = .identity;
        var bit: usize = 252;
        while (bit > 0) {
            bit -= 1;
            point = point.double();
            if (scalar >> @as(u8, @intCast(bit)) & 1 != 0)
                point = point.addAffine(base);
        }
        return point;
    }

    pub fn xMatches(self: Jacobian, expected: Field) bool {
        return self.z.limbs != 0 and self.x.limbs == expected.mul(self.z.square()).limbs;
    }
};

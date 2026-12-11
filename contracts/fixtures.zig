//! Cairo fixtures for workspace acceptance tests.

pub fn embed(comptime path: []const u8) @TypeOf(@embedFile(path)) {
    return @embedFile(path);
}

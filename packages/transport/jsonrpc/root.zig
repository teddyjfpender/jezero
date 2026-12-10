const std = @import("std");
const Allocator = std.mem.Allocator;

pub const RemoteError = struct {
    code: i64,
    message: []const u8,
    data: ?std.json.Value = null,
};

/// The transport copies its reply into memory owned by the supplied allocator.
pub const Transport = struct {
    context: *anyopaque,
    postFn: *const fn (*anyopaque, Allocator, []const u8) anyerror![]const u8,
};

pub fn Reply(comptime T: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        outcome: union(enum) { result: T, remote_error: RemoteError },

        pub fn deinit(self: *@This()) void {
            self.arena.deinit();
            self.* = undefined;
        }
    };
}

pub fn call(comptime T: type, transport: Transport, allocator: Allocator, method: []const u8, params: anytype) !Reply(T) {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const temp = arena.allocator();
    const id = 1;
    const request = try std.json.Stringify.valueAlloc(temp, .{ .jsonrpc = "2.0", .id = id, .method = method, .params = params }, .{ .emit_null_optional_fields = false });
    const response = try transport.postFn(transport.context, temp, request);
    const document = try std.json.parseFromSliceLeaky(std.json.Value, temp, response, .{});
    if (document != .object) return error.InvalidRpcResponse;
    const object = document.object;
    const version = object.get("jsonrpc") orelse return error.InvalidRpcResponse;
    if (version != .string or !std.mem.eql(u8, version.string, "2.0")) return error.InvalidRpcResponse;
    const response_id = object.get("id") orelse return error.InvalidRpcResponse;
    if (response_id != .integer or response_id.integer != id) return error.RpcResponseIdMismatch;
    const result = object.get("result");
    const failure = object.get("error");
    if ((result == null) == (failure == null)) return error.InvalidRpcResponse;
    const parse: std.json.ParseOptions = .{ .ignore_unknown_fields = true };
    const outcome: @FieldType(Reply(T), "outcome") = if (result) |value|
        .{ .result = try std.json.parseFromValueLeaky(T, temp, value, parse) }
    else
        .{ .remote_error = try std.json.parseFromValueLeaky(RemoteError, temp, failure.?, parse) };
    return .{ .arena = arena, .outcome = outcome };
}

pub const Http = struct {
    client: std.http.Client,
    url: []const u8,
    request_timeout: std.Io.Duration = .fromSeconds(15),
    response_limit: usize = 16 * 1024 * 1024 + 4096,

    pub fn init(io: std.Io, allocator: Allocator, url: []const u8) !Http {
        const uri = try std.Uri.parse(url);
        if (!std.ascii.eqlIgnoreCase(uri.scheme, "http") and !std.ascii.eqlIgnoreCase(uri.scheme, "https"))
            return error.UnsupportedScheme;
        if (uri.host == null or uri.user != null or uri.password != null or uri.fragment != null)
            return error.InvalidRpcUrl;
        return .{ .client = .{ .allocator = allocator, .io = io }, .url = url };
    }

    pub fn deinit(self: *Http) void {
        self.client.deinit();
        self.* = undefined;
    }

    pub fn transport(self: *Http) Transport {
        return .{ .context = self, .postFn = post };
    }

    fn post(context: *anyopaque, allocator: Allocator, body: []const u8) ![]const u8 {
        const self: *Http = @ptrCast(@alignCast(context));
        const io = self.client.io;
        const Outcome = union(enum) { response: anyerror![]u8, timer: std.Io.Cancelable!void };
        var queue: [2]Outcome = undefined;
        var selection = std.Io.Select(Outcome).init(io, &queue);
        defer while (selection.cancel()) |left| switch (left) {
            .response => |r| if (r) |bytes| allocator.free(bytes) else |_| {},
            .timer => {},
        };
        try selection.concurrent(.timer, std.Io.sleep, .{ io, self.request_timeout, .awake });
        try selection.concurrent(.response, fetch, .{ self, allocator, body });

        switch (try selection.await()) {
            .timer => |finished| {
                try finished;
                return error.RpcTimeout;
            },
            .response => |result| return result,
        }
    }

    fn fetch(self: *Http, allocator: Allocator, payload: []const u8) ![]u8 {
        var req = try self.client.request(.POST, try std.Uri.parse(self.url), .{
            .keep_alive = false,
            .redirect_behavior = .unhandled,
            .headers = .{ .accept_encoding = .omit },
            .extra_headers = &.{.{ .name = "content-type", .value = "application/json" }},
        });
        defer req.deinit();
        req.transfer_encoding = .{ .content_length = payload.len };
        var body = try req.sendBodyUnflushed(&.{});
        try body.writer.writeAll(payload);
        try body.end();
        try req.connection.?.flush();
        var response = try req.receiveHead(&.{});
        if (response.head.status.class() != .success) return error.HttpStatus;
        if (response.head.content_encoding != .identity) return error.UnsupportedContentEncoding;
        var transfer: [4096]u8 = undefined;
        return response.reader(&transfer).allocRemaining(allocator, .limited(self.response_limit));
    }
};

test "RPC preserves remote errors and requires a matching id and a single outcome" {
    const Static = struct {
        response: []const u8,

        fn post(context: *anyopaque, allocator: Allocator, _: []const u8) ![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context));
            return allocator.dupe(u8, self.response);
        }
    };
    var endpoint: Static = .{ .response = "{\"id\":1,\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"invalid params\"}}" };
    const transport: Transport = .{ .context = &endpoint, .postFn = Static.post };
    var reply = try call(u64, transport, std.testing.allocator, "head", .{});
    defer reply.deinit();
    try std.testing.expectEqual(@as(i64, -32602), reply.outcome.remote_error.code);
    try std.testing.expectEqualStrings("invalid params", reply.outcome.remote_error.message);
    endpoint.response = "{\"id\":2,\"jsonrpc\":\"2.0\",\"result\":0}";
    try std.testing.expectError(error.RpcResponseIdMismatch, call(u64, transport, std.testing.allocator, "head", .{}));
    endpoint.response = "{\"id\":1,\"jsonrpc\":\"2.0\",\"result\":null,\"error\":null}";
    try std.testing.expectError(error.InvalidRpcResponse, call(?u64, transport, std.testing.allocator, "head", .{}));
    endpoint.response = "{\"id\":1,\"jsonrpc\":\"2.0\",\"result\":null}";
    var empty = try call(?u64, transport, std.testing.allocator, "head", .{});
    defer empty.deinit();
    try std.testing.expect(empty.outcome.result == null);

    // Force the typed parser to allocate a new arena block after the envelope is parsed.
    const LargeResult = struct {
        values: []const u8,

        pub fn jsonParseFromValue(allocator: Allocator, source: std.json.Value, _: std.json.ParseOptions) !@This() {
            if (source != .integer or source.integer != 1) return error.UnexpectedToken;
            const values = try allocator.alloc(u8, 128 * 1024);
            @memset(values, 1);
            return .{ .values = values };
        }
    };
    endpoint.response = "{\"id\":1,\"jsonrpc\":\"2.0\",\"result\":1}";
    var large = try call(LargeResult, transport, std.testing.allocator, "head", .{});
    defer large.deinit();
    try std.testing.expectEqual(@as(usize, 128 * 1024), large.outcome.result.values.len);
    try std.testing.expectEqual(@as(u8, 1), large.outcome.result.values[0]);
}

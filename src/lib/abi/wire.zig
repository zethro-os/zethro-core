//! The socket protocol of the daemon and per-cell sockets (10-interfaces sec. 1). Every
//! message is a frame: a 4-byte little-endian length then that many bytes of one JSON object,
//! at most 1 MiB (SP-01). Each object carries `v`/`id`/`op` and is parsed with `std.json`,
//! unknown and duplicate fields rejected (SP-02, TB-02); nothing is used before it validates.
//!
//! It keeps no global state and does no I/O. Like the profile validator it parses external
//! input, so it takes an allocator from its caller; the transport (the descriptor and the
//! framing read/write loop) is `lib` for the client and the daemon for the server. The
//! request envelope and the response encoders are here, shared by both sockets.

const std = @import("std");

/// The protocol version (SP-08): it starts at 1 and changes only with a revision of chapter
/// 10 that lists the change.
pub const version: u32 = 2; // 2: the `run` end frame carries `cause` (10-interfaces SP-11)

/// A frame body is at most 1 MiB (SP-01); the 4-byte length prefix is not counted in this.
pub const max_frame: u32 = 1 << 20;

/// The error codes of 10-interfaces sec. 5. A code never changes meaning (EE-01); its name on
/// the wire is the tag name.
pub const Code = enum {
    bad_message,
    version,
    unknown_op,
    not_found,
    denied,
    widen,
    revoked,
    budget,
    state,
    invalid_profile,
    conflict,
    unavailable,

    pub fn text(c: Code) []const u8 {
        return @tagName(c);
    }
};

/// A parse that fails is a bad message, or ran the caller's allocator out. The caller maps
/// `BadMessage` to the `bad_message` code (SP-02).
pub const Error = error{ BadMessage, OutOfMemory };

/// Reads the 4-byte little-endian frame length (SP-01).
pub fn frameLen(prefix: [4]u8) u32 {
    return std.mem.readInt(u32, &prefix, .little);
}

/// Writes the 4-byte little-endian frame length (SP-01).
pub fn putFrameLen(out: *[4]u8, n: u32) void {
    std.mem.writeInt(u32, out, n, .little);
}

/// SP-04 server side: a daemon of `server` version accepts a client whose version is `server`
/// or `server - 1` and answers with `server`; any other client version is refused with null (the
/// `version` code). Version 0 does not exist (SP-08), so neither side is ever 0. A daemon of
/// `server` therefore serves clients of `server` and of `server - 1`, which is why a client of N
/// can reach a daemon of N or of N + 1.
pub fn negotiateAt(server: u32, client: u32) ?u32 {
    if (server >= 1 and client >= 1 and (client == server or client == server - 1)) return server;
    return null;
}

/// This daemon's negotiation: `negotiateAt` fixed at this build's `version` (the server side of
/// the live sockets). The parameterised form exists so the version matrix is testable.
pub fn negotiate(client: u32) ?u32 {
    return negotiateAt(version, client);
}

/// SP-04 client side: a client of `client` version accepts a daemon that answered `served` when
/// the daemon is the client's version or one above it -- the daemon answers with its own version
/// M where the client's N is M or M - 1, so a served value of N or N + 1 is expected and anything
/// else is a protocol error. A daemon older than the client refuses at the server, so the client
/// never sees a served value below its own.
pub fn accepts(client: u32, served: u32) bool {
    return served == client or served == client + 1;
}

/// SP-12: a request after the `hello` carries the hello's version; the refusal's detail.
pub const version_mismatch = "request version differs from the hello";

/// The common head of every request (SP-03); the op's own arguments are further fields of the
/// same object. `head` peeks `op` and `id` so the caller dispatches before the typed parse.
pub const Head = struct {
    v: u32,
    id: u64,
    op: []const u8,
};

/// The `hello` request on either socket (SP-04): the common envelope and the client version.
pub const Hello = struct {
    v: u32,
    id: u64,
    op: []const u8,
    version: u32,
};

/// The `secret` request on the per-cell socket (03-capabilities SE-02 `fd`): the envelope and the
/// handle of the `secret` capability whose value the daemon delivers as a sealed descriptor.
pub const Secret = struct {
    v: u32,
    id: u64,
    op: []const u8,
    handle: u32,
};

/// Peeks the envelope of a request frame (`v`, `id`, `op`), ignoring the op's own arguments;
/// the typed parse of the chosen op then rejects any unknown field (SP-02). The result borrows
/// an arena the caller frees with `.deinit()`.
pub fn head(gpa: std.mem.Allocator, bytes: []const u8) Error!std.json.Parsed(Head) {
    return parseInto(Head, gpa, bytes, true);
}

/// The authoritative typed parse of a request into `T` (which carries `v`, `id`, `op` and the
/// op's arguments): an unknown or duplicate field is a bad message (SP-02). The result borrows
/// an arena the caller frees with `.deinit()`.
pub fn request(
    comptime T: type,
    gpa: std.mem.Allocator,
    bytes: []const u8,
) Error!std.json.Parsed(T) {
    return parseInto(T, gpa, bytes, false);
}

fn parseInto(
    comptime T: type,
    gpa: std.mem.Allocator,
    bytes: []const u8,
    ignore_unknown: bool,
) Error!std.json.Parsed(T) {
    if (bytes.len > max_frame) return error.BadMessage;
    const opts: std.json.ParseOptions = .{ .ignore_unknown_fields = ignore_unknown };
    return std.json.parseFromSlice(T, gpa, bytes, opts) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.BadMessage,
    };
}

/// Encodes a success response `{"id":id,"ok":result}` (SP-03); `result` is any value the JSON
/// encoder accepts. The caller owns the returned bytes.
pub fn encodeOk(gpa: std.mem.Allocator, id: u64, result: anytype) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(gpa, .{ .id = id, .ok = result }, .{});
}

/// Encodes an error response `{"id":id,"err":{"code":code,"detail":detail}}` (SP-03). The
/// detail is ASCII, at most 160 bytes, and names no secret (EE-01); the caller ensures that.
pub fn encodeErr(gpa: std.mem.Allocator, id: u64, code: Code, detail: []const u8) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(gpa, .{
        .id = id,
        .err = .{ .code = code.text(), .detail = detail },
    }, .{});
}

/// Encodes a stream's final frame `{"id":id,"end":result}` (SP-06): a request answered by a
/// sequence of frames ends with one `end` frame. `run` uses it to carry how the cell ended.
pub fn encodeEnd(gpa: std.mem.Allocator, id: u64, result: anytype) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(gpa, .{ .id = id, .end = result }, .{});
}

test "the frame length prefix round-trips" {
    var out: [4]u8 = undefined;
    putFrameLen(&out, 0x01020304);
    try std.testing.expectEqual(@as(u32, 0x01020304), frameLen(out));
    try std.testing.expectEqual([4]u8{ 4, 3, 2, 1 }, out); // little-endian
}

test "version negotiation follows SP-04" {
    try std.testing.expectEqual(@as(?u32, 2), negotiate(2));
    try std.testing.expectEqual(@as(?u32, 2), negotiate(1)); // a client of version 1 is still served (SP-11)
    try std.testing.expectEqual(@as(?u32, null), negotiate(0)); // version 0 does not exist
    try std.testing.expectEqual(@as(?u32, null), negotiate(3)); // a newer client is refused
}

test "a client of version N reaches a daemon of N and of N + 1 but no other (SP-04)" {
    const N: u32 = version; // whatever this build is
    // A daemon of N answers N; a daemon of N + 1 answers N + 1; both are accepted by the client.
    try std.testing.expectEqual(@as(?u32, N), negotiateAt(N, N));
    try std.testing.expectEqual(@as(?u32, N + 1), negotiateAt(N + 1, N));
    try std.testing.expect(accepts(N, N));
    try std.testing.expect(accepts(N, N + 1));
    // A daemon of N + 2 is too new: it does not serve a client of N, so the client is refused.
    try std.testing.expectEqual(@as(?u32, null), negotiateAt(N + 2, N));
    // A client newer than the daemon is refused at the daemon (a daemon of N, a client of N + 1).
    try std.testing.expectEqual(@as(?u32, null), negotiateAt(N, N + 1));
    // The client never accepts a version below its own or two above it.
    try std.testing.expect(!accepts(N, N + 2));
    if (N >= 2) try std.testing.expect(!accepts(N, N - 1));
    // Version 0 never exists on either side (SP-08).
    try std.testing.expectEqual(@as(?u32, null), negotiateAt(1, 0));
    try std.testing.expectEqual(@as(?u32, null), negotiateAt(0, 0));
}

test "hello frames negotiate end to end, a client of N against a daemon of N and N + 1 (SP-04)" {
    const gpa = std.testing.allocator;
    const N: u32 = version;
    const Outcome = enum { accepted, refused };
    const exchange = struct {
        // One full hello exchange in real frames: the client of `client` encodes a hello, a
        // daemon of `server` parses and answers, and the client reads the answer and decides.
        fn run(a: std.mem.Allocator, server: u32, client: u32) !Outcome {
            const req_bytes = try std.json.Stringify.valueAlloc(a, .{
                .v = client,
                .id = @as(u64, 1),
                .op = "hello",
                .version = client,
            }, .{});
            defer a.free(req_bytes);
            const hi = try request(Hello, a, req_bytes);
            defer hi.deinit();
            const resp_bytes = if (negotiateAt(server, hi.value.version)) |served|
                try encodeOk(a, hi.value.id, .{ .version = served })
            else
                try encodeErr(a, hi.value.id, .version, "unsupported protocol version");
            defer a.free(resp_bytes);
            const Resp = struct {
                id: u64 = 0,
                ok: ?struct { version: u32 } = null,
                err: ?struct { code: []const u8, detail: []const u8 } = null,
            };
            const p = try std.json.parseFromSlice(Resp, a, resp_bytes, .{});
            defer p.deinit();
            const ok = p.value.ok orelse return .refused;
            return if (accepts(client, ok.version)) .accepted else .refused;
        }
    }.run;
    try std.testing.expectEqual(Outcome.accepted, try exchange(gpa, N, N)); // daemon of N
    try std.testing.expectEqual(Outcome.accepted, try exchange(gpa, N + 1, N)); // daemon of N + 1
    try std.testing.expectEqual(Outcome.refused, try exchange(gpa, N + 2, N)); // daemon too new
    try std.testing.expectEqual(Outcome.refused, try exchange(gpa, N, N + 1)); // client too new
}

test "the envelope peek reads op and id past the op's own arguments" {
    const gpa = std.testing.allocator;
    const p = try head(gpa, "{\"v\":1,\"id\":9,\"op\":\"exec\",\"handle\":3}");
    defer p.deinit();
    try std.testing.expectEqualStrings("exec", p.value.op);
    try std.testing.expectEqual(@as(u64, 9), p.value.id);
}

test "a typed request rejects an unknown or duplicate field (SP-02)" {
    const gpa = std.testing.allocator;
    const ok = try request(Hello, gpa, "{\"v\":1,\"id\":1,\"op\":\"hello\",\"version\":1}");
    defer ok.deinit();
    try std.testing.expectEqual(@as(u32, 1), ok.value.version);

    try std.testing.expectError(error.BadMessage, request(
        Hello,
        gpa,
        "{\"v\":1,\"id\":1,\"op\":\"hello\",\"version\":1,\"x\":2}",
    ));
    try std.testing.expectError(error.BadMessage, request(
        Hello,
        gpa,
        "{\"v\":1,\"id\":1,\"op\":\"hello\",\"version\":1,\"v\":2}",
    ));
    try std.testing.expectError(error.BadMessage, request(Hello, gpa, "not json"));
}

test "the response encoders carry the id and the shape of SP-03" {
    const gpa = std.testing.allocator;
    const ok = try encodeOk(gpa, 5, .{ .version = 1, .cell = @as(u64, 7) });
    defer gpa.free(ok);
    try std.testing.expectEqualStrings("{\"id\":5,\"ok\":{\"version\":1,\"cell\":7}}", ok);

    const er = try encodeErr(gpa, 6, .denied, "not an ancestor");
    defer gpa.free(er);
    try std.testing.expectEqualStrings(
        "{\"id\":6,\"err\":{\"code\":\"denied\",\"detail\":\"not an ancestor\"}}",
        er,
    );
}

//! The relay's configuration, written once by the daemon to the relay over a pipe (06-network
//! sec. 5). The relay is the daemon's own executable but holds no capability and shares no memory
//! with it, so the data it needs to attribute a denied packet to a capability (ND-01) -- each
//! capability's handle, its address prefixes and its ports -- is serialized here. Little-endian,
//! like the rest of the wire. The relay reads the whole blob at startup; the daemon bounds it.
//!
//! Only prefix hosts carry here; a name host has no static address until the resolver resolves it
//! (C06.2 slice 4), and the relay parses each prefix with `net_host.parsePrefix`.

const std = @import("std");

pub const Error = error{ TooLong, Malformed };

pub const max_caps = 64;

/// The protocol the relay enforces for a capability (06-network sec. 2): plain TCP, `tls` (match
/// the ClientHello SNI to a name, then splice without terminating), or `http-tls` (terminate, not
/// yet built -- the relay refuses it for now).
pub const Mode = enum(u8) { tcp = 0, tls = 1, http_tls = 2 };

/// A `proxy` secret attached to an `http-tls` capability (06-network NY-06): the relay adds `header`
/// with `value` to every request whose `Host` matches `host`. The value travels only daemon->relay
/// over the config pipe (NC-04) and is held in the relay's memory; it is never logged (NY-07).
pub const Secret = struct {
    host: []const u8,
    header: []const u8,
    value: []const u8,
};

/// One capability as the relay needs it: its ledger handle, its host strings (prefixes and names;
/// the relay keeps only the prefixes it can parse), its ports, its protocol mode, and an optional
/// proxy secret to inject on the `http-tls` path.
pub const Cap = struct {
    handle: u32,
    hosts: []const []const u8,
    ports: []const u16,
    mode: Mode = .tcp,
    secret: ?Secret = null,
};

/// Encodes `caps` into `buf`: a u16 count, then per cap the handle (u32), the host list (u16 count,
/// each a u16-length-prefixed string) and the port list (u16 count, each a u16).
pub fn encode(buf: []u8, caps: []const Cap) Error![]u8 {
    if (caps.len > max_caps) return error.TooLong;
    var w = Writer{ .buf = buf, .off = 0 };
    try w.put16(@intCast(caps.len));
    for (caps) |c| {
        try w.put32(c.handle);
        try w.put8(@backingInt(c.mode));
        try w.put16(@intCast(c.hosts.len));
        for (c.hosts) |h| try w.lenPrefixed(h);
        try w.put16(@intCast(c.ports.len));
        for (c.ports) |p| try w.put16(p);
        if (c.secret) |s| {
            try w.put8(1);
            try w.lenPrefixed(s.host);
            try w.lenPrefixed(s.header);
            try w.lenPrefixed(s.value);
        } else try w.put8(0);
    }
    return buf[0..w.off];
}

/// Decodes the blob into `out` (at most `max_caps` entries), the host/port lists allocated in
/// `gpa`; returns the slice of caps. The host strings borrow `blob`.
pub fn decode(gpa: std.mem.Allocator, blob: []const u8, out: *[max_caps]Cap) Error![]Cap {
    var r = Reader{ .b = blob, .i = 0 };
    const count = try r.get16();
    if (count > max_caps) return error.Malformed;
    for (0..count) |ci| {
        const handle = try r.get32();
        const mode = std.enums.fromInt(Mode, try r.get8()) orelse return error.Malformed;
        const hosts = try r.strList(gpa);
        const ports = try r.portList(gpa);
        const has_secret = try r.get8();
        var secret: ?Secret = null;
        if (has_secret == 1) {
            const host = try r.str();
            const header = try r.str();
            const value = try r.str();
            secret = .{ .host = host, .header = header, .value = value };
        } else if (has_secret != 0) return error.Malformed;
        out[ci] = .{ .handle = handle, .hosts = hosts, .ports = ports, .mode = mode, .secret = secret };
    }
    return out[0..count];
}

const Writer = struct {
    buf: []u8,
    off: usize,
    fn put8(w: *Writer, v: u8) Error!void {
        if (w.off + 1 > w.buf.len) return error.TooLong;
        w.buf[w.off] = v;
        w.off += 1;
    }
    fn put16(w: *Writer, v: u16) Error!void {
        if (w.off + 2 > w.buf.len) return error.TooLong;
        std.mem.writeInt(u16, w.buf[w.off..][0..2], v, .little);
        w.off += 2;
    }
    fn put32(w: *Writer, v: u32) Error!void {
        if (w.off + 4 > w.buf.len) return error.TooLong;
        std.mem.writeInt(u32, w.buf[w.off..][0..4], v, .little);
        w.off += 4;
    }
    fn lenPrefixed(w: *Writer, s: []const u8) Error!void {
        if (s.len > std.math.maxInt(u16)) return error.TooLong;
        try w.put16(@intCast(s.len));
        if (w.off + s.len > w.buf.len) return error.TooLong;
        @memcpy(w.buf[w.off .. w.off + s.len], s);
        w.off += s.len;
    }
};

const Reader = struct {
    b: []const u8,
    i: usize,
    fn get8(r: *Reader) Error!u8 {
        if (r.i + 1 > r.b.len) return error.Malformed;
        defer r.i += 1;
        return r.b[r.i];
    }
    fn get16(r: *Reader) Error!u16 {
        if (r.i + 2 > r.b.len) return error.Malformed;
        defer r.i += 2;
        return std.mem.readInt(u16, r.b[r.i..][0..2], .little);
    }
    fn get32(r: *Reader) Error!u32 {
        if (r.i + 4 > r.b.len) return error.Malformed;
        defer r.i += 4;
        return std.mem.readInt(u32, r.b[r.i..][0..4], .little);
    }
    fn str(r: *Reader) Error![]const u8 {
        const len = try r.get16();
        if (r.i + len > r.b.len) return error.Malformed;
        defer r.i += len;
        return r.b[r.i .. r.i + len];
    }
    fn strList(r: *Reader, gpa: std.mem.Allocator) Error![]const []const u8 {
        const n = try r.get16();
        const out = gpa.alloc([]const u8, n) catch return error.Malformed;
        for (out) |*s| {
            const len = try r.get16();
            if (r.i + len > r.b.len) return error.Malformed;
            s.* = r.b[r.i .. r.i + len];
            r.i += len;
        }
        return out;
    }
    fn portList(r: *Reader, gpa: std.mem.Allocator) Error![]const u16 {
        const n = try r.get16();
        const out = gpa.alloc(u16, n) catch return error.Malformed;
        for (out) |*p| p.* = try r.get16();
        return out;
    }
};

test "relay config round-trips caps with hosts and ports" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var buf: [512]u8 = undefined;
    const caps = [_]Cap{
        .{ .handle = 2, .hosts = &.{ "192.0.2.0/24", "api.example.com" }, .ports = &.{ 443, 9999 }, .mode = .http_tls, .secret = .{ .host = "api.example.com", .header = "Authorization", .value = "Bearer tok" } },
        .{ .handle = 5, .hosts = &.{"2001:db8::/32"}, .ports = &.{80} },
    };
    const blob = try encode(&buf, &caps);
    var out: [max_caps]Cap = undefined;
    const got = try decode(arena.allocator(), blob, &out);
    try std.testing.expectEqual(@as(usize, 2), got.len);
    try std.testing.expectEqual(@as(u32, 2), got[0].handle);
    try std.testing.expectEqual(Mode.http_tls, got[0].mode);
    try std.testing.expectEqualStrings("192.0.2.0/24", got[0].hosts[0]);
    try std.testing.expectEqual(@as(u16, 9999), got[0].ports[1]);
    try std.testing.expectEqualStrings("Authorization", got[0].secret.?.header);
    try std.testing.expectEqualStrings("Bearer tok", got[0].secret.?.value);
    try std.testing.expectEqualStrings("api.example.com", got[0].secret.?.host);
    try std.testing.expectEqual(@as(u32, 5), got[1].handle);
    try std.testing.expectEqual(Mode.tcp, got[1].mode);
    try std.testing.expect(got[1].secret == null);
    try std.testing.expectEqualStrings("2001:db8::/32", got[1].hosts[0]);
}

test "a truncated blob is refused, not read past its end" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var buf: [512]u8 = undefined;
    const caps = [_]Cap{.{ .handle = 1, .hosts = &.{"127.0.0.0/8"}, .ports = &.{22} }};
    const blob = try encode(&buf, &caps);
    var out: [max_caps]Cap = undefined;
    try std.testing.expectError(error.Malformed, decode(arena.allocator(), blob[0 .. blob.len - 1], &out));
}

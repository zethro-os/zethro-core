//! The relay's report channel and the detail of its ledger entries (06-network sec. 5, 7). The
//! capless relay owns neither the ledger nor the privilege to write it (SC-06), so it reports each
//! event -- a connection opened or closed, a denial, a resolution -- to the daemon over a pipe, and
//! the daemon turns the report into a ledger entry on the cell's stream. A report is one framed
//! message: the kind, the outcome, the capability handle, and a kind-specific detail that becomes
//! the entry's `detail` verbatim. Little-endian, like the rest of the wire; every frame is well
//! under `PIPE_BUF`, so a copier's write is atomic and concurrent copiers never interleave.

const std = @import("std");
const ledger = @import("ledger_wire.zig");

pub const Kind = ledger.Kind;
pub const Outcome = ledger.Outcome;

pub const Error = error{TooLong};

/// The protocol a connection was relayed as (sec. 2), carried in a `net.connect` detail.
pub const Proto = struct {
    pub const tcp: u8 = 0;
    pub const tls: u8 = 1;
    pub const http_tls: u8 = 2;
};

pub const frame_header = 9; // kind(2) + outcome(1) + handle(4) + detail_len(2)

/// One decoded report: the raw kind and outcome (validated by the caller against the net set), the
/// capability handle, and the detail bytes (borrowing the reader's buffer).
pub const Frame = struct {
    kind_raw: u16,
    outcome_raw: u8,
    handle: u32,
    detail: []const u8,
};

/// Whether `k` is one of the four relay event kinds (the daemon drops any other, defending the
/// ledger against a malformed report).
pub fn isNetKind(k: u16) bool {
    return k == @backingInt(Kind.net_resolve) or k == @backingInt(Kind.net_connect) or
        k == @backingInt(Kind.net_deny) or k == @backingInt(Kind.net_close);
}

/// A control frame the relay sends the daemon to ask it to add resolved addresses to a
/// capability's nft set (06-network NR-02); not a ledger kind, so the monitor acts on it rather
/// than ledgering it. The frame's `handle` is the capability index.
pub const kind_set_add: u16 = 0xf5a0;

/// A copier's report of the bytes it moved (06-network NY-10), detail as `encodeClose`: charged
/// by the daemon, never a ledger entry. Outcome 1 says the relay's bound was reached.
pub const kind_bytes: u16 = 0xf5a1;

/// The relay's frame saying it holds its listening sockets and its configuration (06-network
/// NY-12): its first frame, read by the daemon before the cell may go on; never a ledger entry.
pub const kind_ready: u16 = 0xf5a2;

/// The bytes of a net cell's wait on its return channel (NY-12): the cell's process 1 writes
/// `gate_wait` before step 8 and goes on only on the daemon's `gate_go`.
pub const gate_wait: u8 = 'w';
pub const gate_go: u8 = 'g';

/// Frames a report into `buf`, returning the bytes written.
pub fn encodeFrame(buf: []u8, kind: Kind, outcome: Outcome, handle: u32, detail: []const u8) Error![]u8 {
    return encodeFrameRaw(buf, @backingInt(kind), @backingInt(outcome), handle, detail);
}

/// As `encodeFrame`, but with a raw kind value -- for the `kind_set_add` control frame, which is
/// not one of the ledger kinds.
pub fn encodeFrameRaw(buf: []u8, kind_raw: u16, outcome_raw: u8, handle: u32, detail: []const u8) Error![]u8 {
    if (detail.len > std.math.maxInt(u16) or buf.len < frame_header + detail.len) return error.TooLong;
    std.mem.writeInt(u16, buf[0..2], kind_raw, .little);
    buf[2] = outcome_raw;
    std.mem.writeInt(u32, buf[3..7], handle, .little);
    std.mem.writeInt(u16, buf[7..9], @intCast(detail.len), .little);
    @memcpy(buf[frame_header .. frame_header + detail.len], detail);
    return buf[0 .. frame_header + detail.len];
}

/// One decoded frame and the bytes it consumed, or null if `buf` does not yet hold a whole frame
/// (the reader waits for more). The structure is parsed from the explicit length even when the
/// kind is not a net kind, so a frame the caller drops does not desynchronise the stream.
pub const Decoded = struct { frame: Frame, consumed: usize };

pub fn decodeFrame(buf: []const u8) ?Decoded {
    if (buf.len < frame_header) return null;
    const dlen = std.mem.readInt(u16, buf[7..9], .little);
    const total = frame_header + @as(usize, dlen);
    if (buf.len < total) return null;
    return .{ .frame = .{
        .kind_raw = std.mem.readInt(u16, buf[0..2], .little),
        .outcome_raw = buf[2],
        .handle = std.mem.readInt(u32, buf[3..7], .little),
        .detail = buf[frame_header..total],
    }, .consumed = total };
}

// --- kind-specific detail -----------------------------------------------------------------

/// `net.connect` / `net.deny` detail (NY-04, ND-01): the destination address (4 or 16 bytes), the
/// port, the protocol code, and the name the cell used (empty for an IP-literal capability).
pub fn encodeEndpoint(buf: []u8, addr: []const u8, port: u16, proto: u8, name: []const u8) Error![]u8 {
    if (addr.len != 4 and addr.len != 16) return error.TooLong;
    if (name.len > std.math.maxInt(u16)) return error.TooLong;
    const total = 1 + addr.len + 2 + 1 + 2 + name.len;
    if (buf.len < total) return error.TooLong;
    buf[0] = @intCast(addr.len);
    @memcpy(buf[1 .. 1 + addr.len], addr);
    var off = 1 + addr.len;
    std.mem.writeInt(u16, buf[off..][0..2], port, .little);
    buf[off + 2] = proto;
    std.mem.writeInt(u16, buf[off + 3 ..][0..2], @intCast(name.len), .little);
    off += 5;
    @memcpy(buf[off .. off + name.len], name);
    return buf[0 .. off + name.len];
}

pub const Endpoint = struct { addr: []const u8, port: u16, proto: u8, name: []const u8 };

pub fn decodeEndpoint(d: []const u8) ?Endpoint {
    if (d.len < 1) return null;
    const alen = d[0];
    if ((alen != 4 and alen != 16) or d.len < 1 + alen + 5) return null;
    var off: usize = 1 + alen;
    const port = std.mem.readInt(u16, d[off..][0..2], .little);
    const proto = d[off + 2];
    const nlen = std.mem.readInt(u16, d[off + 3 ..][0..2], .little);
    off += 5;
    if (d.len < off + nlen) return null;
    return .{ .addr = d[1 .. 1 + alen], .port = port, .proto = proto, .name = d[off .. off + nlen] };
}

/// `net.resolve` detail (NR-04): the query type and the name asked. Whether it was answered or
/// refused is the frame's outcome (`allowed` = answered, `refused` = REFUSED/no-data).
pub fn encodeResolve(buf: []u8, qtype: u16, name: []const u8) Error![]u8 {
    if (name.len > std.math.maxInt(u16) or buf.len < 4 + name.len) return error.TooLong;
    std.mem.writeInt(u16, buf[0..2], qtype, .little);
    std.mem.writeInt(u16, buf[2..4], @intCast(name.len), .little);
    @memcpy(buf[4 .. 4 + name.len], name);
    return buf[0 .. 4 + name.len];
}

pub const Resolve = struct { qtype: u16, name: []const u8 };

pub fn decodeResolve(d: []const u8) ?Resolve {
    if (d.len < 4) return null;
    const qtype = std.mem.readInt(u16, d[0..2], .little);
    const nlen = std.mem.readInt(u16, d[2..4], .little);
    if (d.len < 4 + nlen) return null;
    return .{ .qtype = qtype, .name = d[4 .. 4 + nlen] };
}

/// The detail of a `kind_set_add` control frame (NR-02): the TTL (seconds) and the resolved
/// addresses as text (dotted IPv4 / colon IPv6, formatted by the relay from the resolved bytes --
/// never cell text). The capability index travels in the frame's `handle`.
pub fn encodeSetAdd(buf: []u8, ttl: u16, addrs: []const []const u8) Error![]u8 {
    if (addrs.len > std.math.maxInt(u8) or buf.len < 3) return error.TooLong;
    std.mem.writeInt(u16, buf[0..2], ttl, .little);
    buf[2] = @intCast(addrs.len);
    var off: usize = 3;
    for (addrs) |a| {
        if (a.len > std.math.maxInt(u16) or off + 2 + a.len > buf.len) return error.TooLong;
        std.mem.writeInt(u16, buf[off..][0..2], @intCast(a.len), .little);
        @memcpy(buf[off + 2 .. off + 2 + a.len], a);
        off += 2 + a.len;
    }
    return buf[0..off];
}

pub const SetAdd = struct { ttl: u16, addrs: []const []const u8 };

/// Decodes a set-add detail, filling `out` with the address texts (borrowing `d`) and returning
/// the TTL and the slice of them. Null if malformed or more than `out.len` addresses.
pub fn decodeSetAdd(d: []const u8, out: [][]const u8) ?SetAdd {
    if (d.len < 3) return null;
    const ttl = std.mem.readInt(u16, d[0..2], .little);
    const count = d[2];
    if (count > out.len) return null;
    var off: usize = 3;
    for (0..count) |i| {
        if (off + 2 > d.len) return null;
        const alen = std.mem.readInt(u16, d[off..][0..2], .little);
        if (off + 2 + alen > d.len) return null;
        out[i] = d[off + 2 .. off + 2 + alen];
        off += 2 + alen;
    }
    return .{ .ttl = ttl, .addrs = out[0..count] };
}

/// `net.close` detail (NY-04): the bytes copied in each direction.
pub fn encodeClose(buf: []u8, bytes_in: u64, bytes_out: u64) Error![]u8 {
    if (buf.len < 16) return error.TooLong;
    std.mem.writeInt(u64, buf[0..8], bytes_in, .little);
    std.mem.writeInt(u64, buf[8..16], bytes_out, .little);
    return buf[0..16];
}

pub const Bytes = struct { in: u64, out: u64 };

pub fn decodeClose(d: []const u8) ?Bytes {
    if (d.len < 16) return null;
    return .{ .in = std.mem.readInt(u64, d[0..8], .little), .out = std.mem.readInt(u64, d[8..16], .little) };
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "a connect frame round-trips through encode and decode" {
    var dbuf: [64]u8 = undefined;
    const detail = try encodeEndpoint(&dbuf, &[_]u8{ 192, 0, 2, 9 }, 443, Proto.tls, "api.example.com");
    var fbuf: [128]u8 = undefined;
    const frame = try encodeFrame(&fbuf, .net_connect, .allowed, 7, detail);
    const dec = decodeFrame(frame) orelse return error.TestUnexpectedResult;
    try t.expectEqual(frame.len, dec.consumed);
    try t.expect(isNetKind(dec.frame.kind_raw));
    try t.expectEqual(@as(u32, 7), dec.frame.handle);
    const ep = decodeEndpoint(dec.frame.detail) orelse return error.TestUnexpectedResult;
    try t.expectEqualSlices(u8, &[_]u8{ 192, 0, 2, 9 }, ep.addr);
    try t.expectEqual(@as(u16, 443), ep.port);
    try t.expectEqual(Proto.tls, ep.proto);
    try t.expectEqualStrings("api.example.com", ep.name);
}

test "a resolve detail round-trips its name and type" {
    var dbuf: [64]u8 = undefined;
    const detail = try encodeResolve(&dbuf, Type_a, "registry.npmjs.org");
    const rv = decodeResolve(detail) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u16, Type_a), rv.qtype);
    try t.expectEqualStrings("registry.npmjs.org", rv.name);
    try t.expect(decodeResolve(detail[0..2]) == null); // truncated
}

const Type_a: u16 = 1;

test "a set-add frame round-trips its index, ttl and addresses" {
    var dbuf: [64]u8 = undefined;
    const detail = try encodeSetAdd(&dbuf, 300, &.{ "203.0.113.7", "2001:db8::1" });
    var fbuf: [128]u8 = undefined;
    const frame = try encodeFrameRaw(&fbuf, kind_set_add, 0, 2, detail);
    const dec = decodeFrame(frame) orelse return error.TestUnexpectedResult;
    try t.expectEqual(kind_set_add, dec.frame.kind_raw);
    try t.expect(!isNetKind(dec.frame.kind_raw)); // the monitor acts on it, does not ledger it
    try t.expectEqual(@as(u32, 2), dec.frame.handle); // the capability index
    var out: [8][]const u8 = undefined;
    const sa = decodeSetAdd(dec.frame.detail, &out) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u16, 300), sa.ttl);
    try t.expectEqual(@as(usize, 2), sa.addrs.len);
    try t.expectEqualStrings("203.0.113.7", sa.addrs[0]);
    try t.expectEqualStrings("2001:db8::1", sa.addrs[1]);
}

test "a close frame round-trips its byte counts" {
    var dbuf: [16]u8 = undefined;
    const detail = try encodeClose(&dbuf, 1024, 2048);
    var fbuf: [64]u8 = undefined;
    const frame = try encodeFrame(&fbuf, .net_close, .allowed, 3, detail);
    const dec = decodeFrame(frame).?;
    const b = decodeClose(dec.frame.detail).?;
    try t.expectEqual(@as(u64, 1024), b.in);
    try t.expectEqual(@as(u64, 2048), b.out);
}

test "decodeFrame returns null on an incomplete buffer and consumes exactly one frame" {
    var dbuf: [16]u8 = undefined;
    const detail = try encodeClose(&dbuf, 1, 2);
    var fbuf: [128]u8 = undefined;
    const one = try encodeFrame(&fbuf, .net_close, .allowed, 1, detail);
    try t.expect(decodeFrame(one[0 .. one.len - 1]) == null); // a byte short
    // Two frames back to back: the first decodes and reports its length, leaving the second.
    var two: [256]u8 = undefined;
    @memcpy(two[0..one.len], one);
    @memcpy(two[one.len .. 2 * one.len], one);
    const dec = decodeFrame(two[0 .. 2 * one.len]).?;
    try t.expectEqual(one.len, dec.consumed);
}

test "a non-net kind is parsed structurally so the stream stays aligned" {
    var fbuf: [32]u8 = undefined;
    const frame = try encodeFrame(&fbuf, .cap_grant, .allowed, 0, "xy");
    const dec = decodeFrame(frame).?;
    try t.expect(!isNetKind(dec.frame.kind_raw)); // the daemon drops it
    try t.expectEqual(frame.len, dec.consumed); // but still advances past it
}

//! Tests of the relay's IPv6 path (06-network NF-02, NY-11, ND-01): the destination of either
//! family and its report, the listener layout, and an IPv6 denial read through its extension
//! headers.

const std = @import("std");
const t = std.testing;
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;
const denylog = @import("denylog.zig");
const relaydst = @import("relaydst.zig");

const doc6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };

/// An IPv6 packet to `2001:db8::7` whose first next header is `next`, followed by `ext` (the
/// extension headers) and a transport header with destination port `dport`.
fn v6pkt(buf: []u8, next: u8, ext: []const u8, dport: u16) []const u8 {
    @memset(buf, 0);
    buf[0] = 0x60;
    buf[6] = next;
    buf[7] = 64;
    @memcpy(buf[24..40], &doc6);
    @memcpy(buf[40 .. 40 + ext.len], ext);
    const off = 40 + ext.len;
    std.mem.writeInt(u16, buf[off + 2 ..][0..2], dport, .big);
    return buf[0 .. off + 20];
}

test "an IPv6 TCP denial with no extension header names its port (ND-01)" {
    var buf: [128]u8 = undefined;
    const d = denylog.parsePacket(v6pkt(&buf, 6, "", 8443)) orelse return error.TestUnexpectedResult;
    try t.expect(d.v6 and d.l4 == 6 and d.port == 8443);
    try t.expectEqualSlices(u8, &doc6, d.addrSlice());
}

test "an IPv6 denial is read through its hop-by-hop and destination options headers (ND-01)" {
    var ext: [24]u8 = @splat(0);
    ext[0] = 60; // hop-by-hop (8 bytes), then destination options
    ext[8] = 6; // destination options (16 bytes: length field 1), then TCP
    ext[9] = 1;
    var buf: [128]u8 = undefined;
    const d = denylog.parsePacket(v6pkt(&buf, 0, &ext, 8443)) orelse return error.TestUnexpectedResult;
    try t.expect(d.v6 and d.l4 == 6 and d.port == 8443);
}

test "a first IPv6 fragment names its port; a later one, or a header past the bytes, gives 0" {
    var frag: [8]u8 = @splat(0);
    frag[0] = 6; // fragment header, then TCP; offset 0 (the first fragment)
    var buf: [128]u8 = undefined;
    const first = denylog.parsePacket(v6pkt(&buf, 44, &frag, 8443)) orelse return error.TestUnexpectedResult;
    try t.expect(first.l4 == 6 and first.port == 8443);
    std.mem.writeInt(u16, frag[2..4], 1 << 3, .big); // offset 1 (8 bytes): no transport header
    const later = denylog.parsePacket(v6pkt(&buf, 44, &frag, 8443)) orelse return error.TestUnexpectedResult;
    try t.expect(later.l4 == 6 and later.port == 0);
    var long: [8]u8 = @splat(0);
    long[0] = 6;
    long[1] = 200; // a hop-by-hop header of 1608 bytes, past what was copied
    const cut = denylog.parsePacket(v6pkt(&buf, 0, &long, 8443)) orelse return error.TestUnexpectedResult;
    try t.expect(cut.v6 and cut.port == 0);
    try t.expectEqualSlices(u8, &doc6, cut.addrSlice());
}

test "the relay's destination reports a 16-byte IPv6 address or a 4-byte IPv4 one (NY-04)" {
    var s6 = std.mem.zeroes(l.sockaddr.in6);
    s6.family = l.AF.INET6;
    s6.port = std.mem.nativeToBig(u16, 8443);
    s6.addr = doc6;
    const d6: relaydst.Dst = .{ .v6 = s6 };
    var buf: [64]u8 = undefined;
    const e6 = nw.decodeEndpoint(try d6.endpoint(&buf, nw.Proto.tcp, "")) orelse return error.TestUnexpectedResult;
    try t.expectEqualSlices(u8, &doc6, e6.addr);
    try t.expectEqual(@as(u16, 8443), e6.port);
    const d4: relaydst.Dst = .{ .v4 = .{ .port = std.mem.nativeToBig(u16, 9998), .addr = std.mem.nativeToBig(u32, 0xc0000207) } };
    const e4 = nw.decodeEndpoint(try d4.endpoint(&buf, nw.Proto.tls, "a.example")) orelse return error.TestUnexpectedResult;
    try t.expectEqualSlices(u8, &[_]u8{ 192, 0, 2, 7 }, e4.addr);
    try t.expectEqual(@as(u16, 9998), e4.port);
    try t.expectEqualStrings("a.example", e4.name);
}

test "the relay's listeners: IPv4 for capabilities 0..n, then IPv6 for the same (NF-02)" {
    try t.expectEqual(relaydst.Listener{ .cap = 0, .v6 = false }, relaydst.listener(0, 3));
    try t.expectEqual(relaydst.Listener{ .cap = 2, .v6 = false }, relaydst.listener(2, 3));
    try t.expectEqual(relaydst.Listener{ .cap = 0, .v6 = true }, relaydst.listener(3, 3));
    try t.expectEqual(relaydst.Listener{ .cap = 2, .v6 = true }, relaydst.listener(5, 3));
}

test "an IPv6 destination opens an IPv6 socket and connects to it" {
    const s = l.socket(l.AF.INET6, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(s) != .SUCCESS) return error.SkipZigTest; // no IPv6 here
    const lfd: l.fd_t = @intCast(s);
    defer _ = l.close(lfd);
    var sa = std.mem.zeroes(l.sockaddr.in6);
    sa.family = l.AF.INET6;
    sa.addr[15] = 1; // ::1, port chosen by the kernel
    if (l.errno(l.bind(lfd, @ptrCast(&sa), @sizeOf(l.sockaddr.in6))) != .SUCCESS) return error.SkipZigTest;
    if (l.errno(l.listen(lfd, 1)) != .SUCCESS) return error.SkipZigTest;
    var len: l.socklen_t = @sizeOf(l.sockaddr.in6);
    _ = l.getsockname(lfd, @ptrCast(&sa), &len);
    const d6: relaydst.Dst = .{ .v6 = sa };
    const cfd = d6.socket() orelse return error.TestUnexpectedResult;
    defer _ = l.close(cfd);
    try t.expect(d6.connect(cfd));
    const a = l.accept4(lfd, null, null, l.SOCK.CLOEXEC);
    try t.expect(l.errno(a) == .SUCCESS);
    defer _ = l.close(@intCast(a));
    // A connection to the listener itself was not redirected: refused, as is its loopback.
    try t.expect(d6.refused(@intCast(a)));
}

test "the relay refuses a destination that is not a unicast address beyond the host (NY-11)" {
    const yes = [_][]const u8{ &.{ 192, 0, 2, 7 }, &.{ 10, 1, 2, 3 }, &doc6, &.{ 0xfd, 0x42, 0x18, 0x56, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
    for (yes) |a| try t.expect(relaydst.unicastBeyondHost(a));
    const no = [_][]const u8{
        &.{ 127, 0, 0, 1 }, &.{ 0, 0, 0, 0 },         &.{ 169, 254, 169, 254 },
        &.{ 224, 0, 0, 1 }, &.{ 255, 255, 255, 255 },
        &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, // ::
        &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, // ::1
        &.{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, // fe80::1
        &.{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, // ff02::1
        &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 }, // ::ffff:127.0.0.1
    };
    for (no) |a| try t.expect(!relaydst.unicastBeyondHost(a));
}

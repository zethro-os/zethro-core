//! Parsing and attributing a firewall-logged packet, for the relay's denial entries (06-network
//! ND-01). The cell's `filter` chain logs a rejected packet to `nfnetlink_log` group 1; the relay
//! reads the group (a socket the worker bound in the cell netns) and, for each message, extracts
//! the packet, reads its destination address, L4 protocol and port, and attributes it to the
//! capability that would have allowed it -- one whose address set contains the destination but
//! whose port (or protocol: a non-TCP packet) does not match -- or to none. Pure, bounded, and
//! defensive: the packet bytes come from the cell, so every length is checked before it is read.

const std = @import("std");
const abi = @import("abi");

pub const proto_tcp: u8 = 6;
pub const proto_udp: u8 = 17;

const NFULA_PAYLOAD = 9;
const nflog_hdr = 16 + 4; // nlmsghdr + nfgenmsg, before the attributes

/// A logged packet's destination (ND-01): the address (4 or 16 bytes), the IP protocol, and the
/// destination port for TCP/UDP (0 otherwise).
pub const Deny = struct {
    v6: bool,
    addr: [16]u8 = std.mem.zeroes([16]u8),
    l4: u8 = 0,
    port: u16 = 0,

    pub fn addrSlice(self: *const Deny) []const u8 {
        return if (self.v6) self.addr[0..16] else self.addr[0..4];
    }
};

/// Extracts the packet bytes (the `NFULA_PAYLOAD` attribute) from one `NFULNL_MSG_PACKET` netlink
/// message, or null if the message is malformed or carries no payload.
pub fn nflogPayload(msg: []const u8) ?[]const u8 {
    if (msg.len < nflog_hdr) return null;
    var off: usize = nflog_hdr;
    while (off + 4 <= msg.len) {
        const alen = std.mem.readInt(u16, msg[off..][0..2], .little);
        const atype = std.mem.readInt(u16, msg[off + 2 ..][0..2], .little) & 0x3fff; // mask NLA_F_* bits
        if (alen < 4 or off + alen > msg.len) return null;
        if (atype == NFULA_PAYLOAD) return msg[off + 4 .. off + alen];
        off += (alen + 3) & ~@as(usize, 3); // NLA_ALIGN
    }
    return null;
}

/// Parses an IP packet (as NFLOG delivers it, from the IP header) into its destination. IPv4 and
/// IPv6, an IPv6 extension-header chain walked to its transport header (ND-01). Null if too short
/// or not IP.
pub fn parsePacket(pkt: []const u8) ?Deny {
    if (pkt.len < 1) return null;
    return switch (pkt[0] >> 4) {
        4 => parseV4(pkt),
        6 => parseV6(pkt),
        else => null,
    };
}

fn parseV4(pkt: []const u8) ?Deny {
    if (pkt.len < 20) return null;
    const ihl = @as(usize, pkt[0] & 0x0f) * 4;
    if (ihl < 20 or pkt.len < ihl) return null;
    var d = Deny{ .v6 = false, .l4 = pkt[9] };
    @memcpy(d.addr[0..4], pkt[16..20]);
    d.port = l4Port(pkt, ihl, d.l4);
    return d;
}

fn parseV6(pkt: []const u8) ?Deny {
    if (pkt.len < 40) return null;
    var d = Deny{ .v6 = true, .l4 = pkt[6] };
    @memcpy(&d.addr, pkt[24..40]);
    // The extension headers, walked to the transport header within the copied bytes (ND-01): a
    // header past them, a fragment after the first, or more than 8 headers leave port 0.
    var off: usize = 40;
    for (0..8) |_| {
        const len: usize = switch (d.l4) {
            0, 43, 60 => if (off + 2 <= pkt.len) (@as(usize, pkt[off + 1]) + 1) * 8 else return d,
            51 => if (off + 2 <= pkt.len) (@as(usize, pkt[off + 1]) + 2) * 4 else return d,
            44 => if (off + 8 <= pkt.len and std.mem.readInt(u16, pkt[off + 2 ..][0..2], .big) & 0xfff8 == 0) 8 else {
                if (off < pkt.len) d.l4 = pkt[off];
                return d;
            },
            else => break,
        };
        d.l4 = pkt[off];
        off += len;
    } else return d;
    d.port = l4Port(pkt, off, d.l4);
    return d;
}

/// The destination port of a TCP/UDP header at `off`, or 0 (not TCP/UDP, or truncated).
fn l4Port(pkt: []const u8, off: usize, l4: u8) u16 {
    if (l4 != proto_tcp and l4 != proto_udp) return 0;
    if (off + 4 > pkt.len) return 0;
    return std.mem.readInt(u16, pkt[off + 2 ..][0..2], .big);
}

/// The capability that would have allowed `d` (ND-01): the first whose address set contains the
/// destination but whose port or protocol does not match (host matches, access does not); 0 if
/// none. A capability that fully matches is skipped -- the packet would not have been logged under
/// it -- so attribution names only a capability the destination fell just outside of.
pub fn attribute(caps: []const abi.relay_conf.Cap, d: *const Deny) u32 {
    for (caps) |c| {
        var host_match = false;
        for (c.hosts) |h| {
            const pfx = abi.net_host.parsePrefix(h) orelse continue;
            if (pfx.v6 == d.v6 and pfx.contains(d.addrSlice())) {
                host_match = true;
                break;
            }
        }
        if (!host_match) continue;
        const allowed = d.l4 == proto_tcp and portIn(c.ports, d.port);
        if (!allowed) return c.handle; // host matches, port/protocol does not
    }
    return 0;
}

fn portIn(ports: []const u16, p: u16) bool {
    for (ports) |x| if (x == p) return true;
    return false;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

/// Builds a minimal IPv4 TCP/UDP packet to `dst`:`dport` for the tests.
fn v4(dst: [4]u8, l4: u8, dport: u16, buf: []u8) []u8 {
    @memset(buf[0..24], 0);
    buf[0] = 0x45; // version 4, ihl 5
    buf[9] = l4;
    @memcpy(buf[16..20], &dst);
    std.mem.writeInt(u16, buf[22..24], dport, .big); // dest port at ihl(20)+2
    return buf[0..24];
}

test "parsePacket reads an IPv4 TCP destination and port" {
    var buf: [40]u8 = undefined;
    const d = parsePacket(v4(.{ 192, 0, 2, 7 }, proto_tcp, 8888, &buf)) orelse return error.TestUnexpectedResult;
    try t.expect(!d.v6 and d.l4 == proto_tcp and d.port == 8888);
    try t.expectEqualSlices(u8, &[_]u8{ 192, 0, 2, 7 }, d.addrSlice());
}

test "attribute names the capability whose host matches but whose port does not (ND-01)" {
    const caps = [_]abi.relay_conf.Cap{.{ .handle = 2, .hosts = &.{"192.0.2.0/24"}, .ports = &.{9999} }};
    var buf: [40]u8 = undefined;
    const din = parsePacket(v4(.{ 192, 0, 2, 7 }, proto_tcp, 8888, &buf)).?; // right host, wrong port
    try t.expectEqual(@as(u32, 2), attribute(&caps, &din));
    const dout = parsePacket(v4(.{ 10, 0, 0, 1 }, proto_tcp, 8888, &buf)).?; // no host matches
    try t.expectEqual(@as(u32, 0), attribute(&caps, &dout));
    const dudp = parsePacket(v4(.{ 192, 0, 2, 7 }, proto_udp, 9999, &buf)).?; // right host+port, but UDP
    try t.expectEqual(@as(u32, 2), attribute(&caps, &dudp)); // protocol does not match
}

test "a short or non-IP packet is rejected" {
    try t.expect(parsePacket(&[_]u8{0x45}) == null); // too short for IPv4
    try t.expect(parsePacket(&[_]u8{0x00}) == null); // not IPv4/IPv6
    try t.expect(parsePacket("") == null);
}

test "nflogPayload finds the packet attribute" {
    var msg: [64]u8 = undefined;
    @memset(&msg, 0);
    // nlmsghdr(16) + nfgenmsg(4), then one NFULA_PAYLOAD attr with 4 bytes.
    const off: usize = nflog_hdr;
    std.mem.writeInt(u16, msg[off..][0..2], 4 + 4, .little); // nla_len
    std.mem.writeInt(u16, msg[off + 2 ..][0..2], NFULA_PAYLOAD, .little);
    msg[off + 4] = 0xde;
    msg[off + 7] = 0xad;
    const pay = nflogPayload(msg[0 .. off + 8]) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(usize, 4), pay.len);
    try t.expectEqual(@as(u8, 0xde), pay[0]);
}

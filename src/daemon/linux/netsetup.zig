//! Bringing up a cell's `zc0` device (06-network NF-04): a dummy interface carrying
//! `10.255.255.1/32`, `fdff:ffff::1/128` and the default routes for both families, so a cell with
//! a `net` capability has a route out that the `nat output` redirect can act on (the packets never
//! leave the namespace -- the relay does, NC-02). The same addresses in every cell; the namespaces
//! are separate (NF-04). Set up by the worker in the cell's network namespace while it is
//! user-namespace root (it has `CAP_NET_ADMIN` there). Kept apart from `linux.zig` for the line
//! budget (CS-04); re-exported there.
//!
//! The device is created and addressed over `rtnetlink` (ZC-07): `RTM_NEWLINK` with
//! `IFLA_INFO_KIND = "dummy"`, two `RTM_NEWADDR`, and two `RTM_NEWROUTE` for the default routes
//! `dev zc0`. Checked on Linux 6.12 in an unprivileged user+net namespace (06-network sec. 9).

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux.zig");
const Error = linux.Error;
const fd_t = linux.fd_t;

const NETLINK_ROUTE: u32 = 0;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_EXCL: u16 = 0x200;
const NLMSG_ERROR: u16 = 0x2;

const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_OIF: u16 = 4;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTPROT_BOOT: u8 = 3;
const RTN_UNICAST: u8 = 1;
const RT_TABLE_MAIN: u8 = 254;

const zc0_v4 = [4]u8{ 10, 255, 255, 1 };
const zc0_v6 = [16]u8{ 0xfd, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

// --- Interface up and index (ioctl), for `lo` (step 6) and `zc0` (NF-04) ---

const ifreq = extern struct { name: [16]u8, flags: c_short, pad: [22]u8 = @splat(0) };
const ifreq_index = extern struct { name: [16]u8, index: i32, pad: [20]u8 = @splat(0) };
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFINDEX: u32 = 0x8933;
const IFF_UP: c_short = 0x1;

/// Brings the loopback device up in the cell's network namespace (step 6). A cell always has
/// `lo`; a route out exists only with a `net` capability (NC-01, R-NET-01).
pub fn loopbackUp() Error!void {
    return ifaceUp("lo");
}

/// Brings interface `name` up (`IFF_UP` by ioctl), in the caller's network namespace.
pub fn ifaceUp(name: []const u8) Error!void {
    const fd = l.socket(l.AF.INET, l.SOCK.DGRAM, 0);
    try linux.check(fd);
    const sock: fd_t = @intCast(fd);
    defer _ = l.close(sock);
    var ifr: ifreq = .{ .name = @splat(0), .flags = 0 };
    @memcpy(ifr.name[0..@min(name.len, 15)], name[0..@min(name.len, 15)]);
    try linux.check(l.ioctl(sock, SIOCGIFFLAGS, @intFromPtr(&ifr)));
    ifr.flags |= IFF_UP;
    try linux.check(l.ioctl(sock, SIOCSIFFLAGS, @intFromPtr(&ifr)));
}

/// The kernel index of interface `name` (`SIOCGIFINDEX`); `ifr_ifindex` sits after the 16-byte name.
pub fn ifaceIndex(name: []const u8) Error!u32 {
    const fd = l.socket(l.AF.INET, l.SOCK.DGRAM, 0);
    try linux.check(fd);
    const sock: fd_t = @intCast(fd);
    defer _ = l.close(sock);
    var ifr: ifreq_index = .{ .name = @splat(0), .index = 0 };
    @memcpy(ifr.name[0..@min(name.len, 15)], name[0..@min(name.len, 15)]);
    try linux.check(l.ioctl(sock, SIOCGIFINDEX, @intFromPtr(&ifr)));
    return @intCast(ifr.index);
}

/// Creates `zc0`, addresses it and adds the default routes (NF-04). Idempotent enough for one
/// cell build: it is called once, on a fresh network namespace.
pub fn setupZc0() Error!void {
    const nl = try openNetlink();
    defer _ = l.close(nl);
    var seq: u32 = 1;
    try createDummy(nl, &seq);
    try linux.ifaceUp("zc0"); // IFF_UP by ioctl, as loopback is brought up (step 6)
    const idx = try linux.ifaceIndex("zc0");
    try addAddr(nl, &seq, AF_INET, 32, &zc0_v4, idx);
    try addAddr(nl, &seq, AF_INET6, 128, &zc0_v6, idx);
    try addDefaultRoute(nl, &seq, AF_INET, idx);
    try addDefaultRoute(nl, &seq, AF_INET6, idx);
}

fn openNetlink() Error!fd_t {
    const s = l.socket(l.AF.NETLINK, l.SOCK.RAW | l.SOCK.CLOEXEC, NETLINK_ROUTE);
    try linux.check(s);
    return @intCast(s);
}

// A small builder over a fixed message buffer; netlink attributes align to 4 bytes.
const Msg = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    fn reset(m: *Msg) void {
        m.len = 0;
        @memset(&m.buf, 0);
    }
    fn bytes(m: *Msg, b: []const u8) void {
        @memcpy(m.buf[m.len..][0..b.len], b);
        m.len += b.len;
    }
    fn alignTo4(m: *Msg) void {
        while (m.len % 4 != 0) : (m.len += 1) m.buf[m.len] = 0;
    }
    /// A netlink attribute: a 4-byte header (len, type) then the value, padded to 4.
    fn attr(m: *Msg, t: u16, v: []const u8) void {
        const total: u16 = @intCast(4 + v.len);
        m.bytes(std.mem.asBytes(&total));
        m.bytes(std.mem.asBytes(&t));
        m.bytes(v);
        m.alignTo4();
    }
};

fn header(m: *Msg, kind: u16, flags: u16, seq: u32) void {
    const nlmsg_hdr = extern struct { len: u32, type: u16, flags: u16, seq: u32, pid: u32 };
    const h = nlmsg_hdr{ .len = 0, .type = kind, .flags = NLM_F_REQUEST | NLM_F_ACK | flags, .seq = seq, .pid = 0 };
    m.bytes(std.mem.asBytes(&h));
}

fn finishAndSend(nl: fd_t, m: *Msg, seq: *u32) Error!void {
    // Patch the total length into the header's first 4 bytes.
    const total: u32 = @intCast(m.len);
    @memcpy(m.buf[0..4], std.mem.asBytes(&total));
    var off: usize = 0;
    while (off < m.len) {
        const n = l.write(nl, m.buf[off..].ptr, m.len - off);
        if (l.errno(n) != .SUCCESS) return linux.toErr(l.errno(n));
        off += n;
    }
    try recvAck(nl);
    seq.* += 1;
}

/// Reads the netlink ACK (`NLMSG_ERROR` with error 0) that follows a request with `NLM_F_ACK`; a
/// non-zero error code fails the operation.
fn recvAck(nl: fd_t) Error!void {
    var buf: [256]u8 = undefined;
    const n = l.read(nl, &buf, buf.len);
    if (l.errno(n) != .SUCCESS) return linux.toErr(l.errno(n));
    if (n < 20) return error.Other;
    const kind = std.mem.readInt(u16, buf[4..6], .little);
    if (kind != NLMSG_ERROR) return error.Other;
    const code = std.mem.readInt(i32, buf[16..20], .little); // nlmsgerr.error, 0 on success
    if (code != 0) {
        linux.last_errno = @fromBackingInt(@intCast(@as(u16, @intCast(if (code < 0) -code else code))));
        return error.Other;
    }
}

fn createDummy(nl: fd_t, seq: *u32) Error!void {
    var m = Msg{};
    m.reset();
    header(&m, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, seq.*);
    const ifinfo = extern struct { family: u8, pad: u8, type: u16, index: i32, flags: u32, change: u32 };
    const ii = ifinfo{ .family = 0, .pad = 0, .type = 0, .index = 0, .flags = 0, .change = 0 };
    m.bytes(std.mem.asBytes(&ii));
    m.attr(IFLA_IFNAME, "zc0");
    // IFLA_LINKINFO is a nested attribute holding IFLA_INFO_KIND = "dummy".
    const kind = "dummy";
    const inner_total: u16 = @intCast(4 + kind.len);
    const outer_total: u16 = @intCast(4 + roundUp4(inner_total));
    m.bytes(std.mem.asBytes(&outer_total));
    m.bytes(std.mem.asBytes(&IFLA_LINKINFO));
    m.bytes(std.mem.asBytes(&inner_total));
    m.bytes(std.mem.asBytes(&IFLA_INFO_KIND));
    m.bytes(kind);
    m.alignTo4();
    try finishAndSend(nl, &m, seq);
}

fn roundUp4(n: u16) u16 {
    return (n + 3) & ~@as(u16, 3);
}

fn addAddr(nl: fd_t, seq: *u32, family: u8, prefixlen: u8, addr: []const u8, idx: u32) Error!void {
    var m = Msg{};
    m.reset();
    header(&m, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, seq.*);
    const ifaddr = extern struct { family: u8, prefixlen: u8, flags: u8, scope: u8, index: u32 };
    const ia = ifaddr{ .family = family, .prefixlen = prefixlen, .flags = 0, .scope = RT_SCOPE_UNIVERSE, .index = idx };
    m.bytes(std.mem.asBytes(&ia));
    m.attr(IFA_LOCAL, addr);
    m.attr(IFA_ADDRESS, addr);
    try finishAndSend(nl, &m, seq);
}

fn addDefaultRoute(nl: fd_t, seq: *u32, family: u8, idx: u32) Error!void {
    var m = Msg{};
    m.reset();
    header(&m, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, seq.*);
    const rtmsg = extern struct {
        family: u8,
        dst_len: u8,
        src_len: u8,
        tos: u8,
        table: u8,
        protocol: u8,
        scope: u8,
        type: u8,
        flags: u32,
    };
    const rt = rtmsg{ .family = family, .dst_len = 0, .src_len = 0, .tos = 0, .table = RT_TABLE_MAIN, .protocol = RTPROT_BOOT, .scope = RT_SCOPE_UNIVERSE, .type = RTN_UNICAST, .flags = 0 };
    m.bytes(std.mem.asBytes(&rt));
    m.attr(RTA_OIF, std.mem.asBytes(&idx));
    try finishAndSend(nl, &m, seq);
}

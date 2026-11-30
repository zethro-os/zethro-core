//! A relayed connection's original destination, IPv4 or IPv6 (06-network NF-02, NY-01). The
//! cell's `redir` chain sends an allowed IPv4 connection to the relay's `127.0.0.1` listener and
//! an allowed IPv6 one to its `::1` listener; the relay recovers the destination with
//! `SO_ORIGINAL_DST` or `IP6T_SO_ORIGINAL_DST`, connects to it in the same family from the host's
//! namespace, and reports it (NY-04). Both families take the same path after this: the same
//! protocol checks, idle bound, byte count and reports.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;

const SOL_IP: i32 = 0;
const SOL_IPV6: i32 = 41;
/// `SO_ORIGINAL_DST` (IPv4) and `IP6T_SO_ORIGINAL_DST` (IPv6) share the value 80.
const SO_ORIGINAL_DST: u32 = 80;

/// Which capability and family a relay listener serves: the relay holds `n` IPv4 listeners for
/// capabilities 0..n, then `n` IPv6 listeners for the same capabilities (NF-02).
pub const Listener = struct { cap: usize, v6: bool };

pub fn listener(i: usize, n: usize) Listener {
    return if (i < n) .{ .cap = i, .v6 = false } else .{ .cap = i - n, .v6 = true };
}

pub const Dst = union(enum) {
    v4: l.sockaddr.in,
    v6: l.sockaddr.in6,

    /// The destination the cell's connection had before its redirect, in the family of the
    /// listener that accepted it; null when the kernel has none. The flow label and scope of
    /// an IPv6 destination are the cell's and are cleared.
    pub fn original(conn: l.fd_t, v6: bool) ?Dst {
        if (v6) {
            var sa: l.sockaddr.in6 = undefined;
            var len: l.socklen_t = @sizeOf(l.sockaddr.in6);
            if (l.errno(l.getsockopt(conn, SOL_IPV6, SO_ORIGINAL_DST, @ptrCast(&sa), &len)) != .SUCCESS) return null;
            if (sa.family != l.AF.INET6) return null;
            sa.flowinfo = 0;
            sa.scope_id = 0;
            return .{ .v6 = sa };
        }
        var sa: l.sockaddr.in = undefined;
        var len: l.socklen_t = @sizeOf(l.sockaddr.in);
        if (l.errno(l.getsockopt(conn, SOL_IP, SO_ORIGINAL_DST, @ptrCast(&sa), &len)) != .SUCCESS) return null;
        if (sa.family != l.AF.INET) return null;
        return .{ .v4 = sa };
    }

    /// Whether the relay refuses to connect to this destination (NY-11): the connection was not
    /// redirected (its destination is the relay's own listener, `conn`'s local address), or the
    /// address is not a unicast one beyond the host -- unspecified, loopback, link-local,
    /// multicast, broadcast or IPv4-mapped. Neither is reached from the host's namespace.
    pub fn refused(d: *const Dst, conn: l.fd_t) bool {
        if (!unicastBeyondHost(d.addr())) return true;
        var me: l.sockaddr.in6 = undefined;
        var len: l.socklen_t = @sizeOf(l.sockaddr.in6);
        if (l.errno(l.getsockname(conn, @ptrCast(&me), &len)) != .SUCCESS) return true;
        const local: Dst = if (d.* == .v6) .{ .v6 = me } else .{ .v4 = @as(*const l.sockaddr.in, @ptrCast(&me)).* };
        return local.port() == d.port() and std.mem.eql(u8, local.addr(), d.addr());
    }

    /// The address bytes: 4 for IPv4, 16 for IPv6.
    pub fn addr(d: *const Dst) []const u8 {
        return switch (d.*) {
            .v4 => |*s| std.mem.asBytes(&s.addr)[0..4],
            .v6 => |*s| s.addr[0..16],
        };
    }

    pub fn port(d: *const Dst) u16 {
        return switch (d.*) {
            .v4 => |s| std.mem.bigToNative(u16, s.port),
            .v6 => |s| std.mem.bigToNative(u16, s.port),
        };
    }

    /// A stream socket of the destination's family, close-on-exec, or null.
    pub fn socket(d: *const Dst) ?l.fd_t {
        const fam: u32 = if (d.* == .v6) l.AF.INET6 else l.AF.INET;
        const s = l.socket(fam, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
        if (l.errno(s) != .SUCCESS) return null;
        return @intCast(s);
    }

    /// Connects `fd` (from `socket`) to the destination, never to a name resolved again (NY-01).
    pub fn connect(d: *const Dst, fd: l.fd_t) bool {
        const rc = switch (d.*) {
            .v4 => |*s| l.connect(fd, @ptrCast(s), @sizeOf(l.sockaddr.in)),
            .v6 => |*s| l.connect(fd, @ptrCast(s), @sizeOf(l.sockaddr.in6)),
        };
        return l.errno(rc) == .SUCCESS;
    }

    /// The report detail of a connection or a refusal to this destination (NY-04, ND-03).
    pub fn endpoint(d: *const Dst, buf: []u8, proto: u8, name: []const u8) nw.Error![]u8 {
        return nw.encodeEndpoint(buf, d.addr(), d.port(), proto, name);
    }
};

/// Whether `a` (4 or 16 bytes) is a unicast address beyond the host: not unspecified, loopback,
/// link-local, multicast or broadcast, and for IPv6 not IPv4-mapped (NY-11).
pub fn unicastBeyondHost(a: []const u8) bool {
    if (a.len == 4) {
        if (a[0] == 0 or a[0] == 127 or a[0] >= 224) return false; // this net, loopback, multicast and above
        return !(a[0] == 169 and a[1] == 254); // link-local
    }
    if (a.len != 16) return false;
    if (a[0] == 0xff) return false; // multicast
    if (a[0] == 0xfe and a[1] & 0xc0 == 0x80) return false; // link-local
    const zero10 = std.mem.allEqual(u8, a[0..10], 0);
    if (zero10 and a[10] == 0xff and a[11] == 0xff) return false; // IPv4-mapped
    if (zero10 and a[10] == 0 and a[11] == 0 and std.mem.allEqual(u8, a[12..15], 0) and a[15] <= 1) return false; // :: and ::1
    return true;
}

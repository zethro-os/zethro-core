//! The relay's listening sockets, created inside a cell's network namespace (06-network sec. 1).
//! The relay (`zcored --relay`) connects out from the host's namespace, so it cannot also live in
//! the cell's namespace; this short-lived worker enters the cell's user and network namespaces
//! (it has the file capabilities to), binds two TCP listening sockets per `net` capability, on
//! `127.0.0.1:<relay port>` and `[::1]:<relay port>` (NF-02), and passes the descriptors back to the daemon over the socket it was
//! started with (descriptor 3), which hands them to the relay. The worker then exits.
//!
//! Invoked as `zcore-worker relaysock <cell pid> <count>`; the relay ports are
//! `nft relay_base + i` for capability *i* (NF-02), matching the nftables redirect targets.

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux");

const send_fd: l.fd_t = 3; // the daemon's socketpair end, for returning the listening sockets
/// Two listeners for each of up to 64 capabilities, the NFLOG and DNS sockets, the two handles.
const max_fds = 2 * 64 + 4;
const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);

pub const Error = error{ BadArg, Ns, Socket, Send, NoIpv6 };

pub fn run(args: []const [:0]const u8) Error!void {
    if (args.len != 4) return error.BadArg;
    const pid = std.fmt.parseInt(l.pid_t, args[2], 10) catch return error.BadArg;
    const count = std.fmt.parseInt(usize, args[3], 10) catch return error.BadArg;
    if (count == 0 or count > 64) return error.BadArg;
    // Capture the cell's user+net namespace handles now, while `/proc/<pid>/ns` is still accessible
    // (the cell has not yet dropped to its user), then enter the netns to bind. The handles are
    // passed back so the daemon can re-enter the cell's namespaces for a mid-run set update, when a
    // fresh `open` of `/proc/<pid>/ns` would be refused (06-network NR-02).
    const ns = linux.openUserNet(pid) catch return error.Ns;
    linux.enterFds(ns.user, ns.net) catch return error.Ns;

    // The `count` IPv4 then `count` IPv6 TCP listening sockets (NF-02), then the cell's
    // nfnetlink_log group-1 socket (ND-01), the resolver's UDP socket on 127.0.0.53:53 (NR-01), and
    // finally the two namespace handles -- all passed to the daemon, which gives the sockets to the capless relay and keeps the handles.
    var fds: [max_fds]l.fd_t = undefined;
    for (0..count) |i| {
        const port = linux.nftRelayBase + @as(u16, @intCast(i));
        fds[i] = listenLocal(port) catch return error.Socket;
        fds[count + i] = listenLocal6(port) catch |e| if (e == error.NoIpv6) (noIpv6() catch return error.Socket) else return error.Socket;
    }
    const nl = 2 * count;
    fds[nl] = nflogBind(1) catch return error.Socket;
    fds[nl + 1] = dnsBind() catch return error.Socket;
    fds[nl + 2] = ns.user;
    fds[nl + 3] = ns.net;
    sendFds(fds[0 .. nl + 4]) catch return error.Send;
}

const SO_REUSEADDR_: u32 = 2;

/// A UDP socket bound to `127.0.0.53:53` in the cell netns (NR-01), where the resolver answers. The
/// worker is user-namespace root here, so it may bind the privileged port.
fn dnsBind() !l.fd_t {
    const s = l.socket(l.AF.INET, l.SOCK.DGRAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(s) != .SUCCESS) return error.Socket;
    const fd: l.fd_t = @intCast(s);
    const one: u32 = 1;
    _ = l.setsockopt(fd, l.SOL.SOCKET, SO_REUSEADDR_, @ptrCast(&one), @sizeOf(u32));
    var addr = l.sockaddr.in{ .family = l.AF.INET, .port = std.mem.nativeToBig(u16, 53), .addr = std.mem.nativeToBig(u32, 0x7f000035), .zero = @splat(0) }; // 127.0.0.53
    if (l.errno(l.bind(fd, @ptrCast(&addr), @sizeOf(l.sockaddr.in))) != .SUCCESS) return error.Socket;
    return fd;
}

// nfnetlink_log configuration (06-network ND-01), the encoding the C06.2 feasibility probe proved:
// the nfnetlink subsystem for ULOG is 4, config is PF_BIND then CMD_BIND + CFG_MODE for the group.
const NETLINK_NETFILTER = 12;
const ulog_config_type: u16 = (4 << 8) | 1; // NFNL_SUBSYS_ULOG << 8 | NFULNL_MSG_CONFIG
const cmd_bind: u8 = 1;
const cmd_pf_bind: u8 = 3;
const nfula_cfg_cmd: u16 = 1;
const nfula_cfg_mode: u16 = 2;
const copy_packet: u8 = 2;

/// Binds an nfnetlink_log socket to `group` in the current (cell) network namespace and returns it.
/// The socket is created here, so it belongs to the cell netns; the relay reads it from any netns.
fn nflogBind(group: u16) !l.fd_t {
    const s = l.socket(l.AF.NETLINK, l.SOCK.RAW | l.SOCK.CLOEXEC, NETLINK_NETFILTER);
    if (l.errno(s) != .SUCCESS) return error.Socket;
    const fd: l.fd_t = @intCast(s);
    var addr = l.sockaddr.nl{ .family = l.AF.NETLINK, .pid = 0, .groups = 0 };
    if (l.errno(l.bind(fd, @ptrCast(&addr), @sizeOf(l.sockaddr.nl))) != .SUCCESS) return error.Socket;
    var buf: [128]u8 = undefined;
    var off: usize = 0;
    off = cfgMsg(&buf, off, l.AF.INET, 0, cmdAttr(cmd_pf_bind)); // PF_BIND inet
    off = cfgMsg(&buf, off, 0, group, cmdAttr(cmd_bind)); // BIND group
    off = cfgMsg(&buf, off, 0, group, modeAttr()); // copy whole packet
    if (l.errno(l.write(fd, buf[0..off].ptr, off)) != .SUCCESS) return error.Socket;
    return fd;
}

var attr_buf: [12]u8 = undefined;

fn cmdAttr(cmd: u8) []const u8 {
    std.mem.writeInt(u16, attr_buf[0..2], 5, .little); // nla_len = 4 + 1
    std.mem.writeInt(u16, attr_buf[2..4], nfula_cfg_cmd, .little);
    attr_buf[4] = cmd;
    return attr_buf[0..8]; // padded to 4
}

fn modeAttr() []const u8 {
    std.mem.writeInt(u16, attr_buf[0..2], 10, .little); // nla_len = 4 + 6
    std.mem.writeInt(u16, attr_buf[2..4], nfula_cfg_mode, .little);
    // Copy only the leading bytes of each logged packet: the relay reads just the IP and L4
    // headers (destination, protocol, port), and a small range keeps a padded packet from
    // truncating past the relay's recv buffer and suppressing its own denial (06-network ND-01).
    std.mem.writeInt(u32, attr_buf[4..8], 128, .big); // copy_range: IPv4 max header (60) + L4 ports
    attr_buf[8] = copy_packet;
    attr_buf[9] = 0;
    return attr_buf[0..12];
}

/// Appends one nfnetlink config message (nlmsghdr + nfgenmsg + `attr`) to `buf`, returning the new
/// offset. `res_id` (the group) is written big-endian in the nfgenmsg.
fn cfgMsg(buf: []u8, start: usize, family: u8, res_id: u16, attr: []const u8) usize {
    const total = 16 + 4 + attr.len;
    std.mem.writeInt(u32, buf[start..][0..4], @intCast(total), .little);
    std.mem.writeInt(u16, buf[start + 4 ..][0..2], ulog_config_type, .little);
    std.mem.writeInt(u16, buf[start + 6 ..][0..2], 0x01, .little); // NLM_F_REQUEST
    std.mem.writeInt(u32, buf[start + 8 ..][0..4], 0, .little); // seq
    std.mem.writeInt(u32, buf[start + 12 ..][0..4], 0, .little); // pid
    buf[start + 16] = family;
    buf[start + 17] = 0; // version
    std.mem.writeInt(u16, buf[start + 18 ..][0..2], res_id, .big);
    @memcpy(buf[start + 20 .. start + 20 + attr.len], attr);
    return start + ((total + 3) & ~@as(usize, 3));
}

const SO_REUSEADDR: u32 = 2;

/// A TCP socket bound to `127.0.0.1:port` and listening, in the current (cell) network namespace.
fn listenLocal(port: u16) !l.fd_t {
    const s = l.socket(l.AF.INET, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(s) != .SUCCESS) return error.Socket;
    const fd: l.fd_t = @intCast(s);
    const one: u32 = 1;
    _ = l.setsockopt(fd, l.SOL.SOCKET, SO_REUSEADDR, @ptrCast(&one), @sizeOf(u32));
    var addr = l.sockaddr.in{ .family = l.AF.INET, .port = std.mem.nativeToBig(u16, port), .addr = std.mem.nativeToBig(u32, 0x7f000001), .zero = @splat(0) };
    if (l.errno(l.bind(fd, @ptrCast(&addr), @sizeOf(l.sockaddr.in))) != .SUCCESS) return error.Socket;
    if (l.errno(l.listen(fd, 16)) != .SUCCESS) return error.Socket;
    return fd;
}

/// The IPv6 listener's place when the cell has no `::1` (IPv6 not supported or disabled, and
/// only then; any other failure stops the relay's setup): an event
/// descriptor that never becomes ready, so the relay's IPv4 path is unchanged and an IPv6
/// redirect finds no listener (fails closed).
fn noIpv6() !l.fd_t {
    const e = l.eventfd(0, l.EFD.CLOEXEC);
    if (l.errno(e) != .SUCCESS) return error.Socket;
    return @intCast(e);
}

const IPPROTO_IPV6: i32 = 41;
const IPV6_V6ONLY: u32 = 26;

/// A TCP socket bound to `[::1]:port`, IPv6 only, and listening, in the current (cell) network
/// namespace (NF-02).
fn listenLocal6(port: u16) !l.fd_t {
    const s = l.socket(l.AF.INET6, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(s) == .AFNOSUPPORT) return error.NoIpv6;
    if (l.errno(s) != .SUCCESS) return error.Socket;
    const fd: l.fd_t = @intCast(s);
    const one: u32 = 1;
    _ = l.setsockopt(fd, l.SOL.SOCKET, SO_REUSEADDR, @ptrCast(&one), @sizeOf(u32));
    if (l.errno(l.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, @ptrCast(&one), @sizeOf(u32))) != .SUCCESS) return error.Socket;
    var addr = std.mem.zeroes(l.sockaddr.in6);
    addr.family = l.AF.INET6;
    addr.port = std.mem.nativeToBig(u16, port);
    addr.addr[15] = 1; // ::1
    switch (l.errno(l.bind(fd, @ptrCast(&addr), @sizeOf(l.sockaddr.in6)))) {
        .SUCCESS => {},
        .ADDRNOTAVAIL => {
            _ = l.close(fd);
            return error.NoIpv6;
        },
        else => return error.Socket,
    }
    if (l.errno(l.listen(fd, 16)) != .SUCCESS) return error.Socket;
    return fd;
}

/// Sends the listening descriptors to the daemon over descriptor 3 as `SCM_RIGHTS` ancillary data,
/// with a one-byte payload (a control message needs at least one data byte).
fn sendFds(fds: []const l.fd_t) !void {
    const fdbytes = fds.len * @sizeOf(l.fd_t);
    var cbuf: [cmsg_hdr + max_fds * @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    const ch: *l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    ch.* = .{ .len = cmsg_hdr + fdbytes, .level = l.SOL.SOCKET, .type = 0x01 }; // SCM_RIGHTS = 1
    const data: [*]u8 = @as([*]u8, @ptrCast(&cbuf)) + cmsg_hdr;
    @memcpy(data[0..fdbytes], std.mem.sliceAsBytes(fds));
    var byte: [1]u8 = .{0};
    var iov = [_]std.posix.iovec_const{.{ .base = &byte, .len = 1 }};
    var msg = l.msghdr_const{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cmsg_hdr + fdbytes, .flags = 0 };
    const rc = l.sendmsg(send_fd, &msg, 0);
    if (l.errno(rc) != .SUCCESS) return error.Send;
}

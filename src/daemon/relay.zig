//! The per-cell network relay (06-network sec. 1, sec. 5): `zcored --relay`, a process of the
//! daemon's executable, user `zcore`, holding no Linux capability (NC-01, NC-03). It is the only
//! path out of a cell with a `net` capability (NC-02): the cell's nftables `redir` chain sends an
//! allowed TCP connection to a `127.0.0.1:<relay port>` or `[::1]:<relay port>` on which this
//! relay listens inside the cell's network namespace (the listening sockets are created there by
//! a short-lived worker and passed here, so this process never enters the cell's namespaces). The relay recovers the
//! original destination with `SO_ORIGINAL_DST`, connects to it from the host's namespace, and
//! copies bytes both ways; the cell's own packets never leave its namespace.
//!
//! This increment relays TCP: the destination the cell chose, which the nftables rule already
//! confined to the capability's address set and ports (NF-02), so the relay reaches exactly what
//! the capability names. The relay's own protocol checks (the TLS server name, `http-tls`,
//! NY-02), the resolver (C06.2) and secret headers (C06.3) are added on top; the `net.connect`/
//! `net.close` and `net.deny` ledger entries land with them.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;
const denylog = @import("denylog.zig");
const resolver = @import("resolver.zig");
const httptls = @import("httptls.zig");
const netbytes = @import("netbytes.zig");
const relaydst = @import("relaydst.zig");
const Dst = relaydst.Dst;

/// The relay's fixed descriptors (06-network sec. 5): 3 the report pipe to the daemon, 4 the config
/// pipe from it, 5 the ack pipe from it (NR-02), then the TCP listening sockets at 6.. (`count`
/// on `127.0.0.1`, then `count` on `::1`, NF-02), the cell's NFLOG socket and the resolver's DNS
/// socket last.
const report_fd: l.fd_t = 3;
const config_fd: l.fd_t = 4;
const ack_fd: l.fd_t = 5;
const first_listen_fd: l.fd_t = 6;
const max_caps = 64;

/// The capabilities, read from the config pipe at startup: `caps[i]` is relay port `i` (NF-02), so
/// `caps[i].handle` names a connection's capability (NY-04) and the set attributes a denial
/// (ND-01). The host strings and list headers live in `conf_raw`/`conf_meta`.
var caps: []const abi.relay_conf.Cap = &.{};
var conf_raw: [128 * 1024]u8 = undefined;
var conf_meta: [32 * 1024]u8 = undefined;
var cap_store: [max_caps]abi.relay_conf.Cap = undefined;

/// The most concurrent copiers the relay runs for a cell. Each copier is a process holding a 64 KiB
/// buffer and two descriptors; the relay and its copiers run in the cell's cgroup leaf `relay/`
/// (NY-10), so the cell's limits bound them too (06-network sec. 5). At the cap the relay stops
/// accepting; connections wait in the kernel backlog. The cell's bytes are bounded by the count
/// every copier shares (`netbytes`, NY-10).
const max_conns: usize = 256;

/// The idle bound of a relay connection (NY-08): no byte in either direction, or a read or write
/// blocked, for this long closes it. A silent peer cannot hold a copier.
pub const idle_ms: u31 = 300_000;

/// Copiers forked and not yet reaped. Only `run`'s single thread touches it (the SIGCHLD handler
/// does nothing but interrupt the poll); `reapChildren` keeps it in step with the live children.
var live_conns: usize = 0;

/// Runs the relay until it is killed (the daemon stops it at cell end). `args` is the daemon's
/// `--relay <count>`; the `2 * count` listening sockets are descriptors `first_listen_fd ..`. The
/// relay polls them and forks a copier per accepted connection, so one slow peer cannot block the
/// others and the relay process holds no per-connection state (NC-03), up to `max_conns` at once.
pub fn run(args: []const [:0]const u8) void {
    installChildHandler();
    const count = if (args.len >= 3) std.fmt.parseInt(usize, args[2], 10) catch 0 else 0;
    if (count == 0) l.exit(0);
    const n = @min(count, max_caps);
    loadConfig();
    // NY-10: the cell's `net_bytes` (`-` when unset; missing or malformed is 0, fails closed).
    netbytes.init(if (args.len < 4) 0 else if (std.mem.eql(u8, args[3], "-")) null else std.fmt.parseInt(u64, args[3], 10) catch 0);
    if (caps.len != n) l.exit(1); // no configuration: never ready, the daemon reads end of file
    @import("relaygate.zig").sendReady(report_fd); // sockets and configuration held (NY-12)
    const nl = 2 * n; // an IPv4 and an IPv6 listener per capability (NF-02)
    const nflog_fd: l.fd_t = first_listen_fd + @as(l.fd_t, @intCast(nl)); // the NFLOG socket
    const dns_fd: l.fd_t = nflog_fd + 1; // the resolver's UDP socket, after NFLOG
    var pollfds: [2 * max_caps + 2]l.pollfd = undefined;
    for (0..nl) |i| pollfds[i] = .{ .fd = first_listen_fd + @as(l.fd_t, @intCast(i)), .events = l.POLL.IN, .revents = 0 };
    pollfds[nl] = .{ .fd = nflog_fd, .events = l.POLL.IN, .revents = 0 };
    pollfds[nl + 1] = .{ .fd = dns_fd, .events = l.POLL.IN, .revents = 0 };
    while (true) {
        reapChildren();
        // At the cap, stop accepting (listen events 0) and wait for a copier to exit; NFLOG and the
        // resolver stay watched. A SIGCHLD interrupts the poll, the 1 s bounds it.
        const at_cap = live_conns >= max_conns;
        for (pollfds[0..nl]) |*pf| {
            pf.events = if (at_cap) 0 else l.POLL.IN;
            pf.revents = 0;
        }
        for (pollfds[nl .. nl + 2]) |*pf| {
            pf.events = l.POLL.IN;
            pf.revents = 0;
        }
        const rc = l.poll(&pollfds, @intCast(nl + 2), if (at_cap) 1000 else -1);
        if (l.errno(rc) != .SUCCESS) continue; // EINTR (a reaped copier) loops back
        if (pollfds[nl].revents & l.POLL.IN != 0) drainNflog(nflog_fd);
        if (pollfds[nl + 1].revents & l.POLL.IN != 0) resolver.handle(dns_fd, caps, report_fd, ack_fd);
        if (at_cap) continue;
        for (pollfds[0..nl], 0..) |p, i| {
            if (p.revents & l.POLL.IN == 0 or live_conns >= max_conns) continue;
            acceptOne(p.fd, relaydst.listener(i, n));
        }
    }
}

/// Accepts one connection on a listening socket and forks a copier for it. The accepted socket
/// carries the cell-namespace binding, but any socket the copier opens is in the relay's own
/// (host) namespace, so the connection out is from the host (NC-02).
fn acceptOne(listen_fd: l.fd_t, at: relaydst.Listener) void {
    const a = l.accept4(listen_fd, null, null, l.SOCK.CLOEXEC);
    if (l.errno(a) != .SUCCESS) return;
    const conn: l.fd_t = @intCast(a);
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) {
        _ = l.close(conn);
        return;
    }
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        relayConnection(conn, at.cap, at.v6);
        l.exit(0);
    }
    live_conns += 1; // one more copier, reaped in run's loop and bounded by max_conns (NC-03)
    _ = l.close(conn); // the parent keeps listening; the copier owns the connection
}

/// Recovers the original destination (`SO_ORIGINAL_DST`, or `IP6T_SO_ORIGINAL_DST` for a
/// connection the `::1` listener accepted, NY-11), applies the capability's protocol check
/// (06-network sec. 2), connects to the destination from the host namespace, reports the
/// connection, copies bytes both ways, and reports the byte counts at close (NY-01/NY-04). For a
/// `tls` capability the ClientHello is read first and its SNI matched to the capability's names
/// (NY-02); a mismatch or a missing name is a denial (ND-03). An `http-tls` capability's
/// connection is terminated by `httptls` (NY-03). A destination the relay refuses (NY-11) is a
/// denial before any connection out.
fn relayConnection(conn: l.fd_t, idx: usize, v6: bool) void {
    defer _ = l.close(conn);
    if (idx >= caps.len) return;
    setIdle(conn, idle_ms); // NY-08: every read of the head, the hello and the body is bounded
    const cap = caps[idx];
    netbytes.meter = .{ .fd = report_fd, .handle = cap.handle }; // this copier's reports (NY-10)
    defer netbytes.meter.flush(); // what moved before an early return is reported too
    const dst = Dst.original(conn, v6) orelse return;
    if (dst.refused(conn)) return reportDenyDst(cap.handle, dst, nw.Proto.tcp); // NY-11
    if (cap.mode == .http_tls) {
        // The relay terminates TLS: read cleartext HTTP/1.1, match the Host, open a verified TLS
        // session to it, inject the secret header for a `proxy` secret (NY-06), relay the response.
        const secret: ?httptls.Secret = if (cap.secret) |s| .{ .host = s.host, .header = s.header, .value = s.value } else null;
        switch (httptls.handle(std.heap.page_allocator, conn, dst, cap, secret, report_fd)) {
            .deny => reportDenyDst(cap.handle, dst, nw.Proto.http_tls),
            .done, .failed => {},
        }
        return;
    }
    var head: [16 * 1024]u8 = undefined;
    var head_len: usize = 0;
    var name: []const u8 = "";
    if (cap.mode == .tls) {
        const r = l.read(conn, &head, head.len); // the ClientHello (NY-02, 16 KiB bound)
        if (l.errno(r) != .SUCCESS or r == 0) return;
        head_len = @intCast(r);
        name = abi.tls_hello.sni(head[0..head_len]) orelse return reportDenyDst(cap.handle, dst, nw.Proto.tls);
        if (!abi.net_host.nameMatches(cap.hosts, name)) return reportDenyDst(cap.handle, dst, nw.Proto.tls);
    }
    const outfd = dst.socket() orelse return; // in the destination's family (NY-11)
    defer _ = l.close(outfd);
    setIdle(outfd, idle_ms);
    if (!dst.connect(outfd)) return;
    if (head_len > 0 and (!netbytes.move(0, head_len) or !pump2(outfd, head[0..head_len]))) return; // the peeked ClientHello
    const proto: u8 = if (cap.mode == .tls) nw.Proto.tls else nw.Proto.tcp;
    reportConnect(cap.handle, dst, name, proto);
    const bytes = copyBoth(conn, outfd, idle_ms);
    netbytes.meter.flush();
    reportClose(cap.handle, bytes);
}

/// Writes all of `buf` to `fd`; false on a short/failed write.
fn pump2(fd: l.fd_t, buf: []const u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const w = l.write(fd, buf[off..].ptr, buf.len - off);
        if (l.errno(w) != .SUCCESS or w == 0) return false;
        off += @intCast(w);
    }
    return true;
}

/// Bounds every blocking read and write on `fd` to `ms` (NY-08): `SO_RCVTIMEO` and `SO_SNDTIMEO`,
/// so a read or a write that waits that long fails (AGAIN) and the connection ends.
pub fn setIdle(fd: l.fd_t, ms: u31) void {
    const tv = l.timeval{ .sec = @intCast(ms / 1000), .usec = @intCast((ms % 1000) * 1000) };
    _ = l.setsockopt(fd, l.SOL.SOCKET, l.SO.RCVTIMEO, std.mem.asBytes(&tv), @sizeOf(l.timeval));
    _ = l.setsockopt(fd, l.SOL.SOCKET, l.SO.SNDTIMEO, std.mem.asBytes(&tv), @sizeOf(l.timeval));
}

pub const Bytes = struct { in: u64, out: u64 };

/// Copies bytes both ways between the cell connection `a` and the destination `b` until one closes
/// or no byte moves for `idle` ms (NY-08), returning the bytes moved each way (`out` is
/// cell->destination). A simple poll-and-copy; `splice` and a half-close are added with the
/// protocol work (NY-01).
pub fn copyBoth(a: l.fd_t, b: l.fd_t, idle: u31) Bytes {
    var fds = [_]l.pollfd{
        .{ .fd = a, .events = l.POLL.IN, .revents = 0 },
        .{ .fd = b, .events = l.POLL.IN, .revents = 0 },
    };
    var buf: [64 * 1024]u8 = undefined;
    var total = Bytes{ .in = 0, .out = 0 };
    while (true) {
        for (&fds) |*f| f.revents = 0;
        const rc = l.poll(&fds, 2, @intCast(idle));
        if (l.errno(rc) != .SUCCESS or rc == 0) return total; // an error, or idle for the bound
        if (fds[0].revents & l.POLL.IN != 0) {
            const m = pump(a, b, &buf, false) orelse return total;
            total.out += m;
        }
        if (fds[1].revents & l.POLL.IN != 0) {
            const m = pump(b, a, &buf, true) orelse return total;
            total.in += m;
        }
        if ((fds[0].revents | fds[1].revents) & (l.POLL.HUP | l.POLL.ERR) != 0) return total;
    }
}

/// Reads from `from` and writes all of it to `to`; the bytes moved, or null when `from` closed, an
/// error occurred, or the read would pass the cell's `net_bytes` (NY-10, counted `in` or out).
fn pump(from: l.fd_t, to: l.fd_t, buf: []u8, in: bool) ?usize {
    const n = l.read(from, buf.ptr, buf.len);
    if (l.errno(n) != .SUCCESS or n == 0) return null;
    if (!netbytes.move(if (in) n else 0, if (in) 0 else n)) return null;
    var off: usize = 0;
    while (off < n) {
        const w = l.write(to, buf[off..].ptr, n - off);
        if (l.errno(w) != .SUCCESS or w == 0) return null;
        off += w;
    }
    return n;
}

/// Reports an opened connection to the daemon (`net.connect`, NY-04): the destination address and
/// port, the protocol, the matched server name (for `tls`; empty otherwise), and the capability.
fn reportConnect(handle: u32, dst: Dst, name: []const u8, proto: u8) void {
    var dbuf: [320]u8 = undefined;
    const detail = dst.endpoint(&dbuf, proto, name) catch return;
    report(.net_connect, .allowed, handle, detail);
}

/// Reports a closed connection and its byte counts (`net.close`, NY-04).
fn reportClose(handle: u32, bytes: Bytes) void {
    var dbuf: [16]u8 = undefined;
    const detail = nw.encodeClose(&dbuf, bytes.in, bytes.out) catch return;
    report(.net_close, .allowed, handle, detail);
}

/// Reports a relay-check refusal as `net.deny` (ND-03): a connection whose destination the
/// capability allows but whose protocol check the relay refused -- a `tls` SNI that does not match
/// a capability name (or is absent), an `http-tls` check that failed, or a destination the relay
/// refuses (NY-11).
fn reportDenyDst(handle: u32, dst: Dst, proto: u8) void {
    var dbuf: [32]u8 = undefined;
    const detail = dst.endpoint(&dbuf, proto, "") catch return;
    report(.net_deny, .refused, handle, detail);
}

/// Writes one framed report to the daemon's pipe (06-network sec. 5). A frame is well under
/// `PIPE_BUF`, so this single write is atomic and concurrent copiers never interleave; a failed
/// write is dropped (the daemon has gone, the relay is about to be stopped).
fn report(kind: nw.Kind, outcome: nw.Outcome, handle: u32, detail: []const u8) void {
    var fbuf: [320]u8 = undefined;
    const frame = nw.encodeFrame(&fbuf, kind, outcome, handle, detail) catch return;
    _ = l.write(report_fd, frame.ptr, frame.len);
}

/// Reads the whole config blob from the config pipe at startup and decodes it into `caps`
/// (06-network sec. 5). On any failure the relay keeps `caps` empty: a connection then reports
/// handle 0 and a denial attributes none -- degraded but safe, never wrong.
fn loadConfig() void {
    var off: usize = 0;
    while (off < conf_raw.len) {
        const r = l.read(config_fd, conf_raw[off..].ptr, conf_raw.len - off);
        if (l.errno(r) == .INTR) continue; // a signal (no SA_RESTART); retry rather than lose config
        if (l.errno(r) != .SUCCESS) return;
        const got: usize = @intCast(r);
        if (got == 0) break;
        off += got;
    }
    var fba = std.heap.FixedBufferAllocator.init(&conf_meta);
    caps = abi.relay_conf.decode(fba.allocator(), conf_raw[0..off], &cap_store) catch &.{};
}

/// Drains the cell's NFLOG socket: each received message may hold several logged packets (ND-01).
/// For each, parse the destination, attribute it to the capability that would have allowed it, and
/// report `net.deny` -- unless the same destination and port were reported within the last second
/// (ND-02). The packet bytes come from the cell, so `denylog` bounds every read.
fn drainNflog(fd: l.fd_t) void {
    var buf: [16 * 1024]u8 = undefined;
    const r = l.recvfrom(fd, &buf, buf.len, 0, null, null);
    if (l.errno(r) != .SUCCESS) return;
    const n: usize = @intCast(r);
    var off: usize = 0;
    while (off + 16 <= n) {
        const mlen = std.mem.readInt(u32, buf[off..][0..4], .little);
        if (mlen < 16 or off + mlen > n) break;
        if (denylog.nflogPayload(buf[off .. off + mlen])) |pkt| {
            if (denylog.parsePacket(pkt)) |d| reportDeny(d);
        }
        off += (mlen + 3) & ~@as(usize, 3);
    }
}

/// Reports one denied packet as `net.deny` (ND-01), subject to the 1 s dedup. `proto` is `tcp` for
/// a TCP packet, else a marker the ledger view prints as unknown (UDP/other, NC-07).
fn reportDeny(d: denylog.Deny) void {
    if (!dedupAllow(d)) return;
    const handle = denylog.attribute(caps, &d);
    const proto: u8 = if (d.l4 == denylog.proto_tcp) nw.Proto.tcp else 0xff;
    var dbuf: [32]u8 = undefined;
    const detail = nw.encodeEndpoint(&dbuf, d.addrSlice(), d.port, proto, "") catch return;
    report(.net_deny, .refused, handle, detail);
}

const dedup_n = 64;
const max_deny_per_sec = 100;
const Recent = struct { addr: [16]u8 = std.mem.zeroes([16]u8), alen: u8 = 0, port: u16 = 0, l4: u8 = 0, ms: i64 = 0 };
var recent: [dedup_n]Recent = @splat(.{});
var recent_next: usize = 0;
var sec_start: i64 = 0;
var sec_count: u32 = 0;

/// Whether this denial should be emitted. False if the same destination, port and protocol were
/// emitted within the last second (ND-02 coalesces them; the explicit per-entry count is carried),
/// matched on the exact tuple so distinct destinations never alias. Also false once more than
/// `max_deny_per_sec` have been emitted this second: a cell sweeping ports or addresses cannot
/// otherwise drive an unbounded `net.deny` rate and so an unbounded fsync rate on the daemon's
/// ledger (every entry is synced, OV-12); the excess is dropped.
fn dedupAllow(d: denylog.Deny) bool {
    const now = nowMs();
    const a = d.addrSlice();
    for (&recent) |*e| {
        if (e.ms != 0 and now - e.ms < 1000 and e.l4 == d.l4 and e.port == d.port and
            e.alen == a.len and std.mem.eql(u8, e.addr[0..e.alen], a))
        {
            e.ms = now;
            return false;
        }
    }
    if (now - sec_start >= 1000) {
        sec_start = now;
        sec_count = 0;
    }
    if (sec_count >= max_deny_per_sec) return false;
    sec_count += 1;
    var e = &recent[recent_next];
    e.* = .{ .alen = @intCast(a.len), .port = d.port, .l4 = d.l4, .ms = now };
    @memcpy(e.addr[0..a.len], a);
    recent_next = (recent_next + 1) % dedup_n;
    return true;
}

fn nowMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

/// Reaps every exited copier without blocking and keeps `live_conns` in step, so the relay holds
/// no zombies and never counts a slot it has already freed.
fn reapChildren() void {
    var status: i32 = 0;
    while (true) {
        const r = l.waitpid(-1, &status, l.W.NOHANG);
        if (l.errno(r) != .SUCCESS or r == 0) break; // no child has exited (0) or none remain
        if (live_conns > 0) live_conns -= 1;
    }
}

/// Installs a no-op SIGCHLD handler so a copier's exit interrupts `run`'s blocking poll (EINTR);
/// the reaping is `reapChildren`, not the handler, so nothing non-async-signal-safe runs here.
fn installChildHandler() void {
    const sa = l.Sigaction{ .handler = .{ .handler = childWake }, .mask = l.sigemptyset(), .flags = 0 };
    _ = l.sigaction(l.SIG.CHLD, &sa, null);
}

fn childWake(_: l.SIG) callconv(.c) void {}

test {
    _ = @import("relay_test.zig");
    _ = @import("netbytes_test.zig");
    _ = @import("relayv6_test.zig");
    _ = @import("relaygate_test.zig");
}

//! Starting and stopping a cell's network relay (06-network sec. 1). The daemon, after a cell
//! with a `net` capability is running, forks a short-lived `zcore-worker relaysock` that enters
//! the cell's network namespace and returns one listening socket per capability (bound to the
//! relay ports the nftables redirects point at, NF-02); the daemon then forks the relay
//! (`zcored --relay`), capless, with those sockets as descriptors 3.., and it serves until the
//! cell ends (NC-01 to NC-03). The daemon is never on the data path: it only wires the sockets.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const control = @import("control.zig");
const Config = @import("config.zig").Config;
const cgroup = linux.cgroup;

const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);
const max_caps = 64;
const relaygate = @import("relaygate.zig");

/// A started relay (06-network sec. 5): its pid; `report`, the read end of the relay's report pipe
/// (the monitor reads it and ledgers each event and acts on each set-add request); and `ack_w`, the
/// write end of the ack pipe (the monitor writes a byte after a set-add worker finishes, so the
/// relay can hold a DNS answer until the resolved addresses are in the set, NR-02). The daemon owns
/// and closes `report` and `ack_w` at cell end. `leaf` is the cell's cgroup leaf the relay and its
/// copiers run in (NY-10).
pub const Relay = struct { pid: l.pid_t, report: l.fd_t, ack_w: l.fd_t, ns_user: l.fd_t, ns_net: l.fd_t, leaf: [:0]const u8 };

/// Starts the relay for a cell whose `net` capabilities are `caps` (one per relay port, in the
/// firewall's index order). The worker binds the TCP listeners, the NFLOG socket and the DNS
/// socket and passes them back; the daemon gives the relay a report pipe (relay -> daemon), a
/// config pipe (daemon -> relay) carrying `caps`, and an ack pipe (daemon -> relay). Returns the
/// relay, or null if any of that could not be set up (the cell then has no path out, fails closed).
/// `net_bytes` is the cell's bound the relay holds (NY-10), null when the profile sets none.
pub fn start(arena: std.mem.Allocator, cfg: Config, cell: *cgroup.Cell, caps: []const abi.relay_conf.Cap, net_bytes: ?u64) ?Relay {
    const cell_pid = cell.initPid(arena) orelse return null; // waiting before step 8 (NY-12)
    const n = @min(caps.len, max_caps);
    // n IPv4 and n IPv6 listeners (NF-02), NFLOG, DNS, then the cell's user and net handles (NR-02).
    const nl = 2 * n;
    var recv: [2 * max_caps + 4]l.fd_t = undefined;
    if (!makeSockets(cfg.worker_path, cell_pid, n, recv[0 .. nl + 4])) return null;
    const ns_user = recv[nl + 2];
    const ns_net = recv[nl + 3];
    defer for (recv[0 .. nl + 2]) |fd| { // the sockets are placed into the relay; the ns handles are kept
        _ = l.close(fd);
    };
    // Keep the ns handles only on success; any early return below must not leak them (they pin the
    // cell's user and net namespaces open in the long-lived daemon).
    var keep_ns = false;
    defer if (!keep_ns) {
        _ = l.close(ns_user);
        _ = l.close(ns_net);
    };
    const blob = abi.relay_conf.encode(arena.alloc(u8, 128 * 1024) catch return null, caps[0..n]) catch return null;
    var rp: [2]l.fd_t = undefined; // report: [0] daemon reads, [1] relay writes
    var cp: [2]l.fd_t = undefined; // config: [0] relay reads, [1] daemon writes
    var ap: [2]l.fd_t = undefined; // ack:    [0] relay reads, [1] daemon writes
    if (l.errno(l.pipe2(&rp, .{ .CLOEXEC = true })) != .SUCCESS) return null;
    if (l.errno(l.pipe2(&cp, .{ .CLOEXEC = true })) != .SUCCESS) {
        closePair(rp);
        return null;
    }
    if (l.errno(l.pipe2(&ap, .{ .CLOEXEC = true })) != .SUCCESS) {
        closePair(rp);
        closePair(cp);
        return null;
    }
    // Source descriptors placed at 3 (report write), 4 (config read), 5 (ack read), then 6.. .
    var srcs: [3 + 2 * max_caps + 2]l.fd_t = undefined;
    srcs[0] = rp[1];
    srcs[1] = cp[0];
    srcs[2] = ap[0];
    for (recv[0 .. nl + 2], 0..) |fd, i| srcs[3 + i] = fd;
    const pid = spawnRelay(arena, srcs[0 .. 3 + nl + 2], n, net_bytes, cell.relay) orelse {
        closePair(rp);
        closePair(cp);
        closePair(ap);
        return null; // the `keep_ns` defer closes the ns handles
    };
    keep_ns = true; // the relay is up; the daemon keeps the ns handles for the cell's life
    _ = l.close(rp[1]); // the write end lives in the relay now
    _ = l.close(cp[0]);
    _ = l.close(ap[0]);
    control.writeAll(cp[1], blob) catch {}; // the relay drains it at startup; the blob is bounded
    _ = l.close(cp[1]);
    const r: Relay = .{ .pid = pid, .report = rp[0], .ack_w = ap[1], .ns_user = ns_user, .ns_net = ns_net, .leaf = cell.relay };
    // The relay's first frame says it holds its sockets and its configuration (NY-12); its end
    // before that (it could not enter its leaf, or died) is end of file here.
    if (!relaygate.awaitReady(r.report)) {
        end(r);
        return null;
    }
    return r;
}

/// Stops the relay (SIGKILL) and reaps it, at cell end (also closes every connection it held, as
/// its children die with it).
pub fn stop(pid: l.pid_t) void {
    if (pid <= 0) return;
    _ = l.kill(pid, l.SIG.KILL);
    var status: i32 = 0;
    while (l.errno(l.waitpid(pid, &status, 0)) == .INTR) {}
}

/// Stops the relay and every copier in its leaf, and closes the daemon's end of its report pipe, at
/// cell end. A no-op for a cell with no relay (`null`).
pub fn end(relay: ?Relay) void {
    const r = relay orelse return;
    killLeaf(r.leaf);
    stop(r.pid);
    _ = l.close(r.report);
    _ = l.close(r.ack_w);
    _ = l.close(r.ns_user);
    _ = l.close(r.ns_net);
}

/// Kills every process in the relay's leaf (`cgroup.kill`): the copiers are the relay's children
/// and do not end with it.
fn killLeaf(leaf: [:0]const u8) void {
    var pb: [512]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "{s}/cgroup.kill", .{leaf}, 0) catch return;
    const fd = l.open(path.ptr, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.write(@intCast(fd), "1", 1);
    _ = l.close(@intCast(fd));
}

/// Forks `zcore-worker relaysock <cell pid> <n>` with a socketpair, waits for it, and receives the
/// `2n` listening descriptors and the rest it created in the cell's network namespace. True on success.
fn makeSockets(worker_path: [:0]const u8, cell_pid: l.pid_t, n: usize, out: []l.fd_t) bool {
    var sp: [2]l.fd_t = undefined;
    if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &sp)) != .SUCCESS) return false;
    var pbuf: [16]u8 = undefined;
    var nbuf: [8]u8 = undefined;
    const pid_s = std.fmt.bufPrintSentinel(&pbuf, "{d}", .{cell_pid}, 0) catch return false;
    const n_s = std.fmt.bufPrintSentinel(&nbuf, "{d}", .{n}, 0) catch return false;
    const argv = [_:null]?[*:0]const u8{ worker_path.ptr, "relaysock", pid_s.ptr, n_s.ptr };
    const envp = [_:null]?[*:0]const u8{};
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) {
        closePair(sp);
        return false;
    }
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        _ = l.dup2(sp[1], 3);
        linux.closeFrom(4);
        _ = l.execve(worker_path.ptr, &argv, &envp);
        l.exit(127);
    }
    _ = l.close(sp[1]);
    defer _ = l.close(sp[0]);
    if (waitExit(@intCast(fr)) != 0) return false;
    return recvFds(sp[0], out.len, out); // 2n TCP sockets, the NFLOG and DNS sockets, the handles
}

/// Forks the relay (`/proc/self/exe --relay <count>`, the daemon's own capless executable) with
/// `srcs` placed at descriptors 3.. in order: the report pipe (3), config pipe (4), ack pipe (5),
/// then the `2 * count` TCP listeners (IPv4, then IPv6), the NFLOG socket and the DNS socket (6..). The handles and ports
/// come over the config pipe, not argv; the `net_bytes` bound (`-` when unset) follows the count.
/// The child enters the cell's leaf `leaf` before it executes, or exits (fails closed, NY-10).
/// Returns its pid, or null on a fork failure.
fn spawnRelay(arena: std.mem.Allocator, srcs: []const l.fd_t, count: usize, net_bytes: ?u64, leaf: [:0]const u8) ?l.pid_t {
    const n_s = std.fmt.allocPrintSentinel(arena, "{d}", .{count}, 0) catch return null;
    const b_s = (if (net_bytes) |b| std.fmt.allocPrintSentinel(arena, "{d}", .{b}, 0) else std.fmt.allocPrintSentinel(arena, "-", .{}, 0)) catch return null;
    const procs = std.fmt.allocPrintSentinel(arena, "{s}/cgroup.procs", .{leaf}, 0) catch return null;
    const argv = [_:null]?[*:0]const u8{ "zcored", "--relay", n_s.ptr, b_s.ptr };
    const envp = [_:null]?[*:0]const u8{};
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) return null;
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        const pf = l.open(procs.ptr, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
        if (l.errno(pf) != .SUCCESS) l.exit(127);
        if (l.errno(l.write(@intCast(pf), "0", 1)) != .SUCCESS) l.exit(127);
        _ = l.close(@intCast(pf));
        placeFds(srcs);
        _ = l.execve("/proc/self/exe", &argv, &envp);
        l.exit(127);
    }
    return @intCast(fr);
}

/// Places `srcs[i]` at descriptor `3 + i` in the forked child, clobber-free: each source is first
/// relocated above the final range with `F_DUPFD_CLOEXEC` and its original closed, so no `dup2`
/// into a final can overwrite a source not yet moved. The relocated copies are close-on-exec, so
/// they vanish at `execve`; `closeFrom` drops any other inherited descriptor.
fn placeFds(srcs: []const l.fd_t) void {
    const base: l.fd_t = @intCast(3 + srcs.len); // above every final target (3 .. 2+srcs.len)
    // The report, config and ack pipes plus the most received sockets `start` passes at the
    // `max_caps` clamp -- the two TCP listeners of each capability, the NFLOG socket and the DNS
    // socket (`2 * max_caps + 2`).
    var tmp: [3 + 2 * max_caps + 2]l.fd_t = undefined;
    for (srcs, 0..) |fd, i| tmp[i] = dupHigh(fd, base);
    for (srcs, 0..) |_, i| _ = l.dup2(tmp[i], @intCast(3 + i));
    linux.closeFrom(base);
}

/// Duplicates `fd` to the lowest free descriptor at or above `min` (close-on-exec) and closes the
/// original, so the copy is clear of the final range and cannot be clobbered while finals are set.
fn dupHigh(fd: l.fd_t, min: l.fd_t) l.fd_t {
    const r = l.fcntl(fd, l.F.DUPFD_CLOEXEC, @as(usize, @intCast(min)));
    _ = l.close(fd);
    return if (l.errno(r) == .SUCCESS) @intCast(r) else fd;
}

/// Receives `n` descriptors sent as `SCM_RIGHTS` over `sock` (the relay-socket worker's reply).
fn recvFds(sock: l.fd_t, n: usize, out: []l.fd_t) bool {
    var byte: [1]u8 = undefined;
    var iov = [_]std.posix.iovec{.{ .base = &byte, .len = 1 }};
    var cbuf: [cmsg_hdr + (2 * max_caps + 4) * @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    var msg = l.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    const rc = l.recvmsg(sock, &msg, l.MSG.CMSG_CLOEXEC);
    if (l.errno(rc) != .SUCCESS or rc == 0 or msg.controllen < cmsg_hdr) return false;
    const ch: *const l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    if (ch.level != l.SOL.SOCKET or ch.type != 0x01) return false; // SCM_RIGHTS
    const data: [*]const u8 = @as([*]const u8, @ptrCast(&cbuf)) + cmsg_hdr;
    const got = @min((ch.len -| cmsg_hdr) / @sizeOf(l.fd_t), 2 * max_caps + 4);
    const fds: [*]align(1) const l.fd_t = @ptrCast(data);
    // Exactly the descriptors asked for, the message whole; otherwise every one received is closed.
    if (got != n or msg.flags & l.MSG.CTRUNC != 0 or ch.len != cmsg_hdr + n * @sizeOf(l.fd_t)) {
        for (0..got) |i| _ = l.close(fds[i]);
        return false;
    }
    for (0..n) |i| out[i] = fds[i];
    return true;
}

fn closePair(sp: [2]l.fd_t) void {
    _ = l.close(sp[0]);
    _ = l.close(sp[1]);
}

fn waitExit(pid: l.pid_t) u8 {
    var status: i32 = 0;
    while (true) {
        const rc = l.waitpid(pid, &status, 0);
        if (l.errno(rc) == .INTR) continue;
        if (l.errno(rc) != .SUCCESS) return 1;
        break;
    }
    const s: u32 = @bitCast(status);
    if (l.W.IFEXITED(s)) return l.W.EXITSTATUS(s);
    return 1;
}

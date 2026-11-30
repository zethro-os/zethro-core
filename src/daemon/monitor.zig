//! The monitor loop of one cell incarnation (02-cells BE-01/BE-02): it enforces the wall budget
//! and serves the cell's per-cell socket (HD-01) and the ops handed to its run (a `revoke`, `snap`
//! or `rollback` while the cell runs, 10-interfaces CM-11) until the worker exits, then reports how the cell ended. The
//! command's output goes straight to the client over the pipe it was handed (SP-05), not through
//! here. The worker's exit wakes the loop at once through a `pidfd`; the socket is served without
//! ever blocking, so the wall budget always fires (OV-11). Split from `main.zig` for the file
//! line budget (CS-04); `main.zig`'s `runIncarnations` calls `run` once per incarnation.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const cellsock = @import("cellsock.zig");
const revoke = @import("revoke.zig");
const caps = @import("caps.zig");
const secrets = @import("secrets.zig");
const gwreport = @import("gatewayreport.zig");
const Ledger = @import("ledger.zig").Ledger;
const denials = @import("denials.zig");
const trace = @import("trace.zig");
const denyset = @import("denyset.zig");
const netbytes = @import("netbytes.zig");
const subcells = @import("subcells.zig");
const runs = @import("runs.zig");

/// A monotonic clock in milliseconds, for the wall budget (BE-02) and the ledger seal tick.
pub fn nowMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

/// Reaps a worker the daemon is giving up on, so it leaves no zombie.
pub fn reap(pid: l.pid_t) void {
    var status: i32 = 0;
    while (l.errno(l.waitpid(pid, &status, 0)) == .INTR) {}
}

/// Stops a cell on budget exhaustion (BE-01): `cgroup.kill` removes every process, and a direct
/// `SIGKILL` to the worker is a backstop so its pipe reaches end of file and it is reaped.
pub fn stopCell(arena: std.mem.Allocator, cell: *linux.cgroup.Cell, worker_pid: l.pid_t) void {
    cell.kill(arena);
    trace.emit(.cgroup_event, @intCast(worker_pid), 0);
    _ = l.kill(worker_pid, l.SIG.KILL);
}

/// The host's stop of the daemon (11-packaging US-04): `flag` is set by the stop signal, `done`
/// once the monitor has stopped the cell for it, so its end records `stop:host`.
pub const Host = struct {
    flag: ?*const std.atomic.Value(bool) = null,
    done: bool = false,
    /// When the stop signal arrived (monotonic ms, set by the handler); the deadline counts from it.
    at: ?*const std.atomic.Value(i64) = null,

    /// The unit's stop timeout (`TimeoutStopSec=10` of `zcored.service`) less 2 s: what the
    /// capture at the end of a cell the stop ended may take (US-04).
    pub const capture_ms: i64 = 10_000 - 2_000;

    /// Marks the cell stopped by the host now.
    pub fn latch(self: *Host) void {
        self.done = true;
    }

    /// The capture's deadline: none until the stop signal arrived, then 8 s from it, whatever
    /// ended the cell (US-04).
    pub fn captureDeadline(self: *const Host) ?i64 {
        const flag = self.flag orelse return null;
        if (!flag.load(.seq_cst)) return null;
        return (if (self.at) |a| a.load(.seq_cst) else nowMs()) + capture_ms;
    }

    /// True once, when the host's stop is the first cause to stop the cell (CL-05): the caller
    /// then stops it. `killed` says a budget already stopped it.
    pub fn stopNow(self: *Host, killed: bool) bool {
        const flag = self.flag orelse return false;
        if (self.done or killed or !flag.load(.seq_cst)) return false;
        self.latch();
        return true;
    }
};

/// Runs the monitor for one incarnation; `base` is the cgroup and serving arena. Returns how the
/// cell ended, or -- when `rev.rollback_to` was set by a `rollback` op -- returns promptly without
/// reaping the worker, so the caller rolls the cell back and builds it again (the worker is still
/// alive; the caller stops and reaps it).
const poll_cap_ms: i32 = 1000; // a wake floor so exits/connections stay prompt without the pidfd

/// The poll timeout for this loop turn: the time left to the wall deadline (capped), or -- once the
/// deadline has passed -- stops the cell, marks `killed`, and returns the floor (BE-02).
fn wallTimeout(deadline: i64, killed: *bool, base: std.mem.Allocator, cell: *linux.cgroup.Cell, pid: l.pid_t) i32 {
    if (killed.*) return poll_cap_ms;
    const rem = deadline - nowMs();
    if (rem > 0) return @intCast(@min(@as(i64, poll_cap_ms), rem));
    stopCell(base, cell, pid);
    killed.* = true;
    return poll_cap_ms;
}

pub fn run(base: std.mem.Allocator, cell: *linux.cgroup.Cell, wall_secs: u32, pid: l.pid_t, listener: l.fd_t, cell_id: abi.cap.CellId, tables: *caps.Tables, ledger: *Ledger, live: *runs.Live, rev: *revoke.Server, relay: RelayIo, store: *const secrets.Store, cell_uid: u32, gateway: gwreport.Io, deny: []denials.Listener, host: *Host, tree: *subcells.Tree) abi.RunResult {
    const pidfd = openPidfd(pid);
    defer if (pidfd >= 0) {
        _ = l.close(pidfd);
    };
    const deadline = nowMs() + @as(i64, wall_secs) * 1000;
    var killed_wall = false;
    var killed_budget = false;
    var conns: cellsock.ConnSet = .{};
    defer conns.closeAll();
    var status: i32 = 0;
    var rr = RelayReader{};
    var rctx = RelayCtx{ .ledger = ledger, .cell_id = cell_id.id, .tables = tables, .cid = cell_id, .worker_path = relay.worker_path, .ack_w = relay.ack_w, .ns_user = relay.ns_user, .ns_net = relay.ns_net };
    const gr = rev.gwReader(gateway); // the server's, so `top` shows what it charged (CM-08)
    while (true) {
        ledger.tick(nowMs()); // the 60 s/4 MiB seal triggers for the running cell's segment (LS-01)
        const timeout_ms = wallTimeout(deadline, &killed_wall, base, cell, pid);
        var pfds: [5 + cellsock.max_conns + denyset.max_listeners + tree_fds]l.pollfd = undefined;
        const nc = fillPoll(&pfds, pidfd, listener, live.wake, &conns);
        const relay_idx = 3 + nc;
        const watch_relay = relay.report >= 0 and !rr.done;
        if (watch_relay) pfds[relay_idx] = .{ .fd = relay.report, .events = l.POLL.IN, .revents = 0 };
        const gw_idx = relay_idx + @intFromBool(watch_relay);
        const watch_gw = gateway.report >= 0 and !gr.done;
        if (watch_gw) pfds[gw_idx] = .{ .fd = gateway.report, .events = l.POLL.IN, .revents = 0 };
        const np = gw_idx + @intFromBool(watch_gw);
        const nx = fillExtra(pfds[np..], deny, tree); // seccomp listeners (SF-02), the sub-cells (DL-22)
        const pr = pollUnlocked(pfds[0 .. np + nx.nd + nx.nt], timeout_ms);
        const e = l.errno(pr);
        if (e != .SUCCESS and e != .INTR) { // a genuine poll() failure: stop, reap, report failure
            stopCell(base, cell, pid);
            reap(pid);
            return .worker_failed;
        }
        serveExtra(pfds[np..], nx, deny, tree, ledger);
        if (e == .SUCCESS and pr > 0) {
            serveReady(&pfds, nc, &conns, rev, listener, live, base, cell_id, tables, cell, pid, store, ledger, cell_uid, tree);
            if (watch_relay and pfds[relay_idx].revents & (l.POLL.IN | l.POLL.HUP) != 0) rr.drain(relay.report, &rctx);
            if (watch_gw and pfds[gw_idx].revents & (l.POLL.IN | l.POLL.HUP) != 0) gr.drain(ledger, tables, cell_id);
        }
        if ((gr.exhausted != null or rctx.net_out or quotaOut(deny) != null) and !killed_budget) {
            stopCell(base, cell, pid);
            killed_budget = true;
        }
        if (rev.rollback_to != null) return .worker_failed; // the caller rolls back and rebuilds
        const rc = l.waitpid(pid, &status, l.W.NOHANG); // non-blocking; the pidfd woke us at exit
        if (l.errno(rc) == .SUCCESS and @as(l.pid_t, @intCast(rc)) == pid) break;
        if (host.stopNow(killed_wall or killed_budget)) stopCell(base, cell, pid); // after an exit (CL-05, US-04)
    }

    if (cell.oomKilled(base)) return .{ .budget = .memory };
    if (gr.exhausted orelse netOut(&rr, relay.report, &rctx) orelse
        quotaOut(deny)) |dim| return .{ .budget = dim };
    if (killed_wall) return .{ .budget = .wall };
    const s: u32 = @bitCast(status);
    if (l.W.IFEXITED(s)) return .{ .exited = l.W.EXITSTATUS(s) };
    if (l.W.IFSIGNALED(s)) return .{ .signalled = @truncate(@backingInt(l.W.TERMSIG(s))) };
    return .worker_failed;
}

/// The loop's wait: the other runs go on while this one waits (01-overview OV-15).
fn pollUnlocked(pfds: []l.pollfd, timeout_ms: i32) usize {
    const held = runs.release();
    defer runs.relock(held);
    return l.poll(pfds.ptr, @intCast(pfds.len), timeout_ms);
}

/// `quota` when a listener's cell passed its quota of refused calls (03-capabilities BU-05).
fn quotaOut(deny: []const denials.Listener) ?abi.Budget {
    for (deny) |d| if (d.over_quota) return .quota;
    return null;
}

/// The poll entries beyond the cell's own: the seccomp listeners of the cell and its server cells
/// (SF-02), then the epoll set of the run's sub-cells (02-cells DL-22).
const tree_fds = 1;
const Extra = struct { nd: usize, nt: usize };

fn fillExtra(out: []l.pollfd, deny: []denials.Listener, tree: *subcells.Tree) Extra {
    const nd = denyset.fillPoll(deny, out);
    return .{ .nd = nd, .nt = tree.fillPoll(out[nd..]) };
}

/// The turn's listeners are served before its requests: a `snap` may finish a check, and
/// nothing this turn polled for a listener is used after it (05-snapshots SN-13).
fn serveExtra(pfds: []l.pollfd, nx: Extra, deny: []denials.Listener, tree: *subcells.Tree, ledger: *Ledger) void {
    denyset.serve(deny, pfds[0..nx.nd], ledger, nowMs());
    tree.serve(pfds[nx.nd..][0..nx.nt]);
}

/// Builds the monitor poll set: [0] the worker `pidfd`, [1] the per-cell listener, [2] the run's
/// wake, a mail handed to it (10-interfaces CM-11), then [3..] the per-cell connections. Returns
/// how many connections.
fn fillPoll(pfds: []l.pollfd, pidfd: l.fd_t, listener: l.fd_t, wake: l.fd_t, conns: *cellsock.ConnSet) usize {
    pfds[0] = .{ .fd = pidfd, .events = l.POLL.IN, .revents = 0 };
    pfds[1] = .{ .fd = listener, .events = l.POLL.IN, .revents = 0 };
    pfds[2] = .{ .fd = wake, .events = l.POLL.IN, .revents = 0 };
    return conns.fillPoll(pfds[3..]);
}

/// Services the connections that polled ready and accepts a new one on each listener. If a strict
/// capability was revoked, stops the cell (RV-02): not a budget end, so the result stays the kill
/// status, not `.wall`.
fn serveReady(pfds: []l.pollfd, nc: usize, conns: *cellsock.ConnSet, rev: *revoke.Server, listener: l.fd_t, live: *runs.Live, base: std.mem.Allocator, cell_id: abi.cap.CellId, tables: *caps.Tables, cell: *linux.cgroup.Cell, pid: l.pid_t, store: *const secrets.Store, ledger: *Ledger, cell_uid: u32, tree: *subcells.Tree) void {
    conns.serviceReady(pfds[3 .. 3 + nc], base, cell_id, tables, store, ledger, cell_uid, tree); // a `spawn` to the tree
    if (pfds[1].revents & l.POLL.IN != 0) conns.acceptOne(listener);
    if (pfds[2].revents & l.POLL.IN != 0) live.serveMail(rev);
    if (rev.stop) {
        stopCell(base, cell, pid);
        rev.stop = false; // stopped once; the worker exit ends the loop
    }
}

/// The relay's pipes and the data the monitor needs to serve its requests: `report` to read, the
/// worker binary and the cell's captured user/net namespace handles to spawn an `nftadd` worker,
/// and `ack_w` to confirm a set-add (NR-02).
pub const RelayIo = struct {
    report: l.fd_t = -1,
    ack_w: l.fd_t = -1,
    ns_user: l.fd_t = -1,
    ns_net: l.fd_t = -1,
    worker_path: [:0]const u8 = "",
};

const RelayCtx = struct {
    ledger: *Ledger,
    cell_id: u64,
    /// The table and cell whose budget record the relay's byte reports are charged to (NY-10),
    /// looked up per report: the table may grow and move its records.
    tables: *caps.Tables,
    cid: abi.cap.CellId,
    /// Set when a report passed the record or the relay said its bound was reached.
    net_out: bool = false,
    worker_path: [:0]const u8,
    ack_w: l.fd_t,
    ns_user: l.fd_t,
    ns_net: l.fd_t,
};

/// Reads the relay's report pipe (06-network sec. 5): a net event becomes a ledger entry on the
/// cell's stream, and a set-add control frame (NR-02) is served by adding the resolved addresses to
/// the cell's nft set. A buffer carries a partial frame between wake-ups; one read per ready event
/// never blocks the monitor, and the relay writes whole frames (each well under `PIPE_BUF`).
const RelayReader = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,
    done: bool = false,

    fn drain(self: *RelayReader, fd: l.fd_t, ctx: *RelayCtx) void {
        if (self.len == self.buf.len) self.len = 0; // a frame longer than the buffer: resync (cannot occur)
        const r = l.read(fd, self.buf[self.len..].ptr, self.buf.len - self.len);
        if (l.errno(r) != .SUCCESS) return;
        if (r == 0) {
            self.done = true; // the relay closed its end; stop watching it
            return;
        }
        self.len += r;
        var off: usize = 0;
        while (abi.net_wire.decodeFrame(self.buf[off..self.len])) |dec| {
            serveFrame(ctx, dec.frame);
            off += dec.consumed;
        }
        if (off > 0) {
            std.mem.copyForwards(u8, self.buf[0 .. self.len - off], self.buf[off..self.len]);
            self.len -= off;
        }
    }
};

/// After the worker's exit, reads what the relay reported and is still in its pipe (bounded), so a
/// report of exhaustion that lost the race with the exit still names the cause (NY-10).
fn netOut(rr: *RelayReader, fd: l.fd_t, ctx: *RelayCtx) ?abi.Budget {
    var i: usize = 0;
    while (fd >= 0 and !rr.done and i < 256) : (i += 1) {
        var p = [_]l.pollfd{.{ .fd = fd, .events = l.POLL.IN, .revents = 0 }};
        const r = l.poll(&p, 1, 0);
        if (l.errno(r) != .SUCCESS or r == 0) break;
        rr.drain(fd, ctx);
    }
    return if (ctx.net_out) .net_bytes else null;
}

/// Acts on one relay frame: a set-add request runs the privileged `nftadd` worker and acks it; a
/// bytes report is charged to `net_bytes` (NY-10); a net event becomes a ledger entry; any other kind is dropped (the daemon never lets a malformed
/// report write an arbitrary ledger entry or do anything else).
fn serveFrame(ctx: *RelayCtx, frame: abi.net_wire.Frame) void {
    if (frame.kind_raw == abi.net_wire.kind_set_add) return setAdd(ctx, frame);
    if (frame.kind_raw == abi.net_wire.kind_bytes) {
        if (netbytes.chargeFrame(gwreport.budgetOf(ctx.tables, ctx.cid), frame)) ctx.net_out = true;
        return;
    }
    if (!abi.net_wire.isNetKind(frame.kind_raw)) return;
    const kind: abi.LedgerKind = @fromBackingInt(@intCast(frame.kind_raw));
    const outcome = std.enums.fromInt(abi.LedgerOutcome, frame.outcome_raw) orelse abi.LedgerOutcome.allowed;
    ctx.ledger.netEvent(ctx.cell_id, kind, outcome, frame.handle, frame.detail);
}

/// Serves a set-add request (NR-02): runs `zcore-worker nftadd` to add the resolved addresses to
/// capability `frame.handle`'s nft set in the cell netns, then acks the relay unconditionally (so
/// the relay never blocks waiting for an ack; if the worker failed the name is simply not
/// connectable, which fails closed).
fn setAdd(ctx: *RelayCtx, frame: abi.net_wire.Frame) void {
    defer {
        var b = [_]u8{0};
        _ = l.write(ctx.ack_w, &b, 1);
    }
    var addr_store: [8][]const u8 = undefined;
    const sa = abi.net_wire.decodeSetAdd(frame.detail, &addr_store) orelse return;
    spawnNftAdd(ctx, frame.handle, sa);
}

/// Forks `zcore-worker nftadd <index> <ttl> <addr>...` with the cell's captured user and net
/// namespace handles on descriptors 3 and 4, and waits for it (bounded: it enters two namespaces
/// and runs `nft` once). The handles were opened at cell start, so the worker needs no mid-run
/// `/proc/<pid>/ns` access; the address texts are the relay's, formatted from resolved bytes
/// (SC-05).
fn spawnNftAdd(ctx: *RelayCtx, index: u32, sa: abi.net_wire.SetAdd) void {
    var argv: [4 + 8:null]?[*:0]const u8 = undefined;
    var ibuf: [12]u8 = undefined;
    var tbuf: [8]u8 = undefined;
    argv[0] = ctx.worker_path.ptr;
    argv[1] = "nftadd";
    argv[2] = (std.fmt.bufPrintSentinel(&ibuf, "{d}", .{index}, 0) catch return).ptr;
    argv[3] = (std.fmt.bufPrintSentinel(&tbuf, "{d}", .{sa.ttl}, 0) catch return).ptr;
    var zstore: [8][46]u8 = undefined;
    const n = @min(sa.addrs.len, 8);
    for (0..n) |i| argv[4 + i] = (std.fmt.bufPrintSentinel(&zstore[i], "{s}", .{sa.addrs[i]}, 0) catch return).ptr;
    argv[4 + n] = null;
    const envp = [_:null]?[*:0]const u8{};
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) return;
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        _ = l.dup2(ctx.ns_user, 3);
        _ = l.dup2(ctx.ns_net, 4);
        linux.closeFrom(5);
        _ = l.execve(ctx.worker_path.ptr, &argv, &envp);
        l.exit(127);
    }
    reap(@intCast(fr));
}

/// A `pidfd` for `pid`, readable the instant the process exits, or -1 if it could not be
/// opened (then the monitor falls back to its bounded poll timeout to notice the exit).
fn openPidfd(pid: l.pid_t) l.fd_t {
    const rc = l.pidfd_open(pid, 0);
    return if (l.errno(rc) == .SUCCESS) @intCast(rc) else -1;
}

test "the host's stop stops the cell once, unless a budget stopped it first (US-04, CL-05)" {
    var flag = std.atomic.Value(bool).init(false);
    var h = Host{ .flag = &flag };
    try std.testing.expect(!h.stopNow(false));
    flag.store(true, .seq_cst);
    try std.testing.expect(h.stopNow(false));
    try std.testing.expect(h.done);
    try std.testing.expect(!h.stopNow(false));
    var after = Host{ .flag = &flag };
    try std.testing.expect(!after.stopNow(true));
    try std.testing.expect(!after.done);
    var none = Host{};
    try std.testing.expect(!none.stopNow(false));
}

test "the capture's deadline counts from the stop signal, the stop timeout less 2 s (US-04)" {
    var flag = std.atomic.Value(bool).init(false);
    var at = std.atomic.Value(i64).init(0);
    var h = Host{ .flag = &flag, .at = &at };
    try std.testing.expectEqual(@as(?i64, null), h.captureDeadline());
    at.store(5000, .seq_cst);
    flag.store(true, .seq_cst);
    try std.testing.expectEqual(@as(?i64, 13000), h.captureDeadline()); // even before the latch
    try std.testing.expect(h.stopNow(false));
    try std.testing.expectEqual(@as(?i64, 13000), h.captureDeadline());
    var none = Host{};
    none.latch();
    try std.testing.expectEqual(@as(?i64, null), none.captureDeadline());
}

test "any listener past its quota stops the run with budget:quota, a server cell's too (BU-05)" {
    const one = denials.Listener.init(1, -1, 8, 8, 8, "", null, false);
    var d = [_]denials.Listener{ one, one };
    try std.testing.expectEqual(@as(?abi.Budget, null), quotaOut(&d));
    d[1].over_quota = true;
    try std.testing.expectEqual(@as(?abi.Budget, .quota), quotaOut(&d));
}

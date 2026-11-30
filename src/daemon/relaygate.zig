//! The daemon's side of the relay's order (06-network NY-12). A cell with a `net` capability
//! writes `w` on its return channel before step 8 and waits; the daemon then starts the relay,
//! reads the relay's ready frame on its report pipe, and writes `g`, so the cell's command never
//! runs before its relay listens. Readiness is waited on descriptors, never on a time: a cell or a
//! relay that ends first closes its end and the read returns, and the run fails. The wait for the
//! cell is bounded only by its own wall time and by a stop of the daemon, so a hung cell cannot
//! hold the daemon.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const nw = abi.net_wire;
const linux = @import("linux");
const relaystart = @import("relaystart.zig");
const mon = @import("monitor.zig");
const control = @import("control.zig");

/// Why the cell's wait was not read.
pub const Wait = enum { ok, ended, other_byte, wall, stopped };

/// Reads the cell's wait within its wall time (`wall_secs`, 0 for none) and while `stop` is not
/// set: `ok` on `w`; otherwise why not.
pub fn awaitCell(ret: l.fd_t, wall_secs: u32, stop: ?*const std.atomic.Value(bool)) Wait {
    const deadline: i64 = if (wall_secs == 0) -1 else mon.nowMs() + @as(i64, wall_secs) * 1000;
    while (true) {
        if (stop) |st| if (st.load(.seq_cst)) return .stopped;
        const left: i64 = if (deadline < 0) -1 else deadline - mon.nowMs();
        if (deadline >= 0 and left <= 0) return .wall;
        var p = [_]l.pollfd{.{ .fd = ret, .events = l.POLL.IN, .revents = 0 }};
        const held = @import("runs.zig").release(); // the other runs go on while it builds (OV-15)
        const rc = l.poll(&p, 1, @intCast(if (left < 0) 1_000 else @min(left, 1_000))); // a signal may land elsewhere
        @import("runs.zig").relock(held);
        if (l.errno(rc) == .INTR or rc == 0) continue; // the stop flag is read each second
        var b: [1]u8 = undefined;
        if (!readFull(ret, &b)) return .ended;
        return if (b[0] == nw.gate_wait) .ok else .other_byte;
    }
}

/// Lets the cell go on.
pub fn release(ret: l.fd_t) bool {
    return l.write(ret, &[_]u8{nw.gate_go}, 1) == 1;
}

/// The relay's ready frame (no handle, no detail).
pub fn readyFrame(buf: []u8) nw.Error![]u8 {
    return nw.encodeFrameRaw(buf, nw.kind_ready, 0, 0, "");
}

/// Sent by the relay once it holds its sockets and its configuration, before its first poll.
pub fn sendReady(report_fd: l.fd_t) void {
    var fb: [32]u8 = undefined;
    const f = readyFrame(&fb) catch return;
    _ = l.write(report_fd, f.ptr, f.len);
}

/// Reads the relay's first frame, which must be its ready frame; false at the pipe's end.
pub fn awaitReady(report: l.fd_t) bool {
    var want: [32]u8 = undefined;
    const f = readyFrame(&want) catch return false;
    var got: [32]u8 = undefined;
    return readFull(report, got[0..f.len]) and std.mem.eql(u8, got[0..f.len], f);
}

/// The relay of a net cell, started in order (NY-12): the cell's wait read on its return channel
/// (its process 1 is then in the cell's cgroup and can still share its namespaces), the relay
/// started and its readiness read, then the go-ahead written. Null for a cell with no `net`
/// capability. On any failure the cell is given up (`abandon`) and `error.NotReady` returned: the
/// client has its answer and the ledger its end entry. `run` holds the daemon's state of the run:
/// `cfg`, `plan`, `spawn`, `out_read`, `wall_secs`, `stop`, `client`, `rid`, `ledger`, `id`, `deny`.
pub fn start(arena: std.mem.Allocator, cell: *linux.cgroup.Cell, run: anytype) error{NotReady}!?relaystart.Relay {
    if (run.plan.net_caps == 0) return null;
    var host_stop = false; // the wait ended by the host's stop, not by a failure (US-04)
    errdefer abandon(arena, cell, run, host_stop);
    const ret = run.spawn.deny_return;
    const w = awaitCell(ret, run.wall_secs, run.stop);
    host_stop = w == .stopped;
    if (w != .ok) return fail(@tagName(w));
    const r = relaystart.start(arena, run.cfg, cell, run.plan.net_cfg, run.plan.net_bytes) orelse return fail("the relay did not come up");
    @import("trace.zig").emit(.relay_started, @intCast(r.pid), 0);
    if (!release(ret)) {
        relaystart.end(r);
        return fail("the cell ended before its relay was ready");
    }
    return r;
}

/// Gives up a cell whose relay did not come up: the daemon's copies of its output and gateway
/// descriptors closed, the cell stopped and its worker reaped, its seccomp listeners ended before
/// its end entry, and the client answered as for a failed build.
fn abandon(arena: std.mem.Allocator, cell: *linux.cgroup.Cell, run: anytype, host_stop: bool) void {
    _ = l.close(run.out_read);
    if (run.spawn.gateway_listen >= 0) _ = l.close(run.spawn.gateway_listen);
    mon.stopCell(arena, cell, run.spawn.pid);
    mon.reap(run.spawn.pid);
    run.deny.endAll(run.ledger, mon.nowMs());
    var buf: [32]u8 = undefined;
    run.ledger.endedAs(run.id, @import("endcause.zig").of(.worker_failed, host_stop, &buf));
    control.sendErr(arena, run.client, run.rid, .unavailable, "cell could not be built");
}

fn fail(why: []const u8) error{NotReady} {
    std.debug.print("zcored: a net cell's relay order failed: {s} (06-network NY-12)\n", .{why});
    return error.NotReady;
}

fn readFull(fd: l.fd_t, buf: []u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const r = l.read(fd, buf[off..].ptr, buf.len - off);
        if (l.errno(r) == .INTR) continue;
        if (l.errno(r) != .SUCCESS or r == 0) return false;
        off += r;
    }
    return true;
}

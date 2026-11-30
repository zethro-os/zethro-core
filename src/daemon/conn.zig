//! One connection of the daemon socket, on a thread of its own (01-overview OV-15): its `hello`,
//! then its first request decides what it is. A `run` or a `fork` becomes a run, served to its
//! end by `main.serve`; a merge is served whole, one merge at a time; any other op is answered
//! frame by frame, an op that changes a cell handed to the loop of the run that holds it
//! (10-interfaces CM-11). A uid holds at most 4 connections that are not runs.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const wire = abi.wire;
const runs = @import("runs.zig");
const control = @import("control.zig");
const readops = @import("readops.zig");
const ctlops = @import("ctlops.zig");
const Ledger = @import("ledger.zig").Ledger;
const Config = @import("config.zig").Config;
const err = @import("revoke.zig").err;

/// What every connection's thread serves with, set once by `main` before the first accept.
pub const Ctx = struct { base: std.mem.Allocator, cfg: Config, ledger: *Ledger, stop: *const std.atomic.Value(bool) };
pub var ctx: Ctx = undefined;

/// A run's whole serving, `main.serve`, entered with the lock held.
pub const Serve = *const fn (client: l.fd_t, req: abi.RunArgs, uid: u32) void;
pub var serve_run: Serve = undefined;

const per_uid = 4;
const idle_secs = 10;
var counts: [256]struct { uid: u32, n: u8 } = undefined;
var n_counts: usize = 0;
var merge_mutex: std.c.pthread_mutex_t = .{};

/// Takes one of `uid`'s connections; false at its bound (CM-11) or with no slot for a new uid.
pub fn take(uid: u32) bool {
    for (counts[0..n_counts]) |*c| if (c.uid == uid) {
        if (c.n == per_uid) return false;
        c.n += 1;
        return true;
    };
    if (n_counts == counts.len) return false;
    counts[n_counts] = .{ .uid = uid, .n = 1 };
    n_counts += 1;
    return true;
}

pub fn give(uid: u32) void {
    for (counts[0..n_counts], 0..) |*c, i| if (c.uid == uid) {
        c.n -= 1;
        if (c.n == 0) {
            counts[i] = counts[n_counts - 1];
            n_counts -= 1;
        }
        return;
    };
}

/// Accepts one connection within a second and serves it on a thread of its own. A signal may
/// reach any thread, so the wait is bounded and the loop reads the stop flag each second.
pub fn acceptOne(listener: l.fd_t) void {
    var p = [_]l.pollfd{.{ .fd = listener, .events = l.POLL.IN, .revents = 0 }};
    if (l.poll(&p, 1, 1000) != 1) return;
    const rc = l.accept4(listener, null, null, l.SOCK.CLOEXEC);
    if (l.errno(rc) == .SUCCESS) spawn(@intCast(rc));
}

/// Serves `fd` on a thread of its own; a thread that cannot start closes it.
fn spawn(fd: l.fd_t) void {
    const t = std.Thread.spawn(.{}, serveConn, .{fd}) catch {
        _ = l.close(fd);
        return;
    };
    t.detach();
}

/// A read or write that waits 10 s fails, so an idle client holds its thread no longer (CM-11).
pub fn bound(fd: l.fd_t) void {
    const tv = l.timeval{ .sec = idle_secs, .usec = 0 };
    for ([_]u32{ l.SO.RCVTIMEO, l.SO.SNDTIMEO }) |o| _ = l.setsockopt(fd, l.SOL.SOCKET, o, std.mem.asBytes(&tv), @sizeOf(l.timeval));
}

fn serveConn(fd: l.fd_t) void {
    defer _ = l.close(fd);
    bound(fd);
    const uid = linux.peerUid(fd) orelse return;
    var arena_state = std.heap.ArenaAllocator.init(ctx.base);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    runs.lock();
    const admitted = take(uid);
    runs.unlock();
    if (!admitted) return control.sendErr(arena, fd, 0, .unavailable, "connections at capacity");
    var counted = true;
    defer if (counted) {
        runs.lock();
        give(uid);
        runs.unlock();
    };
    const v = control.greet(arena, fd) orelse return;
    const body = (control.recvFrame(arena, fd) catch return) orelse return;
    const h = wire.head(arena, body) catch return control.sendErr(arena, fd, 0, .bad_message, "frame");
    const op = h.value.op;
    if (std.mem.eql(u8, op, "run") or std.mem.eql(u8, op, "fork")) {
        const req = control.parseRun(arena, fd, v, body) orelse return;
        runs.lock();
        defer runs.unlock();
        give(uid); // a run is counted by the daemon's cell cap (DL-22)
        counted = false;
        if (ctx.stop.load(.seq_cst)) return control.sendErr(arena, fd, req.id, .unavailable, "the daemon is stopping");
        return serve_run(fd, req, uid);
    }
    for ([_][]const u8{ "merge.show", "merge.revert", "merge.list" }) |m| if (std.mem.eql(u8, op, m)) return merge(arena, fd, v, body, uid);
    var next: ?[]u8 = body;
    while (next) |frame| : (next = control.recvFrame(arena, fd) catch null) {
        runs.lock();
        const resp = dispatch(arena, v, uid, frame);
        runs.unlock();
        if (!control.sendWhole(fd, resp orelse return, -1)) return; // whole, even a long read (DL-31)
        _ = arena_state.reset(.retain_capacity);
    }
}

/// A merge, one at a time: it lets go of the daemon's lock while it waits on its client, reading
/// or writing.
fn merge(arena: std.mem.Allocator, fd: l.fd_t, v: u32, body: []const u8, uid: u32) void {
    const req = control.parseRun(arena, fd, v, body) orelse return;
    _ = std.c.pthread_mutex_lock(&merge_mutex);
    defer _ = std.c.pthread_mutex_unlock(&merge_mutex);
    runs.lock();
    defer runs.unlock();
    if (std.mem.eql(u8, req.op, "merge.show")) return @import("mergeop.zig").handle(ctx.base, ctx.cfg, ctx.ledger, fd, req, uid);
    @import("mergerevert.zig").handle(ctx.base, ctx.cfg, ctx.ledger, fd, req, uid);
}

/// One frame after the first, with the lock held: the reads, `top` and the host's ops here; an
/// op that changes a cell to the run of `uid` that holds it, `not_found` when none does (CM-11).
fn dispatch(arena: std.mem.Allocator, v: u32, uid: u32, body: []const u8) ?[]u8 {
    const h = wire.head(arena, body) catch return err(arena, 0, .bad_message, "frame");
    const id = h.value.id;
    const op = h.value.op;
    if (std.mem.eql(u8, op, "hello")) return err(arena, id, .bad_message, "hello again"); // SP-12
    if (h.value.v != v) return err(arena, id, .version, wire.version_mismatch); // SP-12
    if (readops.isDaemonRead(op)) { // the caller's cells and their streams (02-cells DL-31)
        const r = wire.request(readops.DaemonRead, arena, body) catch return err(arena, id, .bad_message, op);
        return @constCast(readops.daemonRead(arena, ctx.ledger, ctx.cfg.state_dir, uid, r.value) orelse return null);
    }
    if (std.mem.eql(u8, op, "top")) return ctlops.top(arena, id, uid, runs.table.all());
    if (std.mem.eql(u8, op, "trace")) return @import("trace.zig").answer(arena, id, uid);
    if (std.mem.eql(u8, op, "ledger.keys")) return @constCast(@import("ledgerops.zig").keys(arena, ctx.ledger, id) orelse return null);
    if (std.mem.eql(u8, op, "ledger.head")) return @constCast(@import("ledgerops.zig").head(arena, ctx.ledger, id) orelse return null);
    for (@import("revoke.zig").change_ops) |c| if (std.mem.eql(u8, op, c)) return handOver(arena, id, uid, body);
    if (std.mem.eql(u8, op, "run") or std.mem.eql(u8, op, "fork")) return err(arena, id, .state, "a run is a connection's first request");
    return err(arena, id, .unknown_op, op);
}

/// Hands an op that changes a cell to its run's loop and waits for the answer (CM-11).
fn handOver(arena: std.mem.Allocator, id: u64, uid: u32, body: []const u8) ?[]u8 {
    // Every field these ops carry; each op parses its own again in its run (SP-02).
    const Named = struct { v: u32, id: u64, op: []const u8, cell: u64, handle: u32 = 0, snapshot: []const u8 = "", capability: []const u8 = "" };
    const named = wire.request(Named, arena, body) catch return err(arena, id, .bad_message, "cell");
    const live = runs.table.holder(uid, named.value.cell) orelse return err(arena, id, .not_found, "cell");
    var mail: runs.Mail = .{ .uid = uid, .body = body, .arena = arena };
    live.post(&mail);
    mail.wait();
    return mail.answer;
}

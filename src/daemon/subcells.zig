//! A run's tree of sub-cells (02-cells sec. 10 to 13): every sub-cell served in the run's one
//! monitor loop (DL-22) -- its worker's exit, its wall deadline, its per-cell socket (where it may
//! spawn in turn) and its seccomp listener -- and the end of a subtree, its cells ended deepest
//! first with their captures side by side under one deadline (DL-22, DL-25), each end an entry,
//! each sub-cell that ends on its own returning its remainder (DL-24).

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const cap = abi.cap;
const caps = @import("caps.zig");
const control = @import("control.zig");
const cellsock = @import("cellsock.zig");
const capture_spawn = @import("capture_spawn.zig");
const layerctl = @import("layerctl.zig");
const denials = @import("denials.zig");
const trace = @import("trace.zig");
const endcause = @import("endcause.zig");
const mon = @import("monitor.zig");
const secrets = @import("secrets.zig");
const spawncheck = @import("spawncheck.zig");
const subwire = @import("subwire.zig");
const worker = @import("spawn.zig");
const Ledger = @import("ledger.zig").Ledger;
const Config = @import("config.zig").Config;
const l = std.os.linux;

/// One sub-cell of the run.
pub const Sub = struct {
    id: u64,
    parent: u64,
    cell: linux.cgroup.Cell,
    pid: l.pid_t,
    pidfd: l.fd_t,
    deadline_ms: i64,
    mem: u64,
    pids: u32,
    sock: [:0]const u8,
    listener: l.fd_t,
    conns: *cellsock.ConnSet,
    deny: denials.Listener,
    /// The spawn connection (a copy), for the `end` frame (DL-21, SP-13), and the request's id.
    conn: l.fd_t,
    rid: u64,
    client_v: u32,
    mounts: []const abi.Mount,
    uid: u32,
    /// The caller's budget record the allocation came from, the return's target (DL-24).
    budget_parent: u32,
    out_read: l.fd_t = -1,
    live: bool = true,
    /// The worker was reaped (its status kept) before the end that records it.
    status: ?u32 = null,
    wall_hit: bool = false,
    /// Its deadline is its parent's (DL-23): the parent's end takes it, with `parent:<id>`.
    clamped: bool = false,
    /// Stopped by the requester (10-interfaces CM-07): its own end's cause is `stop:requester`.
    stopped: bool = false,
};

const Slots = @import("epollset.zig").Slots;

pub const Tree = struct {
    gpa: std.mem.Allocator,
    /// The run's arena: what lives as long as the run (sub-cells' paths, connection sets).
    gpa_arena: std.mem.Allocator,
    cfg: Config,
    params: worker.Params,
    back_end: abi.BackEnd,
    ledger: *Ledger,
    tables: *caps.Tables,
    next_id: *u64,
    store: *const secrets.Store = &no_store,
    root_id: u64,
    root_cell: *linux.cgroup.Cell,
    root_deadline_ms: i64,
    root_mem: u64,
    root_pids: u32,
    root_rate: u32,
    root_quota: u32,
    /// The run's requester, carried in every sub-cell's `cell.request` (04-ledger LC-03).
    root_uid: u32,
    root_mounts: []const abi.Mount,
    subs: std.ArrayListUnmanaged(Sub) = .empty,
    /// Every sub-cell the run created, at most 4096 (DL-27).
    known: std.ArrayListUnmanaged(@import("readops.zig").Known) = .empty,
    slots: std.ArrayListUnmanaged(Slots) = .empty,
    set: @import("epollset.zig").Set = .{},
    refuse_window_ms: i64 = 0,
    refuse_count: u32 = 0,
    refuse_suppressed: u32 = 0,
    /// The host's stop (11-packaging US-04): no spawn once it came, and every capture under its
    /// deadline (DL-22).
    host: ?*const mon.Host = null,

    const no_store = secrets.Store{};

    /// What a caller of `spawn` is: a ceiling of memory and processes, a deadline (DL-20, DL-23).
    pub const Node = struct { mem: u64, pids: u32, rate: u32, quota: u32, deadline_ms: i64 };

    pub fn node(self: *Tree, id: u64) ?Node {
        if (id == self.root_id) return .{ .mem = self.root_mem, .pids = self.root_pids, .rate = self.root_rate, .quota = self.root_quota, .deadline_ms = self.root_deadline_ms };
        const s = self.find(id) orelse return null;
        return .{ .mem = s.mem, .pids = s.pids, .rate = s.deny.exec.window.limit, .quota = s.deny.quota.limit, .deadline_ms = s.deadline_ms };
    }

    pub fn cellOf(self: *Tree, id: u64) ?*const linux.cgroup.Cell {
        if (id == self.root_id) return self.root_cell;
        return &(self.find(id) orelse return null).cell;
    }

    pub fn find(self: *Tree, id: u64) ?*Sub {
        for (self.subs.items) |*s| if (s.id == id and s.live) return s;
        return null;
    }

    /// Whether cell `id` is ending, so may spawn nothing: a later cgroup escapes a kill (DL-25).
    pub fn ending(self: *Tree, id: u64) bool {
        if (self.root_cell.killed) return true;
        if (self.host) |h| if (h.captureDeadline() != null) return true;
        if (id == self.root_id) return false;
        const s = self.find(id) orelse return true;
        return s.cell.killed or s.status != null or self.endedByAncestor(s.parent);
    }

    fn captureDeadline(self: *Tree) i64 {
        const own = mon.nowMs() + 8000;
        if (self.host) |h| if (h.captureDeadline()) |d| return @min(own, d);
        return own;
    }

    pub fn liveCount(self: *const Tree) u32 {
        var n: u32 = 0;
        for (self.subs.items) |s| n += @intFromBool(s.live);
        return n;
    }

    pub fn add(self: *Tree, s: Sub) void {
        self.subs.append(self.gpa_arena, s) catch return self.endNow(s);
        self.set.dirty = true;
    }

    /// A sub-cell that could not be listed is ended at once (it never ran under the loop).
    fn endNow(self: *Tree, s: Sub) void {
        var x = s;
        x.cell.kill(self.gpa_arena);
        _ = l.kill(x.pid, l.SIG.KILL);
        mon.reap(x.pid);
        self.markEnded(x.id, "build:list");
        self.ledger.endedAs(x.id, .{ .outcome = .failed, .cause = "build:list" });
        self.release(&x);
        layerctl.release(self.gpa_arena, self.cfg, x.id); // nothing ran under the loop
    }

    /// Closes what a sub-cell held and frees its connection set; its cgroup removed (DL-25).
    fn release(self: *Tree, s: *Sub) void {
        if (s.pidfd >= 0) _ = l.close(s.pidfd);
        s.pidfd = -1;
        if (s.conn >= 0) _ = l.close(s.conn);
        s.conn = -1;
        s.conns.closeAll();
        self.gpa.destroy(s.conns);
        _ = l.close(s.listener);
        _ = l.unlink(s.sock.ptr);
        s.cell.remove(self.gpa_arena);
        // Its records revoked, so no later revocation of its parent's reaches a cell that ended.
        for (self.tables.cellRecords(.{ .host = 1, .id = s.id })) |r| _ = self.tables.revoke(.{ .host = 1, .id = s.id }, r.handle);
        s.live = false;
    }

    /// Gives `amount` back to `parent`'s budget record and records it (DL-24).
    pub fn giveBack(self: *Tree, parent: u64, handle: u32, child: u64, amount: cap.Budget) void {
        const r = self.tables.get(.{ .host = 1, .id = parent }, handle) orelse return;
        spawncheck.giveBack(&r.resource.budget, amount);
        var d: [36]u8 = undefined;
        self.ledger.appendCell(parent, .budget_return, .allowed, std.mem.zeroes([abi.entry_hash_len]u8), subwire.budgetMove(&d, child, handle, amount));
    }

    /// Records a sub-cell's end before its end entry, whose `seq` `top` shows (DL-27, CM-08).
    pub fn markEnded(self: *Tree, id: u64, cause: []const u8) void {
        for (self.known.items) |*kn| if (kn.id == id) {
            kn.ended = true;
            kn.last_seq = if (self.ledger.cells.getPtr(id)) |s| s.next_seq else 0; // the end's
            kn.cause_len = @intCast(@min(cause.len, kn.cause.len));
            @memcpy(kn.cause[0..kn.cause_len], cause[0..kn.cause_len]);
        };
    }

    /// The loop's one entry for every live sub-cell's descriptors: its worker's pidfd, its
    /// listener, its connections and its seccomp listener (DL-22). Returns the count.
    pub fn fillPoll(self: *Tree, out: []l.pollfd) usize {
        self.slots.clearRetainingCapacity();
        self.set.list.clearRetainingCapacity();
        const a = self.gpa_arena;
        for (self.subs.items) |s| self.slots.append(a, self.set.addSub(a, s)) catch {};
        self.set.sync(self.gpa_arena);
        if (self.set.ep < 0 or self.set.list.items.len == 0) return 0;
        out[0] = .{ .fd = self.set.ep, .events = l.POLL.IN, .revents = 0 };
        return 1;
    }

    /// Serves what the set reported, the wall deadlines, and the sub-cells that
    /// ended: one that ended by itself ends its subtree (DL-22); one an ancestor's end killed is
    /// left for that end (DL-25).
    pub fn serve(self: *Tree, polled: []const l.pollfd) void {
        if (polled.len == 1 and polled[0].revents != 0) self.set.take();
        const pfds = self.set.list.items;
        const now = mon.nowMs();
        var i: usize = 0;
        while (i < self.subs.items.len) : (i += 1) {
            if (i >= self.slots.items.len) break;
            const sl = self.slots.items[i];
            const s = &self.subs.items[i];
            if (!s.live or s.status != null) continue;
            if (sl.polled and sl.at + 2 + sl.conns + @intFromBool(sl.deny) <= pfds.len) {
                if (pfds[sl.at + 1].revents & l.POLL.IN != 0) s.conns.acceptOne(s.listener);
                const cr = pfds[sl.at + 2 ..][0..sl.conns];
                s.conns.serviceReady(cr, self.gpa, .{ .host = 1, .id = s.id }, self.tables, self.store, self.ledger, s.uid, self);
                if (sl.deny) self.subs.items[i].deny.ready(pfds[sl.at + 2 + sl.conns].revents, self.ledger, now);
            }
            self.subs.items[i].deny.tick(self.ledger, now);
            self.watch(i, now);
        }
        self.compact();
    }

    /// Drops the sub-cells that ended, keeping the rest in id order (deepest last, DL-25).
    fn compact(self: *Tree) void {
        var w: usize = 0;
        for (self.subs.items) |sub| if (sub.live) {
            self.subs.items[w] = sub;
            w += 1;
        };
        self.subs.shrinkRetainingCapacity(w);
    }

    /// The wall deadline and the worker's exit of sub-cell `i` (DL-23, DL-24).
    fn watch(self: *Tree, i: usize, now: i64) void {
        const s = &self.subs.items[i];
        // A deadline that is its parent's, or an ancestor's end under way, is that end's (DL-23, CL-05).
        if (!s.wall_hit and !s.clamped and now >= s.deadline_ms and !self.endedByAncestor(s.parent)) {
            s.wall_hit = true;
            s.cell.kill(self.gpa_arena);
            trace.emit(.cgroup_event, @intCast(s.pid), 0);
        }
        if (s.deny.over_quota and !s.cell.killed) s.cell.kill(self.gpa_arena); // BU-05
        var status: i32 = 0;
        const rc = l.waitpid(s.pid, &status, l.W.NOHANG);
        if (l.errno(rc) != .SUCCESS or rc != s.pid) return;
        trace.emit(.worker_ended, @intCast(s.pid), 0);
        s.status = @bitCast(status);
        if (s.pidfd >= 0) _ = l.close(s.pidfd);
        s.pidfd = -1;
        if (self.endedByAncestor(s.parent)) return; // that ancestor's end records it (DL-25)
        _ = self.endSubtree(s.id, self.captureDeadline()); // its own end: the cut-off in its own entry
    }

    /// Whether an ancestor of a cell with parent `parent` was killed (its end under way).
    fn endedByAncestor(self: *Tree, parent: u64) bool {
        var p = parent;
        var hops: u32 = 0;
        while (hops < 64) : (hops += 1) {
            if (p == self.root_id) return self.root_cell.killed;
            const a = self.find(p) orelse return false;
            if (a.cell.killed) return true; // killed for any cause: its end takes its subtree
            p = a.parent;
        }
        return false;
    }

    /// The end of the top-level cell's subtree (DL-25): every sub-cell ended with `parent:<root>`
    /// unless it recorded a cause before (CL-05), deepest first, and the top-level cell's capture
    /// taken beside theirs under `deadline_ms` (null: 8 s from now, DL-22). Returns how the
    /// top-level cell's capture was recorded, for its end entry; `ok` when `top` is a sub-cell.
    pub fn endRoot(self: *Tree, deadline_ms: ?i64) capture_spawn.Recorded {
        return self.endSubtree(self.root_id, deadline_ms);
    }

    /// Ends cell `top` (the root or a sub-cell that ended) with its subtree; see `endRoot`.
    fn endSubtree(self: *Tree, top: u64, deadline_ms: ?i64) capture_spawn.Recorded {
        const arena = self.gpa_arena;
        const top_cell: *linux.cgroup.Cell = if (top == self.root_id) self.root_cell else &(self.find(top) orelse return .ok).cell;
        top_cell.kill(arena); // the whole subtree at once, again if killed before: idempotent (DL-25)
        // The members, deepest first: a child's id is above its parent's (OV-11).
        var members: std.ArrayListUnmanaged(usize) = .empty;
        var i: usize = self.subs.items.len;
        while (i > 0) {
            i -= 1;
            const s = &self.subs.items[i];
            if (s.live and (s.id == top or self.isBelow(s.parent, top))) members.append(arena, i) catch {};
        }
        for (members.items) |k| self.subs.items[k].cell.liftDying(arena);
        for (members.items) |k| self.reapSub(k);
        // Every capture started, then all collected under the one deadline (DL-22).
        const pend = arena.alloc(capture_spawn.Pending, members.items.len + 1) catch |e| self.ledger.halt("captures", e);
        const slot = arena.alloc(?usize, members.items.len + 1) catch |e| self.ledger.halt("captures", e);
        var np: usize = 0;
        for (members.items, 0..) |k, m| slot[m] = beginCapture(self, self.subs.items[k].id, self.subs.items[k].mounts, self.subs.items[k].cell.capture, pend, &np);
        const is_root = top == self.root_id;
        if (is_root) slot[members.items.len] = beginCapture(self, top, self.root_mounts, self.root_cell.capture, pend, &np);
        const outs = arena.alloc(capture_spawn.Outcome, np) catch |e| self.ledger.halt("captures", e);
        const blobs_root = std.fmt.allocPrint(arena, "{s}/blobs", .{self.cfg.state_dir}) catch "";
        capture_spawn.collectAll(arena, pend[0..np], deadline_ms orelse self.captureDeadline(), blobs_root, outs);
        for (members.items, 0..) |k, m| {
            const id = self.subs.items[k].id;
            const got = capture_spawn.record(self.ledger, id, if (slot[m]) |at| outs[at] else .failed);
            self.endOne(k, top, got);
            if (got == .ok) layerctl.release(arena, self.cfg, id); // FV-09
        }
        if (!is_root) return .ok;
        return capture_spawn.record(self.ledger, top, if (slot[members.items.len]) |at| outs[at] else .failed);
    }

    fn isBelow(self: *Tree, parent: u64, top: u64) bool {
        var p = parent;
        var hops: u32 = 0;
        while (hops < 64) : (hops += 1) {
            if (p == top) return true;
            if (p == self.root_id) return false;
            p = (self.find(p) orelse return false).parent;
        }
        return false;
    }

    /// Starts cell `id`'s capture into `pend[np]`; its slot, or null when none could start.
    fn beginCapture(self: *Tree, id: u64, mounts: []const abi.Mount, leaf: [:0]const u8, pend: []capture_spawn.Pending, np: *usize) ?usize {
        pend[np.*] = capture_spawn.beginAtEnd(self.gpa_arena, self.cfg, id, mounts, self.back_end, leaf) orelse return null;
        np.* += 1;
        return np.* - 1;
    }

    /// Kills and reaps sub-cell `k`'s worker, and ends its seccomp listener before its end entry.
    fn reapSub(self: *Tree, k: usize) void {
        const s = &self.subs.items[k];
        if (s.status == null) {
            _ = l.kill(s.pid, l.SIG.KILL);
            var status: i32 = 0;
            while (l.errno(l.waitpid(s.pid, &status, 0)) == .INTR) {}
            trace.emit(.worker_ended, @intCast(s.pid), 0);
            s.status = @bitCast(status);
        }
        if (s.pidfd >= 0) _ = l.close(s.pidfd);
        s.pidfd = -1;
        s.deny.end(self.ledger, mon.nowMs());
    }

    /// Records sub-cell `k`'s end (DL-24, DL-25): `parent:<top>` when `top`'s end took it and it
    /// recorded no cause before, else its own; the return to a parent still running; the `end`
    /// frame; the socket and the cgroup removed.
    fn endOne(self: *Tree, k: usize, top: u64, captured: capture_spawn.Recorded) void {
        const s = &self.subs.items[k];
        const result = self.resultOf(s);
        var b: [32]u8 = undefined;
        var c: [64]u8 = undefined;
        var end = endcause.of(result, false, &b);
        const own = s.id == top;
        if (own and s.stopped) end = endcause.by_requester; // CM-07
        if (!own and !s.wall_hit and !s.deny.over_quota) end = .{ .outcome = .allowed, .cause = std.fmt.bufPrint(&b, "parent:{d}", .{top}) catch "parent" };
        if (captured.stops(if (self.host) |h| h.captureDeadline() != null else false)) end = endcause.by_capture; // SN-11
        end = endcause.withCapture(end, captured == .cut, &c);
        self.markEnded(s.id, end.cause);
        self.ledger.endedAs(s.id, end);
        if (own and self.parentRunning(s.parent)) self.returnRemainder(s); // only one that ended by itself
        if (s.conn >= 0) {
            const frame = subwire.endFrame(self.gpa_arena, s.rid, s.id, result, end.cause, s.client_v) catch "";
            _ = control.sendWhole(s.conn, frame, -1); // a parent that closed it misses it (DL-21)
        }
        self.release(s);
    }

    fn resultOf(self: *Tree, s: *Sub) abi.RunResult {
        if (s.cell.oomKilled(self.gpa_arena)) return .{ .budget = .memory };
        if (s.wall_hit) return .{ .budget = .wall };
        if (s.deny.over_quota) return .{ .budget = .quota };
        const st = s.status orelse return .worker_failed;
        if (l.W.IFEXITED(st)) return .{ .exited = l.W.EXITSTATUS(st) };
        if (l.W.IFSIGNALED(st)) return .{ .signalled = @truncate(@backingInt(l.W.TERMSIG(st))) };
        return .worker_failed;
    }

    fn parentRunning(self: *Tree, parent: u64) bool {
        if (parent == self.root_id) return !self.root_cell.killed;
        const p = self.find(parent) orelse return false;
        return !p.cell.killed;
    }

    /// The sub-cell's budget remainder back to its parent's record (DL-24).
    fn returnRemainder(self: *Tree, s: *Sub) void {
        for (self.tables.cellRecords(.{ .host = 1, .id = s.id })) |r| {
            if (r.type != .budget or r.state != .live) continue;
            const left = r.resource.budget;
            self.giveBack(s.parent, s.budget_parent, s.id, .{ .cpu_ns = left.cpu_ns, .tokens = left.tokens, .money = left.money });
            return;
        }
    }
};

test {
    _ = @import("epollset.zig");
}

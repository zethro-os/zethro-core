//! The cell cgroup subtree and the limits that bound it (02-cells sec. 8, step 2). A kernel
//! interface (ZC-07): the daemon reaches cgroup v2 only through this file, which holds the
//! one `/sys/fs/cgroup` path. The layout is `cells/<id>/` with the leaf `proc/` for the
//! cell's processes (CG-01); limits are written on `cells/<id>/` before the first process
//! enters (BE-03).
//!
//! The daemon's subtree is either a fixed directory under the cgroup mount (`initSubtree`, the
//! held tests) or, under its unit, the unit's own delegated cgroup (`initDelegated`, CG-02, PA-11).

const std = @import("std");
const l = std.os.linux;

pub const Error = error{Cgroup};

const mount_point = "/sys/fs/cgroup";
// The controllers a cell is bounded with (02-cells sec. 8). A cgroup's `subtree_control` accepts a
// controller only if its parent already offers it, and rejects the whole write if any is
// unavailable; so this names only those whose limits every cell needs, and `cpu`, needed only by
// a sub-cell with a CPU amount, is asked for apart: where it is not offered such a sub-cell's
// `cpu.max` cannot be written and it is not built (DL-18). `io` joins when its budget is enforced.
const controllers = "+memory +pids";

/// One period of `cpu.max`, and the least quota in it (DL-18): a top-level cell's rate is one CPU.
const cpu_period_us: u64 = 100_000;
const cpu_quota_min_us: u64 = 1_000;

/// A sub-cell's quota: `parent_us` scaled by its `amount_ns` of the parent's `remainder_ns` (DL-18),
/// null for a left-out amount. The amount is at most the remainder (`spawncheck`).
pub fn cpuQuota(parent_us: u64, amount_ns: u64, remainder_ns: u64) ?u64 {
    if (amount_ns == 0 or remainder_ns == 0) return null;
    const scaled = @as(u128, parent_us) * amount_ns / remainder_ns;
    return @max(cpu_quota_min_us, @as(u64, @intCast(scaled)));
}

fn writeFileAt(path: [:0]const u8, data: []const u8) Error!void {
    const fd = l.open(path.ptr, .{ .ACCMODE = .WRONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return error.Cgroup;
    defer _ = l.close(@intCast(fd));
    if (l.errno(l.write(@intCast(fd), data.ptr, data.len)) != .SUCCESS) return error.Cgroup;
}

fn mkdirAbs(path: [:0]const u8) Error!void {
    const rc = l.mkdir(path.ptr, 0o755);
    switch (l.errno(rc)) {
        .SUCCESS, .EXIST => {},
        else => return error.Cgroup,
    }
}

/// The daemon's subtree, `<mount_point>/<name>`, with the controllers enabled for its
/// children. The root's `subtree_control` must already offer them (systemd arranges this).
pub fn initSubtree(alloc: std.mem.Allocator, name: []const u8) Error![]const u8 {
    const subtree = std.fmt.allocPrint(alloc, "{s}/{s}", .{ mount_point, name }) catch return error.Cgroup;
    const subtree_z = std.fmt.allocPrintSentinel(alloc, "{s}", .{subtree}, 0) catch return error.Cgroup;
    try mkdirAbs(subtree_z);
    try enableControllers(alloc, subtree);
    return subtree;
}

/// The daemon's tree when it runs under its unit (CG-02, 11-packaging US-03): the unit's own
/// delegated cgroup, read from `/proc/self/cgroup`. The daemon moves itself into the leaf
/// `daemon/` (a cgroup with processes cannot give its children controllers), then enables the
/// controllers for `cells/` beside it.
pub fn initDelegated(alloc: std.mem.Allocator) Error![]const u8 {
    var buf: [4096]u8 = undefined;
    const fd = l.open("/proc/self/cgroup", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (l.errno(fd) != .SUCCESS) return error.Cgroup;
    const n = l.read(@intCast(fd), &buf, buf.len);
    _ = l.close(@intCast(fd));
    if (l.errno(n) != .SUCCESS or n == buf.len) return error.Cgroup;
    const own = ownPath(buf[0..n]) orelse return error.Cgroup;
    const subtree = std.fmt.allocPrint(alloc, "{s}{s}", .{ mount_point, own }) catch return error.Cgroup;
    const leaf = std.fmt.allocPrintSentinel(alloc, "{s}/daemon", .{subtree}, 0) catch return error.Cgroup;
    try mkdirAbs(leaf);
    const procs = std.fmt.allocPrintSentinel(alloc, "{s}/cgroup.procs", .{leaf}, 0) catch return error.Cgroup;
    try writeFileAt(procs, "0");
    // Here a refusal is fatal: every cell's limits need these controllers (the unit fails to start).
    const ctl = std.fmt.allocPrintSentinel(alloc, "{s}/cgroup.subtree_control", .{subtree}, 0) catch return error.Cgroup;
    try writeFileAt(ctl, controllers);
    try writeFileAt(ctl, "+cpu");
    return subtree;
}

/// The cgroup v2 path of a `/proc/<pid>/cgroup` text (its `0::` line), or null: none, the root,
/// or a path that is not plain components.
pub fn ownPath(text: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "0::/")) continue;
        const p = line[3..];
        if (p.len < 2) return null;
        var it = std.mem.splitScalar(u8, p[1..], '/');
        while (it.next()) |c| if (c.len == 0 or std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return null;
        return p;
    }
    return null;
}

fn enableControllers(alloc: std.mem.Allocator, dir: []const u8) Error!void {
    const file = std.fmt.allocPrintSentinel(alloc, "{s}/cgroup.subtree_control", .{dir}, 0) catch return error.Cgroup;
    // Not fatal: a controller already enabled needs no write, and without `memory` and `pids` the
    // limits' own writes refuse the cell.
    writeFileAt(file, controllers) catch {};
    writeFileAt(file, "+cpu") catch {};
}

/// Freezes every cell of the daemon's `subtree`, as a halt does (04-ledger LE-09), or thaws
/// them, as a start does where a halt's freeze outlived its daemon. A write that fails is passed
/// over: a halting daemon is ending, and a start without cells has nothing to thaw.
pub fn freezeAll(alloc: std.mem.Allocator, subtree: []const u8, frozen: bool) void {
    const cells = std.fmt.allocPrint(alloc, "{s}/cells", .{subtree}) catch return;
    writeLimit(alloc, cells, "cgroup.freeze", if (frozen) "1" else "0") catch {};
}

/// A cell's cgroup: `<subtree>/cells/<id>/` with the leaves `proc/`, `relay/` and `capture/`.
/// The limits bound the cell subtree; `proc/` is where the cell's processes are cloned
/// (CLONE_INTO_CGROUP), `relay/` where its network relay and copiers run (02-cells sec. 8,
/// 06-network NY-10), `capture/` the workers that capture and restore its files (CG-04).
pub const Cell = struct {
    dir: []const u8, // cells/<id>
    proc: [:0]const u8, // cells/<id>/proc, the leaf to clone into
    relay: [:0]const u8, // cells/<id>/relay, the network relay's leaf
    capture: [:0]const u8, // cells/<id>/capture, the capture and restore workers' leaf
    /// `memory.max`, which the size of the cell's writable layer is taken from (FV-09).
    memory_max: u64 = 0,
    /// `pids.max`, which a snapshot lifts while the cell is frozen (CG-04).
    pids_max: u32 = 0,
    /// Set once the subtree was killed (`kill`): a sub-cell whose ancestor's mark is set was ended
    /// by that ancestor's end, not by itself (02-cells DL-24, DL-25).
    killed: bool = false,
    /// The cell's `cpu.max` quota per `cpu_period_us`, its sub-cells' rate is scaled from (DL-18).
    cpu_quota_us: u64 = cpu_period_us,

    pub fn create(alloc: std.mem.Allocator, subtree: []const u8, id: u64, memory_max: u64, pids_max: u32) Error!Cell {
        const cells = std.fmt.allocPrintSentinel(alloc, "{s}/cells", .{subtree}, 0) catch return error.Cgroup;
        try mkdirAbs(cells);
        // Offer the controllers to each cell (`cells/<id>` gets `memory.max`, `pids.max`).
        try enableControllers(alloc, cells);
        // A cgroup left for this id by a prior daemon (a crash, or a kill before cleanup) is
        // removed before the cell is built: a process cloned into a leftover cgroup is killed
        // by the kernel. Ids are monotonic within a daemon, so an existing one is never a live
        // cell of this daemon (OV-13: on start, in-flight cells are stopped, see `reap`).
        reap(alloc, subtree, id);
        const dir = std.fmt.allocPrint(alloc, "{s}/{d}", .{ cells, id }) catch return error.Cgroup;
        return build(alloc, dir, memory_max, pids_max);
    }

    /// A sub-cell's cgroup, `<parent>/sub/<id>/` with the same leaves (02-cells DL-19, DL-20):
    /// `sub/` offers `cpu`, `memory` and `pids` to its children (CG-03) and holds no process (CG-01).
    pub fn createSub(
        alloc: std.mem.Allocator,
        parent: *const Cell,
        id: u64,
        memory_max: u64,
        pids_max: u32,
        cpu_quota_us: ?u64,
    ) Error!Cell {
        const sub = std.fmt.allocPrintSentinel(alloc, "{s}/sub", .{parent.dir}, 0) catch return error.Cgroup;
        try mkdirAbs(sub);
        try enableControllers(alloc, sub);
        var c = try build(alloc, try subDir(alloc, parent.dir, id), memory_max, pids_max);
        c.cpu_quota_us = cpu_quota_us orelse parent.cpu_quota_us;
        var cbuf: [48]u8 = undefined; // before any process enters (BE-03)
        const quota = c.cpu_quota_us;
        const text = std.fmt.bufPrint(&cbuf, "{d} {d}", .{ quota, cpu_period_us }) catch return error.Cgroup;
        try writeLimit(alloc, c.dir, "cpu.max", text);
        return c;
    }

    /// Makes the cell directory `dir` with its leaves and writes its limits (BE-03).
    fn build(alloc: std.mem.Allocator, dir: []const u8, memory_max: u64, pids_max: u32) Error!Cell {
        var c: Cell = .{ .dir = dir, .proc = undefined, .relay = undefined, .capture = undefined, .memory_max = memory_max, .pids_max = pids_max };
        const dir_z = std.fmt.allocPrintSentinel(alloc, "{s}", .{c.dir}, 0) catch return error.Cgroup;
        c.proc = std.fmt.allocPrintSentinel(alloc, "{s}/proc", .{c.dir}, 0) catch return error.Cgroup;
        c.relay = std.fmt.allocPrintSentinel(alloc, "{s}/relay", .{c.dir}, 0) catch return error.Cgroup;
        c.capture = std.fmt.allocPrintSentinel(alloc, "{s}/capture", .{c.dir}, 0) catch return error.Cgroup;
        try mkdirAbs(dir_z);
        try enableControllers(alloc, c.dir);
        try mkdirAbs(c.proc);
        try mkdirAbs(c.relay);
        try mkdirAbs(c.capture);
        // Limits on the cell subtree, written before any process enters (BE-03).
        var vbuf: [32]u8 = undefined;
        const mem = std.fmt.bufPrint(&vbuf, "{d}", .{memory_max}) catch return error.Cgroup;
        try writeLimit(alloc, c.dir, "memory.max", mem);
        // Deny swap so a cell cannot evade `memory.max` by swapping, but do not fail the cell
        // on a kernel without swap accounting (the file is then absent): the memory cap holds.
        writeLimit(alloc, c.dir, "memory.swap.max", "0") catch {};
        var pbuf: [16]u8 = undefined;
        const pids = std.fmt.bufPrint(&pbuf, "{d}", .{pids_max}) catch return error.Cgroup;
        try writeLimit(alloc, c.dir, "pids.max", pids);
        return c;
    }

    /// Kills every process in the cell subtree (BE-01, stop cell).
    pub fn kill(c: *Cell, alloc: std.mem.Allocator) void {
        c.killed = true;
        writeLimit(alloc, c.dir, "cgroup.kill", "1") catch {};
        c.liftDying(alloc);
    }

    /// Lifts what a killed cell's dying tasks would hold: `cpu.max`, under whose rate they still
    /// run (DL-18), and `pids.max`, which counts them until they are reaped and would keep the
    /// capture's workers from starting (CG-04).
    pub fn liftDying(c: *Cell, alloc: std.mem.Allocator) void {
        writeLimit(alloc, c.dir, "cpu.max", "max 100000") catch {};
        c.liftPids(alloc);
    }

    /// Freezes the cell's processes and its sub-cells', `proc/` and `sub/` and not the leaf the
    /// capture runs in (CG-04), so its overlay upper directories can be read consistently for a
    /// snapshot (05-snapshots sec. 2 step 1, SN-02); `thaw` resumes them. Freezing is
    /// asynchronous: the caller waits for `frozen` before reading (step 1).
    pub fn freeze(c: *Cell, alloc: std.mem.Allocator) void {
        c.setFrozen(alloc, "1");
    }

    /// Lifts the cell's process ceiling, once it is frozen, so that the capture's workers start
    /// beside a cell that is at it; nothing frozen can use the room (CG-04). `thaw` restores it.
    pub fn liftPids(c: *Cell, alloc: std.mem.Allocator) void {
        writeLimit(alloc, c.dir, "pids.max", "max") catch {};
    }

    /// Resumes what `freeze` stopped, the end of the frozen window (step 4), the ceiling first.
    pub fn thaw(c: *Cell, alloc: std.mem.Allocator) void {
        var buf: [16]u8 = undefined;
        const pids = std.fmt.bufPrint(&buf, "{d}", .{c.pids_max}) catch return;
        writeLimit(alloc, c.dir, "pids.max", pids) catch {};
        c.setFrozen(alloc, "0");
    }

    fn setFrozen(c: *Cell, alloc: std.mem.Allocator, value: []const u8) void {
        writeLimit(alloc, c.proc, "cgroup.freeze", value) catch {};
        const sub = std.fmt.allocPrint(alloc, "{s}/sub", .{c.dir}) catch return;
        writeLimit(alloc, sub, "cgroup.freeze", value) catch {}; // none without sub-cells
    }

    /// Whether `proc/`, and `sub/` when there is one, are fully frozen (`cgroup.events` shows
    /// `frozen 1`). The snapshot reads the upper directories only once this holds (SN-02).
    pub fn frozen(c: *Cell, alloc: std.mem.Allocator) bool {
        const sub = std.fmt.allocPrint(alloc, "{s}/sub", .{c.dir}) catch return false;
        return frozenAt(alloc, c.proc, false) and frozenAt(alloc, sub, true);
    }

    fn frozenAt(alloc: std.mem.Allocator, dir: []const u8, may_be_none: bool) bool {
        const file = std.fmt.allocPrintSentinel(alloc, "{s}/cgroup.events", .{dir}, 0) catch return false;
        const of = l.open(file.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (l.errno(of) != .SUCCESS) return may_be_none and l.errno(of) == .NOENT;
        const fd: l.fd_t = @intCast(of);
        defer _ = l.close(fd);
        var buf: [256]u8 = undefined;
        const n = l.read(fd, &buf, buf.len);
        if (l.errno(n) != .SUCCESS) return false;
        var it = std.mem.tokenizeScalar(u8, buf[0..n], '\n');
        while (it.next()) |line| {
            if (std.mem.eql(u8, line, "frozen 1")) return true;
        }
        return false;
    }

    /// The lowest process id in the cell's leaf cgroup, or null if it is empty -- the cell's
    /// init (cloned first, CLONE_INTO_CGROUP). The whole cell shares that process's user and
    /// mount namespaces, so it is the process the revocation effect enters (03-capabilities
    /// sec. 8).
    pub fn initPid(c: *const Cell, alloc: std.mem.Allocator) ?l.pid_t {
        const path = std.fmt.allocPrintSentinel(alloc, "{s}/cgroup.procs", .{c.proc}, 0) catch return null;
        const of = l.open(path.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (l.errno(of) != .SUCCESS) return null;
        const fd: l.fd_t = @intCast(of);
        defer _ = l.close(fd);
        var buf: [4096]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = l.read(fd, buf[n..].ptr, buf.len - n);
            if (l.errno(got) != .SUCCESS or got == 0) break;
            n += got;
        }
        var min: ?l.pid_t = null;
        var it = std.mem.tokenizeScalar(u8, buf[0..n], '\n');
        while (it.next()) |line| {
            const pid = std.fmt.parseInt(l.pid_t, line, 10) catch continue;
            if (min == null or pid < min.?) min = pid;
        }
        return min;
    }

    /// Stops and removes a cell's cgroup `cells/<id>` left by a prior daemon (OV-13, EP-02): any
    /// process still in it is killed (`cgroup.kill`), then the leaf and the directory are removed.
    /// A missing cgroup is a no-op, so a restart leaves no orphan behind an in-flight cell whose
    /// id is never reused (ids are serial, OV-11).
    pub fn reap(alloc: std.mem.Allocator, subtree: []const u8, id: u64) void {
        const dir = std.fmt.allocPrint(alloc, "{s}/cells/{d}", .{ subtree, id }) catch return;
        writeLimit(alloc, dir, "cgroup.kill", "1") catch {};
        removeTree(alloc, dir, 0);
    }

    /// Removes a cell directory and its sub-cells' deepest first (02-cells DL-25, DL-26): each
    /// `sub/<id>/` first, then the leaves once their processes are gone (the kill is
    /// asynchronous; bounded, 2 s each), then the directory. `depth` bounds the recursion.
    fn removeTree(alloc: std.mem.Allocator, dir: []const u8, depth: u32) void {
        if (depth > 32) return;
        const sub = std.fmt.allocPrintSentinel(alloc, "{s}/sub", .{dir}, 0) catch return;
        const of = l.open(sub.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (l.errno(of) == .SUCCESS) {
            const fd: l.fd_t = @intCast(of);
            defer _ = l.close(fd);
            var dbuf: [4096]u8 = undefined;
            while (true) {
                const n = l.getdents64(fd, &dbuf, dbuf.len);
                if (l.errno(n) != .SUCCESS or n == 0) break;
                var off: usize = 0;
                while (off < n) {
                    const d: *align(1) l.dirent64 = @ptrCast(&dbuf[off]);
                    if (d.reclen == 0) break;
                    const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&dbuf[off + 19])), 0);
                    off += d.reclen;
                    _ = std.fmt.parseInt(u64, name, 10) catch continue;
                    removeTree(alloc, std.fmt.allocPrint(alloc, "{s}/{s}", .{ sub, name }) catch return, depth + 1);
                }
            }
        }
        for ([_][]const u8{ "proc", "relay", "capture", "sub" }) |leaf| {
            const path = std.fmt.allocPrintSentinel(alloc, "{s}/{s}", .{ dir, leaf }, 0) catch return;
            var tries: u32 = 0;
            while (l.errno(l.rmdir(path.ptr)) == .BUSY and tries < 100) : (tries += 1) {
                var ts = l.timespec{ .sec = 0, .nsec = 20_000_000 };
                _ = l.nanosleep(&ts, null);
            }
        }
        const dir_z = std.fmt.allocPrintSentinel(alloc, "{s}", .{dir}, 0) catch return;
        _ = l.rmdir(dir_z.ptr);
    }

    /// Whether the cell's memory was exhausted (an `oom_kill` in `memory.events`).
    /// Read from the cell's own leaves, never from `cells/<id>/`, whose file counts its sub-cells'
    /// kills too (02-cells DL-20).
    pub fn oomKilled(c: *Cell, alloc: std.mem.Allocator) bool {
        return leafOom(alloc, c.proc) or leafOom(alloc, c.relay);
    }

    fn leafOom(alloc: std.mem.Allocator, leaf: []const u8) bool {
        const file = std.fmt.allocPrintSentinel(alloc, "{s}/memory.events", .{leaf}, 0) catch return false;
        const fd = l.open(file.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (l.errno(fd) != .SUCCESS) return false;
        defer _ = l.close(@intCast(fd));
        var buf: [1024]u8 = undefined;
        const n = l.read(@intCast(fd), &buf, buf.len);
        if (l.errno(n) != .SUCCESS) return false;
        var it = std.mem.splitScalar(u8, buf[0..n], '\n');
        while (it.next()) |line| {
            if (std.mem.startsWith(u8, line, "oom_kill ") and !std.mem.endsWith(u8, line, " 0")) return true;
        }
        return false;
    }

    /// Removes the cell's cgroup with any sub-cell's left in it, deepest first (DL-25). The relay's
    /// copiers were killed at its end (`cgroup.kill`, asynchronous): each leaf is waited, 2 s.
    pub fn remove(c: *Cell, alloc: std.mem.Allocator) void {
        removeTree(alloc, c.dir, 0);
    }
};

fn writeLimit(alloc: std.mem.Allocator, dir: []const u8, file: []const u8, value: []const u8) Error!void {
    const path = std.fmt.allocPrintSentinel(alloc, "{s}/{s}", .{ dir, file }, 0) catch return error.Cgroup;
    try writeFileAt(path, value);
}

/// A sub-cell's cgroup directory under its parent's (02-cells DL-19): `<parent>/sub/<id>`.
pub fn subDir(alloc: std.mem.Allocator, parent_dir: []const u8, id: u64) Error![]const u8 {
    return std.fmt.allocPrint(alloc, "{s}/sub/{d}", .{ parent_dir, id }) catch error.Cgroup;
}

test "a sub-cell's quota is the parent's scaled by its part of the remainder (DL-18)" {
    try std.testing.expectEqual(@as(?u64, 25_000), cpuQuota(cpu_period_us, 1, 4));
    try std.testing.expectEqual(@as(?u64, 100_000), cpuQuota(cpu_period_us, 3, 3));
    try std.testing.expectEqual(@as(?u64, 5_000), cpuQuota(25_000, 1, 5)); // a grandchild
    try std.testing.expectEqual(@as(?u64, 1_000), cpuQuota(cpu_period_us, 1, 1 << 40));
    try std.testing.expectEqual(@as(?u64, null), cpuQuota(cpu_period_us, 0, 4));
    const big: u64 = std.math.maxInt(u64);
    try std.testing.expectEqual(@as(?u64, cpu_period_us), cpuQuota(cpu_period_us, big, big));
}

test "a sub-cell's cgroup lies under its parent's sub/ (DL-19, CG-01)" {
    const d = try subDir(std.testing.allocator, "/sys/fs/cgroup/zcore/cells/1", 2);
    defer std.testing.allocator.free(d);
    try std.testing.expectEqualStrings("/sys/fs/cgroup/zcore/cells/1/sub/2", d);
    const g = try subDir(std.testing.allocator, "/sys/fs/cgroup/zcore/cells/1/sub/2", 3);
    defer std.testing.allocator.free(g);
    try std.testing.expectEqualStrings("/sys/fs/cgroup/zcore/cells/1/sub/2/sub/3", g);
}

test "the daemon's own cgroup is read from its cgroup v2 line (CG-02)" {
    try std.testing.expectEqualStrings("/system.slice/zcored.service", ownPath("0::/system.slice/zcored.service\n").?);
    try std.testing.expectEqualStrings("/system.slice/zcored.service", ownPath("1:name=systemd:/x\n0::/system.slice/zcored.service\n").?);
    try std.testing.expect(ownPath("0::/\n") == null); // the root: not a delegated cgroup
    try std.testing.expect(ownPath("0::/a/../b\n") == null); // never a traversal
    try std.testing.expect(ownPath("1:cpu:/x\n") == null); // no cgroup v2 line
    try std.testing.expect(ownPath("") == null);
}

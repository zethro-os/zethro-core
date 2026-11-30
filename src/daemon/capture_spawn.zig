//! Starting the capture worker at cell end (05-snapshots sec. 2). The daemon cannot read a
//! cell's overlay upper directories itself (they are owned by the cell's subordinate identifier
//! and the daemon holds no capability, SC-06), so it forks `zcore-worker capture`, which enters
//! a user namespace mapping the cell's identities, stages the files as blobs and writes the
//! manifest, then prints one result line. The daemon reads that line and ledgers a `file.capture`
//! entry (OV-06: the daemon and the worker share only `abi`; they agree on the blob naming and
//! the manifest through it). The daemon itself never reads a blob or a cell file here.

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const Config = @import("config.zig").Config;
const layerctl = @import("layerctl.zig");
const removeTmps = @import("capture_tmps.zig").removeTmps;
const Ledger = @import("ledger.zig").Ledger;
const l = std.os.linux;

/// One upper directory to capture: its mount index and the tree it was mounted at (SN-08).
pub const Dir = struct { index: u32, tree: []const u8 };

/// What the capture worker reported: the manifest's hash (its blob name, SN-08) and the counts.
pub const Result = struct {
    manifest_hash: [abi.entry_hash_len]u8,
    dirs: u32,
    files: u64,
    bytes: u64,
};

/// Captures a cell's file state, its processes gone, and ledgers what came of it (05-snapshots
/// sec. 2, SN-11). The upper directories are the overlay mounts in the order the view built them
/// (`path_rw` and `scratch`, each at index `n`); binds have no writable layer. The daemon reads
/// no cell file and no blob itself (SC-06): the worker does, in the cell's user namespace and in
/// its capture leaf. Under the host's stop the capture has a deadline (US-04).
pub fn atEnd(arena: std.mem.Allocator, cfg: Config, id: u64, mounts: []const abi.Mount, back_end: abi.BackEnd, ledger: *Ledger, deadline_ms: ?i64, leaf: ?[:0]const u8) Recorded {
    const p = beginAtEnd(arena, cfg, id, mounts, back_end, leaf) orelse return record(ledger, id, .failed);
    const blobs_root = std.fmt.allocPrint(arena, "{s}/blobs", .{cfg.state_dir}) catch "";
    return record(ledger, id, collect(arena, p.pid, p.fd, deadline_ms, blobs_root));
}

/// Starts a capture of cell `id` without waiting for it (02-cells DL-22); null when nothing
/// could start, which the caller records as a failed capture.
pub fn beginAtEnd(arena: std.mem.Allocator, cfg: Config, id: u64, mounts: []const abi.Mount, back_end: abi.BackEnd, leaf: ?[:0]const u8) ?Pending {
    const dirs = dirsOf(arena, mounts) orelse return null;
    const blobs_root = std.fmt.allocPrint(arena, "{s}/blobs", .{cfg.state_dir}) catch return null;
    const cell_dir = std.fmt.allocPrint(arena, "{s}/cells/{d}", .{ cfg.state_dir, id }) catch return null;
    return begin(arena, cfg.worker_path, cfg.subid_base, cfg.zcore_host_id, id, blobs_root, cell_dir, back_end, dirs, leaf);
}

/// How a capture was recorded: with its manifest, as cut off at a deadline, or as failed.
pub const Recorded = enum {
    ok,
    cut,
    failed,

    /// Whether this stops the cell with the cause `capture`: a capture that failed, or one cut
    /// off by anything but the host's stop, whose cause stays (SN-11).
    pub fn stops(r: Recorded, host_stopping: bool) bool {
        return r == .failed or (r == .cut and !host_stopping);
    }
};

/// Ledgers a capture's outcome for cell `id`: `file.capture`, of outcome failed with its reason
/// and no manifest when it gave none (SN-11).
pub fn record(ledger: *Ledger, id: u64, outcome: Outcome) Recorded {
    const none = std.mem.zeroes([abi.entry_hash_len]u8);
    switch (outcome) {
        .done => |res| {
            ledger.captured(id, res.manifest_hash, res.dirs, res.files, res.bytes);
            return .ok;
        },
        .failed => {
            ledger.appendCell(id, .file_capture, .failed, none, "capture failed");
            return .failed;
        },
        .truncated => {
            ledger.appendCell(id, .file_capture, .failed, none, "capture cut off");
            return .cut;
        },
    }
}

/// The upper directories a capture walks, in the order the view built the overlay mounts (`path_rw`
/// and `scratch`, each at index `n`; binds have no writable layer). Shared by the cell-end capture
/// and the running-cell snapshot (`snap.zig`), so both name the same directories at the same
/// indices. Null on an allocation failure (the caller degrades).
pub fn dirsOf(arena: std.mem.Allocator, mounts: []const abi.Mount) ?[]const Dir {
    var dirs: std.ArrayListUnmanaged(Dir) = .empty;
    var n: u32 = 0;
    for (mounts) |m| switch (m.kind) {
        .path_rw, .scratch => {
            dirs.append(arena, .{ .index = n, .tree = m.target }) catch return null;
            n += 1;
        },
        .runtime_ro, .path_ro, .server_sock, .exec_file => {},
    };
    return dirs.items;
}

/// Forks the capture worker and returns its result, or null on any failure, which the caller
/// records (SN-11).
pub fn run(arena: std.mem.Allocator, worker_path: [:0]const u8, subid_base: u32, zcore_host_id: u32, id: u64, blobs_root: []const u8, cell_dir: []const u8, back_end: abi.BackEnd, dirs: []const Dir, leaf: ?[:0]const u8) ?Result {
    return switch (runUntil(arena, worker_path, subid_base, zcore_host_id, id, blobs_root, cell_dir, back_end, dirs, null, leaf)) {
        .done => |r| r,
        .failed, .truncated => null,
    };
}

/// `run` with a deadline (monotonic ms, `null` for none): past it the capture is cut off.
pub fn runUntil(arena: std.mem.Allocator, worker_path: [:0]const u8, subid_base: u32, zcore_host_id: u32, id: u64, blobs_root: []const u8, cell_dir: []const u8, back_end: abi.BackEnd, dirs: []const Dir, deadline_ms: ?i64, leaf: ?[:0]const u8) Outcome {
    const p = begin(arena, worker_path, subid_base, zcore_host_id, id, blobs_root, cell_dir, back_end, dirs, leaf) orelse return .failed;
    return collect(arena, p.pid, p.fd, deadline_ms, blobs_root); // closes p.fd
}

/// Forks the capture worker in its own process group and returns it with its result pipe.
fn begin(arena: std.mem.Allocator, worker_path: [:0]const u8, subid_base: u32, zcore_host_id: u32, id: u64, blobs_root: []const u8, cell_dir: []const u8, back_end: abi.BackEnd, dirs: []const Dir, leaf: ?[:0]const u8) ?Pending {
    const argv = buildArgv(arena, worker_path, subid_base, zcore_host_id, id, blobs_root, cell_dir, back_end, dirs) catch return null;
    const envp = [_:null]?[*:0]const u8{};
    var outfd: [2]l.fd_t = undefined;
    if (l.errno(l.pipe2(&outfd, .{ .CLOEXEC = true })) != .SUCCESS) return null;
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) {
        _ = l.close(outfd[0]);
        _ = l.close(outfd[1]);
        return null;
    }
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        _ = l.setpgid(0, 0); // its own group, so a deadline ends it whole (US-04)
        if (leaf) |group| if (!layerctl.enter(group)) l.exit(126); // CG-04
        _ = l.dup2(outfd[1], 1); // the result line only; diagnostics stay on inherited stderr
        linux.closeFrom(3);
        _ = l.execve(worker_path.ptr, argv.ptr, &envp);
        l.exit(127);
    }
    _ = l.setpgid(@intCast(fr), @intCast(fr)); // as the child does, before any kill of the group
    _ = l.close(outfd[1]);
    return .{ .pid = @intCast(fr), .fd = outfd[0] };
}

fn buildArgv(arena: std.mem.Allocator, worker_path: [:0]const u8, subid_base: u32, zcore_host_id: u32, id: u64, blobs_root: []const u8, cell_dir: []const u8, back_end: abi.BackEnd, dirs: []const Dir) !([:null]?[*:0]const u8) {
    const fixed = 8; // prog, "capture", subid_base, zcore_host_id, id, blobs_root, cell_dir, back_end
    const argv = try arena.allocSentinel(?[*:0]const u8, fixed + dirs.len, null);
    argv[0] = worker_path.ptr;
    argv[1] = "capture";
    argv[2] = (try std.fmt.allocPrintSentinel(arena, "{d}", .{subid_base}, 0)).ptr;
    argv[3] = (try std.fmt.allocPrintSentinel(arena, "{d}", .{zcore_host_id}, 0)).ptr;
    argv[4] = (try std.fmt.allocPrintSentinel(arena, "{d}", .{id}, 0)).ptr;
    argv[5] = (try std.fmt.allocPrintSentinel(arena, "{s}", .{blobs_root}, 0)).ptr;
    argv[6] = (try std.fmt.allocPrintSentinel(arena, "{s}", .{cell_dir}, 0)).ptr;
    argv[7] = (try std.fmt.allocPrintSentinel(arena, "{s}", .{back_end.name()}, 0)).ptr;
    for (dirs, 0..) |d, i| {
        argv[fixed + i] = (try std.fmt.allocPrintSentinel(arena, "{d}:{s}", .{ d.index, d.tree }, 0)).ptr;
    }
    return argv;
}

/// Reads the worker's single result line (bounded: a 64-hex hash and three decimal counts) until
/// end of file. Null only when `deadline_ms` passed first; an empty line is `""`.
fn readLine(arena: std.mem.Allocator, fd: l.fd_t, deadline_ms: ?i64) ?[]const u8 {
    const buf = arena.alloc(u8, 256) catch return "";
    var n: usize = 0;
    while (n < buf.len) {
        if (deadline_ms) |d| {
            const rem = d - @import("monitor.zig").nowMs();
            if (rem <= 0) return null;
            var pfd = [1]l.pollfd{.{ .fd = fd, .events = l.POLL.IN, .revents = 0 }};
            const pr = l.poll(&pfd, 1, @intCast(@min(rem, 1000)));
            if (l.errno(pr) != .SUCCESS or pr == 0) continue; // a signal or nothing yet: look again
        }
        const got = l.read(fd, buf[n..].ptr, buf.len - n);
        const e = l.errno(got);
        if (e == .INTR) continue;
        if (e != .SUCCESS or got == 0) break;
        n += got;
    }
    return buf[0..n];
}

/// Parses `<64 hex> <dirs> <files> <bytes>`.
fn parse(line: []const u8) ?Result {
    var it = std.mem.tokenizeAny(u8, line, " \n");
    const hex = it.next() orelse return null;
    if (hex.len != 2 * abi.entry_hash_len) return null;
    var res: Result = .{ .manifest_hash = undefined, .dirs = 0, .files = 0, .bytes = 0 };
    for (0..abi.entry_hash_len) |i| {
        res.manifest_hash[i] = std.fmt.parseInt(u8, hex[2 * i .. 2 * i + 2], 16) catch return null;
    }
    res.dirs = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    res.files = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
    res.bytes = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
    return res;
}

/// How a capture under a deadline ended (11-packaging US-04): its result, a failure, or cut off
/// at the deadline, the worker's process group killed and the worker reaped.
pub const Outcome = union(enum) { done: Result, failed, truncated };

/// Reads the worker's result line from `fd` until `deadline_ms` (monotonic, `null` for none) and
/// reaps the worker `pid`, which leads its own process group.
/// A capture started and not yet collected (02-cells DL-22): the captures of a subtree's end are
/// all started, then collected under one deadline, so they run side by side.
pub const Pending = struct { pid: l.pid_t, fd: l.fd_t };

/// Collects every `pending` capture under the one `deadline_ms`, each outcome into `out`.
pub fn collectAll(arena: std.mem.Allocator, pending: []const Pending, deadline_ms: i64, blobs_root: []const u8, out: []Outcome) void {
    // All were started before: each is collected in turn under the same deadline, so together
    // they take no longer than the slowest, and none more than the deadline.
    for (pending, out) |p, *o| o.* = collect(arena, p.pid, p.fd, deadline_ms, blobs_root);
}

/// Closes `fd` before the wait, so a worker still writing gets `EPIPE` rather than blocking.
fn collect(arena: std.mem.Allocator, pid: l.pid_t, fd: l.fd_t, deadline_ms: ?i64, blobs_root: []const u8) Outcome {
    const line = readLine(arena, fd, deadline_ms);
    _ = l.close(fd);
    const code = if (line != null) waitBy(pid, deadline_ms) else null;
    if (code == null) {
        _ = l.kill(-pid, l.SIG.KILL); // the worker and the child it cloned (US-04)
        _ = l.kill(pid, l.SIG.KILL);
        _ = waitExit(pid);
        removeTmps(blobs_root, pid);
        return .truncated;
    }
    if (code.? != 0) { // killed or failed: its temporaries are left too (US-04)
        removeTmps(blobs_root, pid);
        return .failed;
    }
    return if (parse(line.?)) |r| .{ .done = r } else .failed;
}

/// Reaps `pid` and gives its exit code; with a deadline, null (not reaped) when it passed first.
fn waitBy(pid: l.pid_t, deadline_ms: ?i64) ?u8 {
    const d = deadline_ms orelse return waitExit(pid);
    while (@import("monitor.zig").nowMs() < d) {
        var status: i32 = 0;
        const rc = l.waitpid(pid, &status, l.W.NOHANG);
        if (l.errno(rc) == .SUCCESS and rc != 0) return codeOf(@bitCast(status));
        if (l.errno(rc) != .SUCCESS and l.errno(rc) != .INTR) return 1;
        var ts = l.timespec{ .sec = 0, .nsec = 20_000_000 };
        _ = l.nanosleep(&ts, null);
    }
    return null;
}

fn codeOf(s: u32) u8 {
    return if (l.W.IFEXITED(s)) l.W.EXITSTATUS(s) else 1;
}

fn waitExit(pid: l.pid_t) u8 {
    var status: i32 = 0;
    while (true) {
        const rc = l.waitpid(pid, &status, 0);
        const e = l.errno(rc);
        if (e == .INTR) continue;
        if (e != .SUCCESS) return 1;
        break;
    }
    return codeOf(@bitCast(status));
}

test "parse reads a well-formed result line" {
    const r = parse("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff 2 5 1024\n").?;
    try std.testing.expectEqual(@as(u32, 2), r.dirs);
    try std.testing.expectEqual(@as(u64, 5), r.files);
    try std.testing.expectEqual(@as(u64, 1024), r.bytes);
    try std.testing.expectEqual(@as(u8, 0x00), r.manifest_hash[0]);
    try std.testing.expectEqual(@as(u8, 0xff), r.manifest_hash[31]);
}

test "parse refuses a short hash or missing fields" {
    try std.testing.expectEqual(@as(?Result, null), parse("abcd 1 2 3"));
    try std.testing.expectEqual(@as(?Result, null), parse("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff 1 2"));
}

test "dirsOf lists only the writable mounts, indexed in order (SN-08)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const mounts = [_]abi.Mount{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" }, // no writable layer
        .{ .kind = .path_rw, .source = "/host/proj", .target = "/srv/project" }, // index 0
        .{ .kind = .path_ro, .source = "/host/ref", .target = "/srv/ref" }, // no writable layer
        .{ .kind = .scratch, .source = "", .target = "/tmp" }, // index 1
    };
    const dirs = dirsOf(arena_state.allocator(), &mounts).?;
    try std.testing.expectEqual(@as(usize, 2), dirs.len);
    try std.testing.expectEqual(@as(u32, 0), dirs[0].index);
    try std.testing.expectEqualStrings("/srv/project", dirs[0].tree);
    try std.testing.expectEqual(@as(u32, 1), dirs[1].index);
    try std.testing.expectEqualStrings("/tmp", dirs[1].tree);
}

test "a capture past its deadline is cut off: the process group killed, the worker reaped (US-04)" {
    var p: [2]l.fd_t = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&p, .{ .CLOEXEC = true })));
    const fr = l.fork();
    if (fr == 0) { // a worker that never answers, with a child of its own in its group
        _ = l.setpgid(0, 0);
        _ = l.fork();
        var ts = l.timespec{ .sec = 30, .nsec = 0 };
        _ = l.nanosleep(&ts, null);
        l.exit(0);
    }
    _ = l.close(p[1]);
    const pid: l.pid_t = @intCast(fr);
    _ = l.setpgid(pid, pid); // as the child does, so the group exists before the kill
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    // The temporaries a cut-off capture leaves carry the worker's pid; another process's stay.
    var rbuf: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&rbuf, "/tmp/zc-capture-test-{d}", .{l.getpid()}, 0);
    _ = l.mkdir(root.ptr, 0o700);
    const mine = try tmpFile(root, pid, 1);
    const other = try tmpFile(root, pid + 100000, 1);
    defer {
        _ = l.unlink(other.ptr);
        _ = l.rmdir(root.ptr);
    }
    const t0 = @import("monitor.zig").nowMs();
    const out = collect(arena_state.allocator(), pid, p[0], t0 + 200, root);
    const took = @import("monitor.zig").nowMs() - t0;
    try std.testing.expect(out == .truncated);
    try std.testing.expect(took < 2000);
    var st: i32 = 0;
    try std.testing.expectEqual(l.E.CHILD, l.errno(l.waitpid(pid, &st, l.W.NOHANG))); // reaped
    var tries: u32 = 0; // the killed grandchild is reaped by its new parent, not by us
    while (l.errno(l.kill(-pid, @fromBackingInt(@intCast(0)))) != .SRCH and tries < 100) : (tries += 1) {
        var ts = l.timespec{ .sec = 0, .nsec = 10_000_000 };
        _ = l.nanosleep(&ts, null);
    }
    try std.testing.expectEqual(l.E.SRCH, l.errno(l.kill(-pid, @fromBackingInt(@intCast(0))))); // the group is gone
    try std.testing.expectEqual(l.E.NOENT, l.errno(l.access(mine.ptr, 0))); // its temporary removed
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.access(other.ptr, 0))); // another's kept
}

var tmp_names: [2][96]u8 = undefined;
var tmp_n: usize = 0;

fn tmpFile(root: []const u8, pid: l.pid_t, seq: u64) ![:0]const u8 {
    const name = try std.fmt.bufPrintSentinel(&tmp_names[tmp_n % 2], "{s}/.tmp.{d}.{d}", .{ root, pid, seq }, 0);
    tmp_n += 1;
    const fd = l.open(name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (l.errno(fd) != .SUCCESS) return error.Io;
    _ = l.close(@intCast(fd));
    return name;
}

test "a capture that answers before its deadline gives its result" {
    var p: [2]l.fd_t = undefined;
    try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&p, .{ .CLOEXEC = true })));
    const fr = l.fork();
    if (fr == 0) {
        const line = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff 1 2 3\n";
        _ = l.write(p[1], line, line.len);
        l.exit(0);
    }
    _ = l.close(p[1]);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const out = collect(arena_state.allocator(), @intCast(fr), p[0], @import("monitor.zig").nowMs() + 5000, "/nonexistent");
    try std.testing.expect(out == .done);
    try std.testing.expectEqual(@as(u64, 3), out.done.bytes);
}

test "the captures of a subtree run side by side under one deadline (DL-22)" {
    var pend: [3]Pending = undefined;
    for (&pend) |*pp| {
        var p: [2]l.fd_t = undefined;
        try std.testing.expectEqual(l.E.SUCCESS, l.errno(l.pipe2(&p, .{ .CLOEXEC = true })));
        const fr = l.fork();
        if (fr == 0) {
            _ = l.setpgid(0, 0);
            var ts = l.timespec{ .sec = 30, .nsec = 0 };
            _ = l.nanosleep(&ts, null);
            l.exit(0);
        }
        _ = l.close(p[1]);
        _ = l.setpgid(@intCast(fr), @intCast(fr));
        pp.* = .{ .pid = @intCast(fr), .fd = p[0] };
    }
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var out: [3]Outcome = undefined;
    const t0 = @import("monitor.zig").nowMs();
    collectAll(arena_state.allocator(), &pend, t0 + 300, "/nonexistent", &out);
    const took = @import("monitor.zig").nowMs() - t0;
    for (out) |o| try std.testing.expect(o == .truncated);
    try std.testing.expect(took < 900); // one deadline for all three, not one each
}

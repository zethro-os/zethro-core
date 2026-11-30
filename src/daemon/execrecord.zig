//! The `exec` entries of one listener (04-ledger LX-05, LX-10, LX-12, LX-13): a notified `execve` or
//! `execveat` starts a `zcore-worker execprobe`, and the entry is appended before the call goes
//! on. The monitor never waits for the probe: it polls the reply, so the wall budget always fires
//! (OV-11), and while a probe runs its pipe stands in for the listener, so the cell's notified
//! calls wait, one at a time. The cell's end kills the probe.
//!
//! The reply is the cell's bytes through a process that read them, so it is validated here
//! (OV-03). The key of `args` stays in the daemon. Single-threaded: the monitor owns this.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const proc = @import("procstatus.zig");
const execlink = @import("execlink.zig");
const Window = @import("denyrate.zig").Window;
const cap = abi.cap;
const xe = abi.exec_entry;
const Notice = linux.listener.Notice;
const S = l.syscalls.X64;

pub const Recorder = struct {
    /// The probe's reply pipe, -1 when none runs.
    fd: l.fd_t = -1,
    pid: l.pid_t = 0,
    notice: Notice = undefined,
    /// The rate of `exec` calls, the cell's within `--exec-rate` (LX-13).
    window: Window,

    pub fn isExec(nr: u32) bool {
        return nr == @backingInt(S.execve) or nr == @backingInt(S.execveat);
    }

    /// Starts the probe of `n`, admitted by the rate (LX-13). A probe that cannot start fails the
    /// call (LX-12).
    pub fn begin(self: *Recorder, ctx: Ctx, n: Notice, sink: anytype) void {
        self.notice = n;
        if (!self.spawn(ctx.worker, n)) finish(ctx, n, null, .failed, sink);
    }

    /// The probe's pipe is ready: its reply, or its end without one.
    pub fn ready(self: *Recorder, ctx: Ctx, sink: anytype) void {
        var buf: [xe.reply_max]u8 = undefined;
        const n = l.read(self.fd, &buf, buf.len); // non-blocking; a whole reply, one pipe write
        self.end();
        const reply = if (l.errno(n) == .SUCCESS) parse(buf[0..n]) else null;
        finish(ctx, self.notice, reply, .failed, sink);
    }

    /// Ends a running probe and reaps it.
    pub fn end(self: *Recorder) void {
        if (self.fd < 0) return;
        _ = l.close(self.fd);
        self.fd = -1;
        _ = l.kill(self.pid, l.SIG.KILL);
        var status: i32 = 0;
        while (l.errno(l.waitpid(self.pid, &status, 0)) == .INTR) {}
    }

    fn spawn(self: *Recorder, worker: [:0]const u8, n: Notice) bool {
        var p: [2]l.fd_t = undefined;
        if (l.errno(l.pipe2(&p, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) return false;
        var nums: [5][24]u8 = undefined;
        const fr = l.fork();
        if (l.errno(fr) != .SUCCESS) {
            _ = l.close(p[0]);
            _ = l.close(p[1]);
            return false;
        }
        if (fr == 0) {
            _ = l.fcntl(p[1], l.F.SETFD, 0); // `dup2` onto itself would keep close-on-exec
            _ = l.dup2(p[1], 3);
            linux.closeFrom(4);
            const argv = probeArgv(worker, n, &nums) catch l.exit(127);
            const envp = [_:null]?[*:0]const u8{};
            _ = l.execve(worker.ptr, &argv, &envp);
            l.exit(127);
        }
        _ = l.close(p[1]);
        self.fd = p[0];
        self.pid = @intCast(fr);
        return true;
    }
};

/// A call past the rate: no probe, one refused entry (LX-13).
pub fn pastRate(ctx: Ctx, n: Notice, sink: anytype) void {
    finish(ctx, n, null, .refused, sink);
}

/// What a listener hands its recorder: its descriptor, its cell, the key of `args`, the worker
/// and the cell's records, whose `exec` grants are checked (03-capabilities EX-06).
pub const Ctx = struct {
    listener: l.fd_t,
    cell: u64,
    key: *const [xe.hash_len]u8,
    worker: [:0]const u8,
    records: []const cap.Record = &.{},
    /// The profile's `memfd_exec` (EX-09).
    memfd: bool = false,
};

/// Whether the way in is not granted: a loader whose path no live grant names or that names no
/// program, or a `memfd` without `memfd_exec` (03-capabilities EX-08, EX-09).
pub fn ungranted(records: []const cap.Record, memfd: bool, e: xe.Exec) bool {
    return switch (e.via) {
        .memfd => !memfd,
        .loader => e.loaded.len == 0 or e.cut or for (records) |r| {
            const live = r.type == .exec and r.state == .live;
            if (live and std.mem.eql(u8, r.resource.exec.path, e.path)) break false;
        } else true,
        else => false,
    };
}

/// Whether a call that reads as the loader is a static position-independent program a live grant
/// names, path and hash: it then runs as itself. The runtime view's loader stays a loader call.
pub fn direct(records: []const cap.Record, e: xe.Exec, content: [xe.hash_len]u8) bool {
    if (e.via != .loader or std.mem.eql(u8, e.path, abi.model_server.interpreter)) return false;
    for (records) |r| {
        if (r.type != .exec or r.state != .live) continue;
        const x = r.resource.exec;
        if (std.mem.eql(u8, x.path, e.path) and std.mem.eql(u8, &x.hash, &content)) return true;
    }
    return false;
}

/// Whether a file at `path` with `content` is refused: the path is a grant's, live or revoked,
/// and the hash no live one's (EX-06). A path no grant names is not checked here.
pub fn hashRefused(records: []const cap.Record, path: []const u8, content: [xe.hash_len]u8) bool {
    var named = false;
    for (records) |r| {
        if (r.type != .exec or !std.mem.eql(u8, r.resource.exec.path, path)) continue;
        if (r.state == .live and std.mem.eql(u8, &r.resource.exec.hash, &content)) return false;
        named = true;
    }
    return named;
}

/// A profile entry's pin: its `sha256`, or the file hashed by the daemon (EX-07). A path with a
/// link in it is refused, since the probe names a program by its target (LX-10).
pub fn pinOf(path: []const u8, sha256: ?[]const u8) error{ Unreadable, Linked }![xe.hash_len]u8 {
    var pb: [4096]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&pb, "{s}", .{path}, 0) catch return error.Unreadable;
    if (execlink.linked(z)) return error.Linked;
    const hex = sha256 orelse return fileHash(z);
    var hash: [xe.hash_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&hash, hex) catch return error.Unreadable;
    return hash;
}

/// The bound of a file the daemon hashes on its loop (EX-07).
const fill_max = 256 * 1024 * 1024;

/// The SHA-256 of the regular file at `path`, at most `fill_max`, read as the daemon's user with
/// no link followed and without blocking: a FIFO or a device is refused, never read.
pub fn fileHash(path: [:0]const u8) error{Unreadable}![xe.hash_len]u8 {
    const rc = linux.openPlain(path, .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true });
    if (l.errno(rc) != .SUCCESS) return error.Unreadable;
    const fd: l.fd_t = @intCast(rc);
    defer _ = l.close(fd);
    var st: l.Statx = undefined;
    const mask: l.STATX = .{ .TYPE = true, .SIZE = true };
    if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, mask, &st)) != .SUCCESS) return error.Unreadable;
    if (st.mode & l.S.IFMT != l.S.IFREG or st.size > fill_max) return error.Unreadable;
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [64 * 1024]u8 = undefined;
    var left: u64 = fill_max;
    while (left > 0) {
        const n = l.read(fd, &buf, buf.len);
        if (l.errno(n) != .SUCCESS) return error.Unreadable;
        if (n == 0) break;
        h.update(buf[0..n]);
        left -|= n;
    }
    var out: [xe.hash_len]u8 = undefined;
    h.final(&out);
    return out;
}

const Reply = struct { refuse: l.E, content: [xe.hash_len]u8, exec: xe.Exec };

fn parse(bytes: []const u8) ?Reply {
    if (bytes.len < xe.reply_fixed) return null;
    const refuse = std.enums.fromInt(l.E, bytes[0]) orelse return null;
    const e = xe.decode(bytes[xe.reply_fixed..]) orelse return null;
    if (refuse == .SUCCESS and e.unread) return null; // a call goes on only with a hash (LX-10)
    return .{ .refuse = refuse, .content = bytes[1..xe.reply_fixed].*, .exec = e };
}

/// The vector of the probe for call `n`: `execve(path, argv, envp)` or
/// `execveat(dirfd, path, argv, envp, flags)`. The numbers are the call's, parsed there.
fn probeArgv(worker: [:0]const u8, n: Notice, nums: *[5][24]u8) ![7:null]?[*:0]const u8 {
    const at = n.nr == @backingInt(S.execveat);
    const dirfd: i32 = if (at) @truncate(@as(i64, @bitCast(n.args[0]))) else l.AT.FDCWD;
    const flags: u32 = if (at) @truncate(n.args[4]) else 0;
    const i: usize = @intFromBool(at);
    return .{
        worker.ptr,
        "execprobe",
        (try std.fmt.bufPrintSentinel(&nums[0], "{d}", .{n.pid}, 0)).ptr,
        (try std.fmt.bufPrintSentinel(&nums[1], "{d}", .{dirfd}, 0)).ptr,
        (try std.fmt.bufPrintSentinel(&nums[2], "{d}", .{n.args[i]}, 0)).ptr,
        (try std.fmt.bufPrintSentinel(&nums[3], "{d}", .{n.args[i + 1]}, 0)).ptr,
        (try std.fmt.bufPrintSentinel(&nums[4], "{d}", .{flags}, 0)).ptr,
    };
}

/// The entry, then the answer (LE-05): a reply and a line appended let the call go on; anything
/// else fails it (LX-12). A caller gone from the call, or a path that names nothing, starts nothing
/// and makes no entry. `failure` is the entry's outcome when the call does not go on.
fn finish(ctx: Ctx, n: Notice, reply: ?Reply, failure: abi.LedgerOutcome, sink: anytype) void {
    const refuse: l.E = if (reply) |r| r.refuse else .PERM;
    if (refuse == .NOENT or refuse == .NOTDIR) {
        return linux.listener.notifyAnswer(ctx.listener, n.id, refuse);
    }
    var e = if (reply) |r| r.exec else xe.Exec{ .unread = true };
    if (reply) |r| if (refuse == .SUCCESS) {
        if (direct(ctx.records, e, r.content)) { // a static program granted runs as itself (EX-08)
            e.via = .path;
            e.loaded = "";
            e.loaded_content = @splat(0);
        }
        const own = hashRefused(ctx.records, e.path, r.content); // a granted path, changed: `hash`
        e.ungranted = !own and ungranted(ctx.records, ctx.memfd, e);
        const program = e.loaded.len > 0 and hashRefused(ctx.records, e.loaded, e.loaded_content);
        e.hash = !e.ungranted and (program or own);
    };
    const no = e.hash or e.ungranted;
    const go = refuse == .SUCCESS and !no;
    e.pid = proc.cellPid(n.pid);
    e.ppid = proc.cellParent(n.pid, e.pid);
    if (go) e.args = xe.keyed(ctx.key, &e.args) else e.args = @splat(0);
    // The call is held until the answer, so the pids above named the caller if it is still here.
    if (!linux.listener.notifyValid(ctx.listener, n.id)) return;
    var buf: [xe.detail_max]u8 = undefined;
    const content = if (reply) |r| r.content else std.mem.zeroes([xe.hash_len]u8);
    sink.last_ok = false;
    const outcome = if (go) .allowed else if (no) .refused else failure;
    sink.appendCell(ctx.cell, .exec, outcome, content, xe.encode(&buf, e));
    if (go and sink.last_ok) {
        linux.listener.notifyContinue(ctx.listener, n.id);
    } else {
        const errno: l.E = if (go) .PERM else if (no) .ACCES else refuse;
        linux.listener.notifyAnswer(ctx.listener, n.id, errno);
    }
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "a reply is validated before it is used (OV-03)" {
    var buf: [xe.reply_max]u8 = undefined;
    buf[0] = 0;
    buf[1..xe.reply_fixed].* = @splat(5);
    const out = buf[xe.reply_fixed..][0..xe.detail_max];
    const d = xe.encode(out, .{ .via = .loader, .path = "/lib/ld" });
    const whole = buf[0 .. xe.reply_fixed + d.len];
    const r = parse(whole).?;
    try t.expectEqual(xe.Via.loader, r.exec.via);
    try t.expectEqualStrings("/lib/ld", r.exec.path);
    try t.expectEqual(@as(u8, 5), r.content[31]);
    try t.expectEqual(l.E.SUCCESS, r.refuse);
    try t.expect(parse(whole[0 .. whole.len - 1]) == null);
    const unhashed = xe.encode(out, .{ .unread = true });
    try t.expect(parse(buf[0 .. xe.reply_fixed + unhashed.len]) == null);
    buf[0] = @backingInt(l.E.ACCES);
    try t.expect(parse(buf[0 .. xe.reply_fixed + unhashed.len]) != null);
    try t.expect(parse(whole[0..xe.reply_fixed]) == null);
    try t.expect(parse("") == null);
}

test "the probe's vector reads both calls" {
    var nums: [5][24]u8 = undefined;
    const nr_ve = @backingInt(S.execve);
    const args_ve = [6]u64{ 10, 20, 30, 0, 0, 0 };
    const ve = Notice{ .id = 1, .pid = 9, .nr = nr_ve, .arch = 0, .args = args_ve };
    const a = try probeArgv("/w", ve, &nums);
    try t.expectEqualStrings("-100", std.mem.span(a[3].?));
    try t.expectEqualStrings("10", std.mem.span(a[4].?));
    try t.expectEqualStrings("20", std.mem.span(a[5].?));
    try t.expectEqualStrings("0", std.mem.span(a[6].?));
    const nr_at = @backingInt(S.execveat);
    const args = [6]u64{ 7, 40, 50, 60, 0x1000, 0 };
    const vat = Notice{ .id = 1, .pid = 9, .nr = nr_at, .arch = 0, .args = args };
    const b = try probeArgv("/w", vat, &nums);
    try t.expectEqualStrings("7", std.mem.span(b[3].?));
    try t.expectEqualStrings("40", std.mem.span(b[4].?));
    try t.expectEqualStrings("50", std.mem.span(b[5].?));
    try t.expectEqualStrings("4096", std.mem.span(b[6].?));
}

test "only execve and execveat are recorded" {
    try t.expect(Recorder.isExec(@backingInt(S.execve)));
    try t.expect(Recorder.isExec(@backingInt(S.execveat)));
    try t.expect(!Recorder.isExec(@backingInt(S.ptrace)));
}

test "a granted path runs only with a granted hash; another path is not checked here (EX-06)" {
    const pin: [xe.hash_len]u8 = @splat(1);
    const other: [xe.hash_len]u8 = @splat(2);
    const exec = abi.cap.Resource{ .exec = .{ .path = "/srv/t/a", .hash = pin, .args = .any } };
    const run = abi.cap.RightSet.initOne(.run);
    const cell = abi.cap.CellId{ .host = 1, .id = 3 };
    var recs = [_]abi.cap.Record{
        .{
            .cell = cell,
            .handle = 1,
            .type = .exec,
            .resource = exec,
            .rights = run,
            .origin = .profile,
        },
    };
    try t.expect(!hashRefused(&recs, "/srv/t/a", pin));
    try t.expect(hashRefused(&recs, "/srv/t/a", other));
    try t.expect(!hashRefused(&recs, "/srv/t/b", other));
    recs[0].state = .revoked;
    try t.expect(hashRefused(&recs, "/srv/t/a", pin)); // a revoked grant still names its path
}

test "the daemon hashes a path it can read, and fails one it cannot (EX-07)" {
    var pb: [64]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pb, "/tmp/zc-filehash-{d}", .{l.getpid()}, 0);
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    try t.expect(l.errno(fd) == .SUCCESS);
    _ = l.write(@intCast(fd), "abc", 3);
    _ = l.close(@intCast(fd));
    defer _ = l.unlink(path);
    var want: [xe.hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("abc", &want, .{});
    try t.expectEqualSlices(u8, &want, &try fileHash(path));
    try t.expectError(error.Unreadable, fileHash("/zc-filehash-missing"));
    try t.expectError(error.Unreadable, fileHash("/dev/zero")); // never read: not a regular file
    try t.expectError(error.Linked, pinOf("/proc/self/exe", null));
}

test "a static position-independent program an entry names runs as itself (EX-08)" {
    const pin: [xe.hash_len]u8 = @splat(4);
    const ld = abi.model_server.interpreter;
    const exec = struct {
        fn of(path: []const u8, hash: [xe.hash_len]u8, state: cap.State) cap.Record {
            const res: cap.Resource = .{ .exec = .{ .path = path, .hash = hash, .args = .any } };
            const cell = cap.CellId{ .host = 1, .id = 3 };
            const run = cap.RightSet.initOne(.run);
            return .{
                .cell = cell,
                .handle = 1,
                .type = .exec,
                .resource = res,
                .rights = run,
                .origin = .profile,
                .state = state,
            };
        }
    }.of;
    const recs = [_]cap.Record{
        exec("/usr/local/bin/sp", pin, .live),
        exec(ld, pin, .live),
        exec("/srv/t/old", pin, .revoked),
    };
    const sp = xe.Exec{ .via = .loader, .path = "/usr/local/bin/sp" };
    try t.expect(direct(&recs, sp, pin));
    try t.expect(!direct(&recs, sp, @splat(5))); // another file at its path: a loader call, refused
    try t.expect(!direct(&recs, .{ .via = .loader, .path = ld }, pin)); // the loader stays one
    try t.expect(!direct(&recs, .{ .via = .loader, .path = "/srv/t/old" }, pin)); // revoked
    try t.expect(!direct(&recs, .{ .via = .path, .path = "/usr/local/bin/sp" }, pin));
    try t.expect(!direct(&.{}, sp, pin));
}

test "a loader runs only granted and with its program; a memfd only allowed (EX-08, EX-09)" {
    const ld = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
    const exec = abi.cap.Resource{ .exec = .{ .path = ld, .hash = @splat(1), .args = .any } };
    const run = abi.cap.RightSet.initOne(.run);
    const cell = abi.cap.CellId{ .host = 1, .id = 3 };
    const recs = [_]abi.cap.Record{
        .{
            .cell = cell,
            .handle = 1,
            .type = .exec,
            .resource = exec,
            .rights = run,
            .origin = .profile,
        },
    };
    const call = xe.Exec{ .via = .loader, .path = ld, .loaded = "/usr/bin/true" };
    try t.expect(ungranted(&.{}, false, call));
    try t.expect(!ungranted(&recs, false, call));
    try t.expect(ungranted(&recs, false, .{ .via = .loader, .path = ld })); // no program named
    try t.expect(ungranted(&recs, false, .{ .via = .memfd, .path = "/memfd:x" }));
    try t.expect(!ungranted(&recs, true, .{ .via = .memfd, .path = "/memfd:x" }));
    try t.expect(!ungranted(&.{}, false, .{ .via = .path, .path = "/usr/bin/true" }));
}

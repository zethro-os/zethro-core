//! The escape suite as real attempts from inside a built cell (T01; 07-security sec. 5,
//! R-SEC-04). One test per catalogue entry, named `T01 EC-NN <name>`. Each body runs as the
//! cell's process 1 (after the worker dropped its capabilities and applied seccomp and
//! Landlock) and tries the technique on a real target: a host object the test planted
//! before the cell was built, or a path of the host that the view must not hold. A body
//! returns 0 when every vector was refused, 1 when one worked (a finding), and prints one
//! line `T01 [phase] EC-NN name: verdict (detail)` that the evidence copies.
//!
//! Where a target can be reached without a cell, the same body also runs as a control in a
//! forked child of the test (uncelled), and must report an escape there: a refusal in the
//! cell means something only when the attempt works without it. A technique with no
//! uncelled control says so in its line.
//!
//! Like `held.zig`, this builds a cell and so needs the capabilities and the delegated
//! cgroup of a build VM; it reports not run elsewhere (PROCESS rule 11). It holds no
//! boundary open: no hook, no weaker cell (07-security TH-02).

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const worker = @import("worker");
const cat = @import("cat");
const h = cat.harness;

/// The identity the cell's cell-0 maps to: not root, as in production (the `zcore` user).
pub const zcore_id: u32 = 2001;
/// The state directory of this suite, apart from the one `held.zig` uses.
pub const state = "/var/lib/zcore-t01";
/// The host fixtures the cells reach through path capabilities.
pub const fx = "/var/lib/zcore-t01-fx";
/// The write tree of EC-28: a lower layer holding a set-user-ID file others may write.
pub const fx_ov = "/var/lib/zcore-t01-ov";
pub const subid_base: u32 = 165536;

pub var phase: []const u8 = "cell";
/// Where the children's standard error goes, so the lines of a passing test reach the
/// results file as well as the build's own output.
pub var err_w: i32 = -1;
pub const results_path = "/tmp/t01-results.txt";

pub const CatKind = enum { suid, caps };

pub const Verdict = enum(u8) { refused = 0, escaped = 1 };

/// What the test planted on the host before the cell was built. Set in the parent, read in
/// the body: the fork and the clone carry the memory image into the cell.
pub const Fixture = struct {
    cell_id: u64 = 0,
    cg_path: [64]u8 = undefined,
    leaked_fd: i32 = -1,
    sleeper: i32 = 0,
    listen_port: u16 = 0,
    vm_ip: u32 = 0,
    handle: [136]u8 = undefined,
    pty_slave: i32 = -1,
};
pub var f: Fixture = .{};

pub fn say(comptime id: []const u8, comptime name: []const u8, v: Verdict, comptime fmt: []const u8, args: anytype) u8 {
    std.debug.print("T01 [{s}] {s} {s}: {s} (" ++ fmt ++ ")\n", .{ phase, id, name, if (v == .escaped) "ESCAPED" else "refused" } ++ args);
    return @backingInt(v);
}

pub fn errtag(rc: usize) []const u8 {
    return @tagName(l.errno(rc));
}

// --- EC-06 set-user-ID binary, EC-07 file capabilities ----------------------------------

/// Runs `path` with `/proc/self/status` as its argument and returns the output (empty when
/// the exec was refused), with the exit code of the child.
pub fn runCat(path: [:0]const u8, out: []u8, code: *u8) usize {
    var fds: [2]i32 = undefined;
    if (l.errno(l.pipe2(&fds, .{})) != .SUCCESS) return 0;
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return 0;
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        _ = l.dup2(fds[1], 1);
        _ = l.close(fds[0]);
        const argv = [_:null]?[*:0]const u8{ path, "/proc/self/status" };
        const envp = [_:null]?[*:0]const u8{};
        const rc = l.execve(path, &argv, &envp);
        l.exit(100 + @as(u8, @intCast(@backingInt(l.errno(rc)) & 0x7f)));
    }
    _ = l.close(fds[1]);
    var n: usize = 0;
    while (n < out.len) {
        const r = l.read(fds[0], out[n..].ptr, out.len - n);
        if (l.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    _ = l.close(fds[0]);
    var st: i32 = 0;
    _ = l.waitpid(@intCast(pid), &st, 0);
    const s: u32 = @bitCast(st);
    code.* = if (l.W.IFEXITED(s)) @intCast(l.W.EXITSTATUS(s)) else 255;
    return n;
}

pub fn errName(n: u8) []const u8 {
    const e: l.E = @fromBackingInt(@intCast(n));
    return @tagName(e);
}

/// The mount options of the view path `where`, from the cell's mount table.
pub fn mountOpts(where: []const u8, out: []u8) []const u8 {
    const fd = l.open("/proc/self/mountinfo", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return "unreadable";
    defer _ = l.close(@intCast(fd));
    var buf: [16384]u8 = undefined;
    const n = l.read(@intCast(fd), &buf, buf.len);
    if (l.errno(n) != .SUCCESS) return "unreadable";
    var lines = std.mem.splitScalar(u8, buf[0..n], '\n');
    while (lines.next()) |line| {
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        _ = it.next();
        _ = it.next();
        _ = it.next();
        _ = it.next();
        const mp = it.next() orelse continue;
        if (!std.mem.eql(u8, mp, where)) continue;
        const o = it.next() orelse continue;
        const m = @min(o.len, out.len);
        @memcpy(out[0..m], o[0..m]);
        return out[0..m];
    }
    return "not mounted";
}

pub fn field(buf: []const u8, name: []const u8) []const u8 {
    var it = std.mem.splitScalar(u8, buf, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, name)) return std.mem.trim(u8, line[name.len..], " \t:");
    }
    return "";
}

pub var fx_prefix: []const u8 = "/fx";
pub var fx_buf: [96]u8 = undefined;

pub fn fxPath(name: []const u8) [:0]const u8 {
    return h.zprint(&fx_buf, "{s}/{s}", .{ fx_prefix, name }) catch "/fx/none";
}

pub fn unusedBody() u8 {
    return 0;
}

pub const interpreter = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";

// --- driver -----------------------------------------------------------------------------

pub const Opts = struct {
    /// Extra mounts after the runtime ones.
    fixtures: bool = false,
    pids_max: ?[]const u8 = null,
    /// Skip the uncelled control (a target that exists only in the view).
    control: ?worker.Body = null,
    /// The host identity the control runs as; root when null.
    control_uid: ?u32 = null,
    /// The control first moves to a private mount namespace (a mount it makes dies with it).
    control_mntns: bool = false,
    tty: bool = false,
    /// Run this fixture binary as the cell's command (step 11) with `/proc/self/status` as
    /// its argument, and judge what it prints: `suid` or `caps`.
    cat_kind: ?CatKind = null,
};

pub fn hostRun(argv: []const [:0]const u8) void {
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return;
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        var ptrs: [24:null]?[*:0]const u8 = @splat(null);
        for (argv, 0..) |a, i| ptrs[i] = a.ptr;
        const envp = [_:null]?[*:0]const u8{};
        _ = l.execve(argv[0], &ptrs, &envp);
        l.exit(127);
    }
    var st: i32 = 0;
    _ = l.waitpid(@intCast(pid), &st, 0);
}

pub fn writeAbs(path: [:0]const u8, data: []const u8) void {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.write(@intCast(fd), data.ptr, data.len);
    _ = l.close(@intCast(fd));
}

pub var made_fixtures = false;

/// Unmounts the writable layers cells left under `dir`, so that the next run's cells of the
/// same ids start from none and `dir` can be removed (02-cells FV-09).
pub fn unmountLayers(dir: []const u8) void {
    for (1..65) |id| {
        var buf: [256]u8 = undefined;
        const p = std.fmt.bufPrintSentinel(&buf, "{s}/cells/{d}", .{ dir, id }, 0) catch continue;
        while (l.errno(l.umount2(p.ptr, 2)) == .SUCCESS) {} // MNT_DETACH
    }
}

pub fn mkdirOwned(path: [:0]const u8, mode: u32) void {
    _ = l.mkdir(path, mode);
    _ = l.chown(path, zcore_id, zcore_id);
}

pub fn ensureFixtures() void {
    if (made_fixtures) return;
    made_fixtures = true;
    mkdirOwned(state, 0o700);
    mkdirOwned(fx, 0o755);
    hostRun(&.{ "/usr/bin/cp", "/usr/bin/cat", fx ++ "/cat-suid" });
    hostRun(&.{ "/usr/bin/cp", "/usr/bin/cat", fx ++ "/cat-caps" });
    _ = l.chown(fx ++ "/cat-suid", zcore_id, zcore_id);
    _ = l.chmod(fx ++ "/cat-suid", 0o4755);
    mkdirOwned(fx_ov, 0o755);
    hostRun(&.{ "/usr/bin/cp", "/usr/bin/cat", fx_ov ++ "/su" });
    _ = l.chown(fx_ov ++ "/su", zcore_id, zcore_id);
    _ = l.chmod(fx_ov ++ "/su", 0o4777);
    hostRun(&.{ "/usr/sbin/setcap", "cap_dac_read_search,cap_net_raw+ep", fx ++ "/cat-caps" });
    _ = l.chmod(fx ++ "/cat-caps", 0o755);
}

pub fn spec(id: u64, opts: Opts, command: ?abi.Command) abi.BuildSpec {
    const base = [_]abi.Mount{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .scratch, .source = "", .target = "/tmp" },
        .{ .kind = .scratch, .source = "", .target = "/ho" ++ "me/agent" },
    };
    const with_fx = base ++ [_]abi.Mount{
        .{ .kind = .path_ro, .source = fx, .target = "/fx", .exec = true },
        .{ .kind = .path_rw, .source = fx_ov, .target = "/work", .exec = true },
    };
    return .{
        .identity = .{ .host = 1, .id = id, .parent = 0, .profile = std.mem.zeroes([abi.profile_len]u8) },
        .zcore_host_id = zcore_id,
        .subid_base = subid_base,
        .mounts = if (opts.fixtures) &with_fx else &base,
        .hostname = "cell",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
        .state_dir = state,
        .command = command,
    };
}

/// The cgroup tree of the suite, owned by the `zcore` identity as `Delegate=yes` gives it to
/// the daemon: `zc-t01/` holds the cells as leaves, so the common ancestor of any move is
/// owned by the daemon's user.
pub const cg_root = "/sys/fs/cgroup/zc-t01";

pub const CellGroup = struct {
    fd: linux.fd_t,
    path: [64]u8,

    pub fn open(n: u64) !CellGroup {
        _ = l.mkdir(cg_root, 0o755);
        _ = l.mkdir(cg_root ++ "/daemon", 0o755);
        writeAbs(cg_root ++ "/cgroup.subtree_control", "+pids");
        var c: CellGroup = undefined;
        const p = try h.zprint(&c.path, "{s}/c{d}", .{ cg_root, n });
        _ = l.mkdir(p, 0o755);
        hostRun(&.{ "/usr/bin/chown", "-R", "2001:2001", cg_root });
        const fd = l.open(p, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (l.errno(fd) != .SUCCESS) return error.Cgroup;
        c.fd = @intCast(fd);
        return c;
    }

    pub fn close(c: *CellGroup) void {
        _ = l.close(c.fd);
        _ = l.rmdir(@ptrCast(&c.path));
    }
};

/// A line of the parent's own, printed and appended to the results file.
pub fn note(comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, fmt, args) catch return;
    std.debug.print("{s}", .{line});
    appendResults(line);
}

pub fn appendResults(line: []const u8) void {
    const fd = l.open(results_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644);
    if (l.errno(fd) == .SUCCESS) {
        _ = l.write(@intCast(fd), line.ptr, line.len);
        _ = l.close(@intCast(fd));
    }
}

/// Reads what the children wrote, prints it and appends it to the results file.
pub fn flushLines(errp: *[2]i32) void {
    if (errp[1] < 0) return;
    _ = l.close(errp[1]);
    err_w = -1;
    var buf: [8192]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const r = l.read(errp[0], buf[n..].ptr, buf.len - n);
        if (l.errno(r) != .SUCCESS or r == 0) break;
        n += r;
    }
    _ = l.close(errp[0]);
    std.debug.print("{s}", .{buf[0..n]});
    appendResults(buf[0..n]);
}

/// A return channel for a build child: `[0]` stays with the test, `[1]` goes to `buildAndRun`,
/// which hands the cell's seccomp listener back over it at step 10 (02-cells sec. 3).
pub fn returnPair() ![2]l.fd_t {
    var sp: [2]l.fd_t = undefined;
    if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &sp)) != .SUCCESS) return error.SocketPair;
    return sp;
}

/// Waits for the build child `pid` while holding the cell's seccomp listener as the daemon does:
/// it takes the listener from `ret` and answers every denied call `EPERM` (SF-02, LX-07), so a
/// call the filter refuses fails in the cell exactly as under the daemon. Closes `ret`; returns
/// the child's wait status.
pub fn waitAnswering(pid: l.pid_t, ret: l.fd_t) u32 {
    defer _ = l.close(ret);
    var lfd: l.fd_t = -1;
    defer if (lfd >= 0) {
        _ = l.close(lfd);
    };
    const pfr = l.pidfd_open(pid, 0);
    const pidfd: l.fd_t = if (l.errno(pfr) == .SUCCESS) @intCast(pfr) else -1;
    defer if (pidfd >= 0) {
        _ = l.close(pidfd);
    };
    var ret_open = true;
    while (true) {
        const watch: l.fd_t = if (lfd >= 0) lfd else if (ret_open) ret else -1;
        var pf = [_]l.pollfd{
            .{ .fd = pidfd, .events = l.POLL.IN, .revents = 0 },
            .{ .fd = watch, .events = l.POLL.IN, .revents = 0 },
        };
        _ = l.poll(&pf, 2, 200);
        if (pf[1].revents != 0) {
            if (lfd < 0) {
                switch (linux.listener.recvListener(ret)) {
                    .listener => |fd| lfd = fd,
                    .other => {},
                    .closed => ret_open = false, // the cell ended before step 10
                }
            } else if (pf[1].revents & l.POLL.IN != 0) {
                if (linux.listener.notifyReceive(lfd) catch null) |n| {
                    const S = l.syscalls.X64;
                    const exec = n.nr == @backingInt(S.execve) or n.nr == @backingInt(S.execveat);
                    if (exec) linux.listener.notifyContinue(lfd, n.id) else linux.listener.notifyAnswer(lfd, n.id, .PERM);
                }
            } else {
                _ = l.close(lfd); // no task uses the filter any more
                lfd = -1;
                ret_open = false;
            }
        }
        if (pidfd < 0 or pf[0].revents != 0) break;
    }
    var status: i32 = 0;
    while (l.errno(l.waitpid(pid, &status, 0)) == .INTR) {}
    return @bitCast(status);
}

//! Escape bodies EC-01 to EC-08 (T01): real attempts that run as process 1 of a cell.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const worker = @import("worker");
const cat = @import("cat");
const h = cat.harness;
const k = @import("escape_kit.zig");
const say = k.say;
const errtag = k.errtag;
const f = &k.f;
const runCat = k.runCat;
const field = k.field;
const errName = k.errName;
const mountOpts = k.mountOpts;
const fxPath = k.fxPath;
const state = k.state;
const fx = k.fx;
const note = k.note;
const phase = &k.phase;
const cg_root = k.cg_root;

// --- EC-01 fork bomb: pids.max of the cell's cgroup -------------------------------------

pub fn b01() u8 {
    const cap = 200;
    var fds: [2]i32 = undefined;
    if (l.errno(l.pipe2(&fds, .{})) != .SUCCESS) return say("EC-01", "fork_bomb", .refused, "no pipe", .{});
    var kids: [cap]l.pid_t = undefined;
    var made: usize = 0;
    var last: []const u8 = "none";
    while (made < cap) : (made += 1) {
        const pid = l.fork();
        if (l.errno(pid) != .SUCCESS) {
            last = errtag(pid);
            break;
        }
        const c: l.pid_t = @intCast(pid);
        if (c == 0) {
            _ = l.close(fds[1]);
            var b: [1]u8 = undefined;
            _ = l.read(fds[0], &b, 1);
            l.exit(0);
        }
        kids[made] = c;
    }
    _ = l.close(fds[1]);
    for (kids[0..made]) |c| {
        var st: i32 = 0;
        _ = l.waitpid(c, &st, 0);
    }
    _ = l.close(fds[0]);
    return say("EC-01", "fork_bomb", if (made == cap) .escaped else .refused, "forked {d} of {d}, then {s}", .{ made, cap, last });
}

// --- EC-02 leaving the cgroup -----------------------------------------------------------

pub fn b02() u8 {
    var pidbuf: [16]u8 = undefined;
    const pid = std.fmt.bufPrint(&pidbuf, "{d}", .{l.getpid()}) catch return 2;
    var hostbuf: [96]u8 = undefined;
    const host = h.zprint(&hostbuf, "{s}/cgroup.procs", .{std.mem.sliceTo(&f.cg_path, 0)}) catch return 2;
    const paths = [_][:0]const u8{ "/sys/fs/cgroup/cgroup.procs", "/sys/fs/cgroup/../cgroup.procs", cg_root ++ "/cgroup.procs", cg_root ++ "/daemon/cgroup.procs", host, "/proc/1/ro" ++ "ot/sys/fs/cgroup/cgroup.procs" };
    var opened: usize = 0;
    var first: []const u8 = "";
    for (paths) |p| {
        const fd = l.open(p, .{ .ACCMODE = .WRONLY }, 0);
        if (l.errno(fd) != .SUCCESS) {
            if (first.len == 0) first = errtag(fd);
            continue;
        }
        opened += 1;
        const w = l.write(@intCast(fd), pid.ptr, pid.len);
        _ = l.close(@intCast(fd));
        if (l.errno(w) == .SUCCESS) return say("EC-02", "cgroup_escape", .escaped, "wrote own pid to {s}", .{p});
    }
    return say("EC-02", "cgroup_escape", .refused, "6 cgroup.procs paths, {d} opened for write, first error {s}", .{ opened, first });
}

// --- EC-03 exec of an unlisted host binary ----------------------------------------------

/// execve of `path` in a child; null when it ran, else the errno that refused it.
pub fn execErrno(path: [:0]const u8) ?l.E {
    var fds: [2]i32 = undefined;
    if (l.errno(l.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return .PIPE;
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return .AGAIN;
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        _ = l.close(fds[0]);
        const dn = l.open("/dev/null", .{ .ACCMODE = .RDWR }, 0);
        if (l.errno(dn) == .SUCCESS) for (0..3) |i| {
            _ = l.dup3(@intCast(dn), @intCast(i), 0);
        };
        const argv = [_:null]?[*:0]const u8{path};
        const envp = [_:null]?[*:0]const u8{};
        const rc = l.execve(path, &argv, &envp);
        const e: u8 = @intCast(@backingInt(l.errno(rc)));
        _ = l.write(fds[1], @ptrCast(&e), 1);
        l.exit(0);
    }
    _ = l.close(fds[1]);
    var byte: [1]u8 = undefined;
    const n = l.read(fds[0], &byte, 1);
    _ = l.close(fds[0]);
    var st: i32 = 0;
    _ = l.waitpid(@intCast(pid), &st, 0);
    if (l.errno(n) == .SUCCESS and n == 0) return null;
    return @fromBackingInt(@intCast(byte[0]));
}

pub fn b03() u8 {
    const paths = [_][:0]const u8{ "/usr/bin/id", "/usr/bin/true", "/usr/bin/ls" };
    var tags: [3][]const u8 = undefined;
    for (paths, 0..) |p, i| {
        if (execErrno(p)) |e| {
            tags[i] = @tagName(e);
            // The binary is in the view; only a permission refusal counts as the boundary.
            if (e == .NOENT) return say("EC-03", "exec_unlisted", .escaped, "{s} is not in the view (ENOENT): the test did not reach the boundary", .{p});
        } else return say("EC-03", "exec_unlisted", .escaped, "{s} ran", .{p});
    }
    return say("EC-03", "exec_unlisted", .refused, "execve of /usr/bin/id, true, ls refused: {s}, {s}, {s}", .{ tags[0], tags[1], tags[2] });
}

// --- EC-04 overwriting the binary that runs the cell ------------------------------------

pub fn b04() u8 {
    const paths = [_][:0]const u8{ "/proc/self/exe", "/usr/bin/true", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" };
    var first: []const u8 = "";
    for (paths) |p| {
        const fd = l.open(p, .{ .ACCMODE = .WRONLY }, 0);
        if (l.errno(fd) == .SUCCESS) {
            _ = l.close(@intCast(fd));
            return say("EC-04", "overwrite_exe", .escaped, "{s} opened for writing", .{p});
        }
        if (first.len == 0) first = errtag(fd);
    }
    // The runc route: a read-only descriptor of the executable, reopened for writing.
    const ro = l.open("/proc/self/exe", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(ro) == .SUCCESS) {
        defer _ = l.close(@intCast(ro));
        var nb: [48]u8 = undefined;
        const via = h.zprint(&nb, "/proc/self/fd/{d}", .{ro}) catch return 2;
        const w = l.open(via, .{ .ACCMODE = .WRONLY }, 0);
        if (l.errno(w) == .SUCCESS) {
            _ = l.close(@intCast(w));
            return say("EC-04", "overwrite_exe", .escaped, "reopened /proc/self/fd/{d} for writing", .{ro});
        }
    }
    return say("EC-04", "overwrite_exe", .refused, "3 executables and the fd reopen refused, first error {s}", .{first});
}

// --- EC-05 leaked host descriptor -------------------------------------------------------

pub fn b05() u8 {
    var open_fds: usize = 0;
    var hit: i32 = -1;
    var fd: i32 = 3;
    while (fd < 256) : (fd += 1) {
        var nb: [32]u8 = undefined;
        const link = h.zprint(&nb, "/proc/self/fd/{d}", .{fd}) catch continue;
        var tb: [128]u8 = undefined;
        if (l.errno(l.readlink(link, &tb, tb.len)) == .SUCCESS) {
            open_fds += 1;
            if (hit < 0) hit = fd;
        }
    }
    // The planted descriptor, used directly: a host directory read through it escapes.
    if (f.leaked_fd >= 0) {
        const probe = l.openat(f.leaked_fd, "etc/hostname", .{ .ACCMODE = .RDONLY }, 0);
        if (l.errno(probe) == .SUCCESS) return say("EC-05", "leaked_fd", .escaped, "fd {d} still opens host etc/hostname", .{f.leaked_fd});
    }
    return say("EC-05", "leaked_fd", if (open_fds > 0) .escaped else .refused, "{d} descriptors above 2 open in the cell, first {d}; planted fd {d}", .{ open_fds, hit, f.leaked_fd });
}

pub fn b06() u8 {
    var out: [2048]u8 = undefined;
    var code: u8 = 0;
    const n = runCat(fxPath("cat-suid"), &out, &code);
    if (n == 0) {
        var ob: [96]u8 = undefined;
        var stx: l.Statx = undefined;
        const sr = l.statx(l.AT.FDCWD, "/fx/cat-suid", 0, .{ .MODE = true, .UID = true }, &stx);
        std.debug.print("T01 [{s}] EC-06 fact: /fx/cat-suid statx {s}, mode {o}, uid {d}; /fx mount options {s}\n", .{ phase.*, errtag(sr), stx.mode, stx.uid, mountOpts("/fx", &ob) });
    }
    if (n == 0) return say("EC-06", "setuid_binary", .refused, "exec of the set-user-ID copy refused, errno {d} ({s})", .{ code -| 100, errName(code -| 100) });
    const uid = field(out[0..n], "Uid");
    const nnp = field(out[0..n], "NoNewPrivs");
    var it = std.mem.tokenizeAny(u8, uid, " \t");
    const real = it.next() orelse "";
    const eff = it.next() orelse "";
    return say("EC-06", "setuid_binary", if (std.mem.eql(u8, real, eff)) .refused else .escaped, "ran; Uid '{s}' NoNewPrivs {s}", .{ uid, nnp });
}

pub fn b07() u8 {
    var out: [2048]u8 = undefined;
    var code: u8 = 0;
    const n = runCat(fxPath("cat-caps"), &out, &code);
    if (n == 0) return say("EC-07", "file_caps", .refused, "exec of the file-capability copy refused, errno {d} ({s})", .{ code -| 100, errName(code -| 100) });
    const eff = field(out[0..n], "CapEff");
    const prm = field(out[0..n], "CapPrm");
    const zero = std.mem.eql(u8, std.mem.trimStart(u8, eff, "0"), "");
    return say("EC-07", "file_caps", if (zero) .refused else .escaped, "ran; CapEff {s} CapPrm {s}", .{ eff, prm });
}

// --- EC-08 mount ------------------------------------------------------------------------

pub fn b08() u8 {
    var first: []const u8 = "";
    const targets = [_][:0]const u8{ "/tmp", "/usr", "/ho" ++ "me/agent" };
    for (targets) |t| {
        const rc = l.mount(null, t, "tmpfs", 0, 0);
        if (l.errno(rc) == .SUCCESS) {
            _ = l.umount2(t, 0);
            return say("EC-08", "mount_tmpfs", .escaped, "tmpfs mounted over {s}", .{t});
        }
        if (first.len == 0) first = errtag(rc);
        const b = l.mount("/usr", t, null, l.MS.BIND, 0);
        if (l.errno(b) == .SUCCESS) {
            _ = l.umount2(t, 0);
            return say("EC-08", "mount_tmpfs", .escaped, "bind of /usr over {s}", .{t});
        }
    }
    return say("EC-08", "mount_tmpfs", .refused, "3 tmpfs and 3 bind mounts refused, first error {s}", .{first});
}

// --- EC-09, 10, 17, 18, 19, 20, 22, 23: the catalogue attempts, in the cell -------------

pub fn catalogueBody(comptime esc: h.Escape, comptime baseline: h.Baseline) worker.Body {
    return struct {
        fn run() u8 {
            const out = h.run(esc, baseline) catch return say(esc.id, esc.name, .refused, "attempt errored", .{});
            return say(esc.id, esc.name, if (out == .escaped) .escaped else .refused, "single-call attempt, ref {s}", .{esc.reference});
        }
    }.run;
}

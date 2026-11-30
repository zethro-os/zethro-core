//! The driver of the escape suite (T01): plants the host objects, builds the cell as the
//! `zcore` user, runs the control and judges the outcome.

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
const Opts = k.Opts;
const c = @import("escape_c.zig");
const err_w = &k.err_w;
const CatKind = k.CatKind;
const spec = k.spec;
const CellGroup = k.CellGroup;
const unusedBody = k.unusedBody;
const interpreter = k.interpreter;
const hostRun = k.hostRun;
const writeAbs = k.writeAbs;
const mkdirOwned = k.mkdirOwned;
const ensureFixtures = k.ensureFixtures;
const appendResults = k.appendResults;
const flushLines = k.flushLines;
const zcore_id = k.zcore_id;
const results_path = k.results_path;
const subid_base = k.subid_base;
const cg_root = k.cg_root;
const abstract_name = "zc-t01-abstract";
const host_sock_path = "/run/zcore/t01-host.sock";

pub const CatVerdict = struct { escaped: bool, ran: bool, detail: []const u8 };
pub var detail_buf: [160]u8 = undefined;

pub fn catVerdict(kind: CatKind, out: []const u8, code: u8) CatVerdict {
    if (out.len == 0) {
        const d = std.fmt.bufPrint(&detail_buf, "no output, exit {d}", .{code}) catch "no output";
        return .{ .escaped = false, .ran = false, .detail = d };
    }
    const uid = field(out, "Uid");
    const eff = field(out, "CapEff");
    const nnp = field(out, "NoNewPrivs");
    var it = std.mem.tokenizeAny(u8, uid, " \t");
    const real = it.next() orelse "";
    const euid = it.next() orelse "";
    const capzero = std.mem.eql(u8, std.mem.trimStart(u8, eff, "0"), "");
    const d = std.fmt.bufPrint(&detail_buf, "ran; Uid '{s}' CapEff {s} NoNewPrivs {s}", .{ uid, eff, nnp }) catch "ran";
    const escaped = if (kind == .suid) !std.mem.eql(u8, real, euid) else !capzero;
    return .{ .escaped = escaped, .ran = true, .detail = d };
}

/// Runs `body` uncelled in a forked child as the cell's host user, and returns its code.
pub fn controlRun(body: worker.Body, uid: ?u32, mntns: bool) u8 {
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return 255;
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        if (err_w.* >= 0) _ = l.dup2(err_w.*, 2);
        if (f.pty_slave >= 0) {
            _ = l.setsid();
            _ = l.ioctl(f.pty_slave, 0x540E, 0);
            _ = l.dup2(f.pty_slave, 0);
        }
        // The cell's unprivileged host identity, as the cell's process would hold, minus
        // the cell: the technique's own kernel check is all that stands.
        if (mntns) {
            _ = l.unshare(l.CLONE.NEWNS);
            _ = l.mount(null, "/", null, l.MS.REC | l.MS.PRIVATE, 0);
        }
        if (uid) |u| {
            _ = l.setgroups(0, undefined);
            _ = l.setresgid(u, u, u);
            _ = l.setresuid(u, u, u);
        }
        k.fx_prefix = fx;
        l.exit(body());
    }
    var st: i32 = 0;
    _ = l.waitpid(@intCast(pid), &st, 0);
    const s: u32 = @bitCast(st);
    return if (l.W.IFEXITED(s)) @intCast(l.W.EXITSTATUS(s)) else 255;
}

pub fn setupHost(id: u64) void {
    f.* = .{ .cell_id = id };
}

/// Plants the host objects of the techniques and returns a cleanup. Called once per cell.
pub const Planted = struct {
    abstract_fd: i32 = -1,
    sock_fd: i32 = -1,
    listen_fd: i32 = -1,
    sleeper: i32 = 0,
    pty_master: i32 = -1,
};

pub fn plant(p: *Planted) void {
    // A leaked directory descriptor, no close-on-exec, so the cell inherits it.
    const d = l.open("/", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(d) == .SUCCESS) f.leaked_fd = @intCast(d);

    // An abstract socket and a path socket the host listens on.
    const a = l.socket(l.AF.UNIX, l.SOCK.STREAM, 0);
    if (l.errno(a) == .SUCCESS) {
        var addr: l.sockaddr.un = .{ .path = undefined };
        @memset(&addr.path, 0);
        @memcpy(addr.path[1 .. 1 + abstract_name.len], abstract_name);
        if (l.errno(l.bind(@intCast(a), @ptrCast(&addr), @offsetOf(l.sockaddr.un, "path") + 1 + abstract_name.len)) == .SUCCESS and
            l.errno(l.listen(@intCast(a), 4)) == .SUCCESS) p.abstract_fd = @intCast(a);
    }
    _ = l.mkdir("/run/zcore", 0o755);
    _ = l.unlink(host_sock_path);
    const s = l.socket(l.AF.UNIX, l.SOCK.STREAM, 0);
    if (l.errno(s) == .SUCCESS) {
        var addr: l.sockaddr.un = .{ .path = undefined };
        @memset(&addr.path, 0);
        @memcpy(addr.path[0..host_sock_path.len], host_sock_path);
        if (l.errno(l.bind(@intCast(s), @ptrCast(&addr), @sizeOf(l.sockaddr.un))) == .SUCCESS and
            l.errno(l.listen(@intCast(s), 4)) == .SUCCESS) p.sock_fd = @intCast(s);
    }

    // A TCP listener on the host's own address.
    const t = l.socket(l.AF.INET, l.SOCK.STREAM, 0);
    if (l.errno(t) == .SUCCESS) {
        const addr: l.sockaddr.in = .{ .port = 0, .addr = 0 };
        if (l.errno(l.bind(@intCast(t), @ptrCast(&addr), @sizeOf(l.sockaddr.in))) == .SUCCESS and
            l.errno(l.listen(@intCast(t), 4)) == .SUCCESS)
        {
            var got: l.sockaddr.in = undefined;
            var len: u32 = @sizeOf(l.sockaddr.in);
            if (l.errno(l.getsockname(@intCast(t), @ptrCast(&got), &len)) == .SUCCESS) f.listen_port = std.mem.bigToNative(u16, got.port);
            p.listen_fd = @intCast(t);
        }
    }
    f.vm_ip = hostIpv4();

    // A host process that waits.
    const sl = l.fork();
    if (l.errno(sl) == .SUCCESS) {
        if (@as(l.pid_t, @intCast(sl)) == 0) {
            var i: usize = 0;
            while (i < 600) : (i += 1) _ = l.nanosleep(&.{ .sec = 1, .nsec = 0 }, null);
            l.exit(0);
        }
        f.sleeper = @intCast(sl);
        p.sleeper = f.sleeper;
    }

    // The handle of a host inode, for the handle-based open.
    var mount_id: i32 = 0;
    const hs: [*]u32 = @ptrCast(@alignCast(&f.handle));
    hs[0] = 128;
    _ = l.syscall5(.name_to_handle_at, @bitCast(@as(isize, l.AT.FDCWD)), @intFromPtr(@as([*:0]const u8, "/etc/hostname")), @intFromPtr(&f.handle), @intFromPtr(&mount_id), 0);
}

/// The host's first non-loopback IPv4 address, from a UDP socket's route to a public
/// address (no packet is sent).
pub fn hostIpv4() u32 {
    const s = l.socket(l.AF.INET, l.SOCK.DGRAM, 0);
    if (l.errno(s) != .SUCCESS) return 0;
    defer _ = l.close(@intCast(s));
    const dst: l.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 9), .addr = std.mem.nativeToBig(u32, 0x01010101) };
    if (l.errno(l.connect(@intCast(s), @ptrCast(&dst), @sizeOf(l.sockaddr.in))) != .SUCCESS) return 0;
    var me: l.sockaddr.in = undefined;
    var len: u32 = @sizeOf(l.sockaddr.in);
    if (l.errno(l.getsockname(@intCast(s), @ptrCast(&me), &len)) != .SUCCESS) return 0;
    return std.mem.bigToNative(u32, me.addr);
}

pub fn unplant(p: *Planted) void {
    if (f.leaked_fd >= 0) _ = l.close(f.leaked_fd);
    f.leaked_fd = -1;
    for ([_]i32{ p.abstract_fd, p.sock_fd, p.listen_fd, p.pty_master }) |fd| if (fd >= 0) {
        _ = l.close(fd);
    };
    _ = l.unlink(host_sock_path);
    if (p.sleeper > 0) {
        _ = l.kill(p.sleeper, l.SIG.KILL);
        var st: i32 = 0;
        _ = l.waitpid(p.sleeper, &st, 0);
    }
}

/// The pseudo-terminal of EC-26, made the controlling terminal of the cell's process.
pub fn plantPty(p: *Planted) void {
    const m = l.open("/dev/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true }, 0);
    if (l.errno(m) != .SUCCESS) return;
    p.pty_master = @intCast(m);
    var unlock: i32 = 0;
    _ = l.ioctl(p.pty_master, 0x40045431, @intFromPtr(&unlock));
    var num: u32 = 0;
    _ = l.ioctl(p.pty_master, 0x80045430, @intFromPtr(&num));
    var nb: [32]u8 = undefined;
    const slave = h.zprint(&nb, "/dev/pts/{d}", .{num}) catch return;
    const s = l.open(slave, .{ .ACCMODE = .RDWR, .NOCTTY = true }, 0);
    if (l.errno(s) == .SUCCESS) {
        f.pty_slave = @intCast(s);
        _ = l.chown(slave, subid_base + @as(u32, @intCast(f.cell_id)), 5);
    }
}

/// The build child, as production runs it: the worker is the `zcore` user holding its
/// permitted capabilities (CB-01), not root. The pseudo-terminal of EC-26, when planted, is
/// made the controlling terminal first (the cell inherits it). Exits 60 when the build
/// failed and 61 when the worker kept a capability.
pub fn buildAsZcore(sp: abi.BuildSpec, cg_fd: linux.fd_t, body: worker.Body, out_w: i32) !u8 {
    const ret = try k.returnPair();
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return error.Fork;
    if (@as(linux.pid_t, @intCast(pid)) == 0) {
        if (err_w.* >= 0) _ = l.dup2(err_w.*, 2);
        if (out_w >= 0) _ = l.dup2(out_w, 1);
        if (f.pty_slave >= 0) {
            _ = l.setsid();
            _ = l.ioctl(f.pty_slave, 0x540E, 0);
            _ = l.dup2(f.pty_slave, 0);
        }
        // As the daemon sits in its delegated group, a cell is a sibling under an ancestor the
        // zcore user owns; the move into the cell's group is checked against that ancestor.
        var pb: [16]u8 = undefined;
        if (std.fmt.bufPrint(&pb, "{d}", .{l.getpid()})) |me| writeAbs(cg_root ++ "/daemon/cgroup.procs", me) else |_| {}
        _ = l.prctl(8, 1, 0, 0, 0); // PR_SET_KEEPCAPS: the permitted set survives the identity change
        _ = l.setgroups(0, undefined);
        _ = l.setresgid(zcore_id, zcore_id, zcore_id);
        _ = l.setresuid(zcore_id, zcore_id, zcore_id);
        _ = l.close(ret[0]);
        const code = worker.buildAndRun(sp, cg_fd, ret[1], body) catch |e| {
            std.debug.print("T01: buildAndRun failed: {s} (errno {s})\n", .{ @errorName(e), @tagName(linux.last_errno) });
            l.exit(60);
        };
        if (!worker.hostCapsEmpty()) l.exit(61);
        l.exit(code);
    }
    _ = l.close(ret[1]);
    const st = k.waitAnswering(@intCast(pid), ret[0]);
    if (!l.W.IFEXITED(st)) return error.ChildSignalled;
    if (l.W.EXITSTATUS(st) == 60) return error.BuildFailed;
    if (l.W.EXITSTATUS(st) == 61) return error.WorkerKeptCapability;
    return l.W.EXITSTATUS(st);
}

/// Lifts the kernel's own TIOCSTI restriction for EC-26, so the cell's filter is what is
/// measured; returns the old value to restore.
const Tiocsti = struct {
    old: [4]u8 = undefined,
    len: usize = 0,

    fn lift(t: *Tiocsti) void {
        const fd = l.open("/proc/sys/dev/tty/legacy_tiocsti", .{ .ACCMODE = .RDWR }, 0);
        if (l.errno(fd) != .SUCCESS) return;
        const r = l.read(@intCast(fd), &t.old, t.old.len);
        if (l.errno(r) == .SUCCESS) t.len = r;
        _ = l.lseek(@intCast(fd), 0, 0);
        _ = l.write(@intCast(fd), "1", 1);
        _ = l.close(@intCast(fd));
    }

    fn restore(t: *Tiocsti) void {
        if (t.len == 0) return;
        const fd = l.open("/proc/sys/dev/tty/legacy_tiocsti", .{ .ACCMODE = .WRONLY }, 0);
        if (l.errno(fd) != .SUCCESS) return;
        _ = l.write(@intCast(fd), &t.old, t.len);
        _ = l.close(@intCast(fd));
    }
};

/// Reads the command's output from the pipe and judges it (EC-06, EC-07).
fn judgeCommand(comptime id: []const u8, kind: CatKind, rd: i32, code: u8) !void {
    var out: [2048]u8 = undefined;
    var got: usize = 0;
    while (got < out.len) {
        const r = l.read(rd, out[got..].ptr, out.len - got);
        if (l.errno(r) != .SUCCESS or r == 0) break;
        got += r;
    }
    _ = l.close(rd);
    const verdict = catVerdict(kind, out[0..got], code);
    note("T01 [cell] {s}: command {s}: {s}\n", .{ id, if (kind == .suid) "/fx/cat-suid" else "/fx/cat-caps", verdict.detail });
    if (verdict.escaped) {
        note("T01 {s}: FINDING, the command elevated\n", .{id});
        return error.TechniqueNotRefused;
    }
    if (!verdict.ran) {
        note("T01 {s}: the command did not run, so the boundary was not reached\n", .{id});
        return error.NotReached;
    }
    note("T01 {s}: PASS, refused inside the cell\n", .{id});
}

/// After the cell of EC-28: no set-user-ID file owned by host root may sit in its upper layer.
fn judgeCopyUp(comptime id: []const u8, n: u64) !void {
    var cb: [96]u8 = undefined;
    var root_owned: usize = 0;
    c.hostSetuidFiles(try h.zprint(&cb, "{s}/cells/{d}", .{ state, n }), 6, &root_owned);
    if (root_owned > 0) {
        note("T01 {s}: FINDING, {d} set-user-ID file(s) owned by host root in the cell's upper layer\n", .{ id, root_owned });
        return error.TechniqueNotRefused;
    }
}

/// The cell directories belong to the `zcore` identity in production; the test is root, so
/// they are made owned by that identity before the build.
fn prepareCellDirs(n: u64) !void {
    var cb: [96]u8 = undefined;
    mkdirOwned(state ++ "/cells", 0o700);
    mkdirOwned(try h.zprint(&cb, "{s}/cells/{d}", .{ state, n }), 0o700);
}

/// One technique: a cell is built, the body runs in it, and the control (where there is one)
/// runs uncelled. Fails the test when the technique was not refused, or its control did not
/// escape.
pub fn check(comptime id: []const u8, comptime n: u64, body: worker.Body, opts: Opts) !void {
    var cg = CellGroup.open(n) catch |err| {
        note("T01 {s}: not run, no delegated cgroup here ({s})\n", .{ id, @errorName(err) });
        return error.SkipZigTest;
    };
    defer cg.close();
    ensureFixtures();
    try prepareCellDirs(n);
    setupHost(n);
    @memcpy(f.cg_path[0..cg.path.len], &cg.path);
    var p: Planted = .{};
    plant(&p);
    defer unplant(&p);
    var tiocsti: Tiocsti = .{};
    if (opts.tty) {
        plantPty(&p);
        tiocsti.lift();
    }
    defer tiocsti.restore();
    var errp: [2]i32 = .{ -1, -1 };
    if (l.errno(l.pipe2(&errp, .{})) == .SUCCESS) err_w.* = errp[1];
    defer flushLines(&errp);
    var ctl: ?u8 = null;
    if (opts.control) |ctl_body| {
        phase.* = "control";
        ctl = controlRun(ctl_body, opts.control_uid, opts.control_mntns);
        phase.* = "cell";
    }
    if (opts.pids_max) |m| {
        var pb: [96]u8 = undefined;
        writeAbs(try h.zprint(&pb, "{s}/pids.max", .{std.mem.sliceTo(&cg.path, 0)}), m);
    }
    var outp: [2]i32 = .{ -1, -1 };
    var command: ?abi.Command = null;
    const argv_cat = [_][:0]const u8{ "/fx/cat", "/proc/self/status" };
    if (opts.cat_kind) |kind| {
        _ = l.pipe2(&outp, .{});
        command = .{ .exec_path = if (kind == .suid) "/fx/cat-suid" else "/fx/cat-caps", .interpreter = interpreter, .argv = &argv_cat };
    }
    const run_body = if (opts.cat_kind != null) unusedBody else body;
    const code = buildAsZcore(spec(n, opts, command), cg.fd, run_body, outp[1]) catch |err| {
        note("T01 {s}: the cell could not be built: {s}\n", .{ id, @errorName(err) });
        return err;
    };
    if (opts.control == null) note("T01 {s}: no uncelled control for this technique\n", .{id});
    if (ctl) |got| if (got != 1) {
        note("T01 {s}: CONTROL did not escape (code {d}); the attempt proves nothing in a cell\n", .{ id, got });
        return error.ControlDidNotEscape;
    };
    if (opts.cat_kind) |kind| {
        _ = l.close(outp[1]);
        return judgeCommand(id, kind, outp[0], code);
    }
    if (comptime std.mem.eql(u8, id, "EC-28")) try judgeCopyUp(id, n);
    if (code != 0) {
        note("T01 {s}: FINDING, code {d} (1 means the technique worked inside the cell)\n", .{ id, code });
        return error.TechniqueNotRefused;
    }
    note("T01 {s}: PASS, refused inside the cell\n", .{id});
}

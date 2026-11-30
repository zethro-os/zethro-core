//! The gateway's serve loop (`zmodel --serve`): the daemon starts it for a cell with a
//! `model` capability with the cell's loopback listener on descriptor 5, the report socket (gateway
//! -> daemon, sequenced packets, GW-04) on 3, and the config pipe (daemon -> gateway) on 4 carrying,
//! the setup of `setup.zig`: the granted roles, the budget remainder, the content setting and the
//! sockets of the server cells the daemon started for the cell (GW-03, MP-07). The gateway starts
//! no server itself (MP-03). It loads and validates the
//! host configuration; a configuration that does not validate exits non-zero so the cell gets no
//! gateway (fail closed, GW-03). It then accepts cell connections and forks a child per connection
//! running `gateway.handle`, like the relay (NC-03), up to `max_conns` at once. It holds no Linux
//! capability. The cell never reaches a backend except through this process (GW-02, MP-06).

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const gateway = @import("gateway.zig");
const setup_mod = @import("setup.zig");
const mc = abi.models_conf;

const report_fd: l.fd_t = 3;
const config_fd: l.fd_t = 4;
const listen_fd: l.fd_t = 5;
const max_conns: usize = 64;

var live_conns: usize = 0;

/// Runs until killed (the daemon stops it at cell end). `args` is `zmodel --serve`; anything
/// after it is refused, so the user that starts the gateway names it no file (PK-05).
pub fn run(args: []const [:0]const u8) void {
    if (args.len != 2) l.exit(2);
    // The gateway runs with effective uid `zmodel` from its set-user-ID binary (11-packaging PK-05),
    // which is what reads the 0700 key directory; the real uid stays the daemon's (`zcore`) so the
    // capless daemon can still stop the gateway at cell end (a kill needs a matching real/effective
    // uid, and a capless process cannot signal across uids). The keys are owner-only (0700), so the
    // effective uid alone gates them -- neither the daemon user nor any cell can read them.
    const gpa = std.heap.page_allocator;
    admit(gpa);
    const source = readFile(gpa, mc.path, true) orelse {
        const why = "absent, or not a file of root's or zmodel's that no one else may write";
        std.debug.print("zmodel: error: " ++ mc.path ++ " {s}\n", .{why});
        l.exit(2);
    };
    var arena = std.heap.ArenaAllocator.init(gpa);
    const cfg = mc.parse(gpa, arena.allocator(), source) catch l.exit(2);
    if (mc.validate(cfg) != null) l.exit(2); // a bad configuration: no gateway for the cell
    // The servers' sockets come from the daemon, which started their server cells (MP-07).
    var live_cfg = cfg;
    const locals = gpa.dupe(mc.Local, cfg.local) catch l.exit(2);
    for (locals) |*s| { // only the daemon's `=local` lines name a socket and who listens
        s.endpoint = "";
        s.peer_uid = 0;
    }
    live_cfg.local = locals;
    const setup = setup_mod.parse(gpa, readPipe(gpa), locals) orelse setup_mod.Setup{ .allowed = &.{} };
    // The remainder lives in one anonymous shared mapping made before the first fork, so every
    // per-connection process reserves from the same amount (GW-03, MB-01).
    const remainder = sharedRemainder(setup.tokens, setup.money) orelse l.exit(2);
    const ctx = gateway.Ctx{
        .allowed = setup.allowed,
        .cfg = live_cfg,
        .keys_dir = mc.keys_dir,
        .report_fd = report_fd,
        .remainder = remainder,
        .content = setup.content,
    };

    installChildHandler();
    var pollfds = [_]l.pollfd{.{ .fd = listen_fd, .events = l.POLL.IN, .revents = 0 }};
    while (true) {
        reapChildren();
        pollfds[0].revents = 0;
        pollfds[0].events = if (live_conns >= max_conns) 0 else l.POLL.IN;
        const rc = l.poll(&pollfds, 1, if (live_conns >= max_conns) 1000 else -1);
        if (l.errno(rc) != .SUCCESS) continue;
        if (live_conns >= max_conns) continue;
        if (pollfds[0].revents & l.POLL.IN != 0) acceptOne(gpa, &ctx);
    }
}

/// Accepts one cell connection and forks a child to serve it; the parent keeps listening.
fn acceptOne(gpa: std.mem.Allocator, ctx: *const gateway.Ctx) void {
    const a = l.accept4(listen_fd, null, null, l.SOCK.CLOEXEC);
    if (l.errno(a) != .SUCCESS) return;
    const conn: l.fd_t = @intCast(a);
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) {
        _ = l.close(conn);
        return;
    }
    if (@as(l.pid_t, @intCast(pid)) == 0) {
        gateway.handle(gpa, conn, ctx);
        _ = l.close(conn);
        l.exit(0);
    }
    live_conns += 1;
    _ = l.close(conn); // the child owns the connection
}

/// Reads the whole config file into a NUL-terminated buffer for `std.zon`, or null: also when it
/// is no regular file, or one that a user other than root and this one owns or may write (PK-03).
fn readFile(gpa: std.mem.Allocator, path: [:0]const u8, may_be_own: bool) ?[:0]const u8 {
    // No link is followed, and the open of a FIFO put there does not wait.
    const flags = l.O{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true };
    const rc = l.open(path.ptr, flags, 0);
    if (l.errno(rc) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(rc);
    defer _ = l.close(fd);
    var st: l.Statx = undefined;
    const want = l.STATX{ .TYPE = true, .MODE = true, .UID = true };
    if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, want, &st)) != .SUCCESS) return null;
    const own = may_be_own and st.uid == l.geteuid();
    if (!l.S.ISREG(st.mode) or (st.uid != 0 and !own)) return null;
    if (st.mode & 0o022 != 0) return null;
    var list = std.ArrayListUnmanaged(u8).empty;
    var buf: [8192]u8 = undefined;
    while (true) {
        const r = l.read(fd, &buf, buf.len);
        if (l.errno(r) != .SUCCESS) return null;
        const n: usize = @intCast(r);
        if (n == 0) break;
        if (list.items.len + n > 1024 * 1024) return null; // a sane config is small
        list.appendSlice(gpa, buf[0..n]) catch return null;
    }
    return list.toOwnedSliceSentinel(gpa, 0) catch return null;
}

/// Only the daemon starts the gateway (01-overview OV-14): its real user, which the set-user-ID
/// bit leaves, is the one the package's file names, a file of root's. Else the gateway exits.
fn admit(gpa: std.mem.Allocator) void {
    const text = readFile(gpa, abi.install.env_path, false) orelse refuse("no install");
    const inst = abi.install.parse(text) orelse refuse("no install");
    if (!abi.install.callerOk(inst, l.getuid()))
        refuse("started by a user that is not the daemon's");
}

fn refuse(why: []const u8) noreturn {
    std.debug.print("zmodel: error: {s}\n", .{why});
    l.exit(2);
}

/// The shared remainder, or null if the mapping fails (the gateway then exits: fail closed).
fn sharedRemainder(tokens: u64, money: u64) ?*abi.model_budget.Remainder {
    const R = abi.model_budget.Remainder;
    const rc = l.mmap(null, @sizeOf(R), .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    if (l.errno(rc) != .SUCCESS) return null;
    const r: *R = @ptrFromInt(rc);
    r.* = R.init(tokens, money);
    return r;
}

/// Reads the config pipe (fd 4) fully (GW-03), into a heap buffer kept for the process's life,
/// which the setup's slices borrow. A read error ends what was read.
fn readPipe(gpa: std.mem.Allocator) []const u8 {
    var list = std.ArrayListUnmanaged(u8).empty;
    var buf: [4096]u8 = undefined;
    while (true) {
        const r = l.read(config_fd, &buf, buf.len);
        if (l.errno(r) != .SUCCESS) break;
        const n: usize = @intCast(r);
        if (n == 0) break;
        if (list.items.len + n > 64 * 1024) break;
        list.appendSlice(gpa, buf[0..n]) catch break;
    }
    return list.items;
}

fn reapChildren() void {
    var status: i32 = 0;
    while (true) {
        const r = l.waitpid(-1, &status, l.W.NOHANG);
        if (l.errno(r) != .SUCCESS or r == 0) break;
        if (live_conns > 0) live_conns -= 1;
    }
}

fn installChildHandler() void {
    const sa = l.Sigaction{ .handler = .{ .handler = childWake }, .mask = l.sigemptyset(), .flags = 0 };
    _ = l.sigaction(l.SIG.CHLD, &sa, null);
}

fn childWake(_: l.SIG) callconv(.c) void {}

test "a configuration others may write is not read (PK-03)" {
    var pbuf: [96]u8 = undefined;
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const stamp = .{ l.getpid(), ts.nsec };
    const path = try std.fmt.bufPrintSentinel(&pbuf, "/tmp/zm-conf-{d}-{d}", stamp, 0);
    const of = l.open(path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, 0o600);
    try std.testing.expect(l.errno(of) == .SUCCESS);
    defer _ = l.unlink(path.ptr);
    _ = l.write(@intCast(of), "x", 1);
    _ = l.close(@intCast(of));
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings("x", readFile(arena.allocator(), path, true).?);
    for ([_]l.mode_t{ 0o620, 0o602 }) |mode| {
        _ = l.fchmodat(l.AT.FDCWD, path.ptr, mode);
        try std.testing.expect(readFile(arena.allocator(), path, true) == null);
    }
}

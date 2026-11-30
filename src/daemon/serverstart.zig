//! Starting and stopping the server cells of a model cell (08-models MP-03, MP-07, MP-08; 02-cells
//! sec. 15). For each local server a granted role maps to, the daemon opens the executable and the
//! model file once, checks who may change them, makes the server's socket directory under
//! `/run/zmodel`, and starts a worker with a server specification and the two descriptors; the
//! worker verifies their hashes before it builds the cell. The daemon stops every server cell, and
//! records its end, when the model cell ends.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const mc = abi.models_conf;
const ms = abi.model_server;
const Ledger = @import("ledger.zig").Ledger;
const Config = @import("config.zig").Config;
const worker = @import("spawn.zig");
const gatewaystart = @import("gatewaystart.zig");
const denyset = @import("denyset.zig");

/// A server cell the daemon made for a model cell: its socket directory always (it carries the
/// marker when the files were refused), its worker and cgroup when it was started.
pub const Server = struct {
    name: []const u8,
    id: u64,
    dir: [:0]const u8,
    sock: []const u8,
    pid: l.pid_t = -1,
    cell: ?linux.cgroup.Cell = null,
    /// The worker's return channel, on which the server cell hands back its seccomp listener
    /// (02-cells SF-02); the model cell's monitor serves it. -1 when not started.
    deny_return: l.fd_t = -1,
};

/// What starting and stopping server cells needs from the serving daemon.
pub const Ctx = struct {
    arena: std.mem.Allocator,
    cfg: Config,
    params: worker.Params,
    subtree: []const u8,
    ledger: *Ledger,
    next_id: *u64, // the daemon's next cell id: a server cell takes the next one (OV-11)
    parent: u64, // the model cell, the `parent` of each server cell (SV-05)
    uid: u32 = 0, // the run's requester, in each server cell's `cell.request` (LC-03)
};

/// Starts the server cells for the granted `roles` (MP-07). A configuration that cannot be read or
/// does not validate starts none (the gateway then refuses the local roles as not running).
pub fn startAll(ctx: Ctx, roles: []const []const u8) []Server {
    _ = @import("modelsconf.zig").atModelCell(ctx.ledger, ctx.cfg.models_conf); // MM-05, HZ-02
    const cfg = loadConf(ctx.arena, ctx.cfg.models_conf, ctx.cfg.server_memory_max) orelse return &.{};
    const want = wanted(ctx.arena, cfg, roles) catch return &.{};
    var list = std.ArrayListUnmanaged(Server).empty;
    for (want) |s| if (startOne(ctx, s)) |srv| list.append(ctx.arena, srv) catch break;
    return list.items;
}

/// The setup lines that name each server cell's socket to the gateway (MP-07).
pub fn localLines(arena: std.mem.Allocator, servers: []const Server, subid_base: u32) []const gatewaystart.Local {
    const out = arena.alloc(gatewaystart.Local, servers.len) catch return &.{};
    for (servers, out) |s, *o| o.* = .{ .name = s.name, .sock = s.sock, .uid = abi.cellHostId(subid_base, s.id) };
    return out;
}

/// Stops every server cell, records its end, removes its directory (MP-07, SV-05); each seccomp
/// listener ends between the stop and the end entry (02-cells SF-05).
pub fn endAll(ctx: Ctx, servers: []Server, deny: *denyset.Set, host_stop: bool) void {
    for (servers) |*s| {
        if (s.pid > 0) {
            var early = false;
            const how = stop(ctx.arena, s, &early);
            deny.endCell(s.id, ctx.ledger, @import("monitor.zig").nowMs());
            var buf: [32]u8 = undefined; // a server still running ends with the host's stop (US-04)
            ctx.ledger.endedAs(s.id, @import("endcause.zig").of(how, host_stop and !early, &buf));
            if (s.cell) |*c| c.remove(ctx.arena);
        }
        @import("layerctl.zig").release(ctx.arena, ctx.cfg, s.id); // a server cell has no capture (FV-09)
        removeDir(s.dir);
    }
}

/// Stops a server cell (SV-05) and says how it ended: the worker's own exit when it had already
/// ended, else stopped with the model cell. The cgroup is killed either way, since a worker that
/// died abnormally may leave the cell running, and is waited empty (bounded) to be removed.
fn stop(arena: std.mem.Allocator, s: *Server, early: *bool) abi.RunResult {
    var status: i32 = 0;
    const rc = l.waitpid(s.pid, &status, l.W.NOHANG);
    early.* = l.errno(rc) == .SUCCESS and rc != 0;
    if (s.cell) |*c| {
        c.kill(arena);
        var tries: u32 = 0;
        while (c.initPid(arena) != null and tries < 100) : (tries += 1) {
            var ts = l.timespec{ .sec = 0, .nsec = 20_000_000 };
            _ = l.nanosleep(&ts, null);
        }
    }
    if (early.*) return resultOf(@bitCast(status));
    _ = l.kill(s.pid, l.SIG.KILL);
    while (l.errno(l.waitpid(s.pid, &status, 0)) == .INTR) {}
    @import("trace.zig").emit(.worker_ended, @intCast(s.pid), 0);
    return .{ .signalled = @intCast(@backingInt(l.SIG.KILL)) };
}

fn resultOf(st: u32) abi.RunResult {
    if (l.W.IFEXITED(st)) return .{ .exited = l.W.EXITSTATUS(st) };
    return .{ .signalled = @intCast(@backingInt(l.W.TERMSIG(st)) & 0x7f) };
}

/// Requests, checks and starts one server cell (MP-07, MP-08). A file that fails the checks leaves
/// the marker (MP-09); any other failure leaves no directory and returns null, so the gateway has
/// no socket for the server and refuses its roles as not running.
fn startOne(ctx: Ctx, s: mc.Local) ?Server {
    const id = ctx.next_id.*;
    ctx.next_id.* += 1;
    var profile: [32]u8 = undefined;
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    for ([_][]const u8{ s.name, s.exe_sha256, s.model_sha256 }) |part| h.update(part);
    h.final(&profile);
    var dbuf: [256]u8 = undefined; // a sub-cell's detail: `seq` 0, then the command (LC-03)
    ctx.ledger.requested(.{ .cell = id, .parent = ctx.parent, .profile = profile, .uid = ctx.uid }, @import("subwire.zig").childRequest(&dbuf, 0, s.exe));
    const dir = std.fmt.allocPrintSentinel(ctx.arena, "{s}/{d}", .{ ms.run_dir, id }, 0) catch return failed(ctx, id);
    if (l.errno(l.mkdir(dir.ptr, 0o1733)) != .SUCCESS) return failed(ctx, id);
    _ = l.fchmodat(l.AT.FDCWD, dir.ptr, 0o1733); // sticky: a name is its owner's to remove (MP-06)
    var srv = Server{ .name = s.name, .id = id, .dir = dir, .sock = std.fmt.allocPrint(ctx.arena, "{s}/" ++ ms.sock_name, .{dir}) catch dir };
    const exe = openFile(ctx.arena, s.exe, true);
    defer closeIf(exe);
    const model = openFile(ctx.arena, s.model, false);
    defer closeIf(model);
    const sv = hashes(s) orelse return refused(ctx, srv);
    if (exe < 0 or model < 0) return refused(ctx, srv);
    const spec = serverSpec(ctx, id, s, sv, dir) catch return unstarted(ctx, srv);
    const out = devNull();
    defer closeIf(out);
    if (out < 0) return unstarted(ctx, srv); // never the daemon's own output (ML-01)
    var cell = linux.cgroup.Cell.create(ctx.arena, ctx.subtree, id, mc.memoryBound(s, ctx.cfg.server_memory_max).?, ctx.cfg.pids_max) catch return unstarted(ctx, srv); // bound checked in `loadConf`
    const sp = worker.startSpec(ctx.arena, ctx.params, &cell, spec, out, &.{ exe, model }) catch {
        cell.remove(ctx.arena);
        return unstarted(ctx, srv);
    };
    ctx.ledger.started(id, sp.pid);
    srv.pid = sp.pid;
    srv.cell = cell;
    srv.deny_return = sp.deny_return;
    return srv;
}

fn closeIf(fd: l.fd_t) void {
    if (fd >= 0) _ = l.close(fd);
}

/// A server cell not started for a reason but its files: no directory, its roles not running (MP-09).
fn unstarted(ctx: Ctx, srv: Server) ?Server {
    removeDir(srv.dir);
    return failed(ctx, srv.id);
}

fn failed(ctx: Ctx, id: u64) ?Server {
    ctx.ledger.ended(id, .worker_failed);
    return null;
}

/// A server whose files the daemon refused (MP-08, MP-09): the marker tells the gateway, and the
/// server cell ends unbuilt.
fn refused(ctx: Ctx, srv: Server) ?Server {
    mark(srv.dir);
    ctx.ledger.ended(srv.id, .worker_failed);
    return srv;
}

fn hashes(s: mc.Local) ?abi.Server {
    var sv: abi.Server = undefined;
    _ = std.fmt.hexToBytes(&sv.exe_sha256, s.exe_sha256) catch return null;
    _ = std.fmt.hexToBytes(&sv.model_sha256, s.model_sha256) catch return null;
    return sv;
}

/// The server cell's specification (02-cells SV-01).
fn serverSpec(ctx: Ctx, id: u64, s: mc.Local, sv: abi.Server, dir: []const u8) !abi.BuildSpec {
    const a = ctx.arena;
    const mounts = try a.dupe(abi.Mount, &.{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .server_sock, .source = dir, .target = ms.cell_dir },
    });
    return .{
        .identity = .{ .host = 1, .id = id, .parent = ctx.parent, .profile = std.mem.zeroes([abi.profile_len]u8) },
        .zcore_host_id = ctx.params.zcore_host_id,
        .subid_base = ctx.params.subid_base,
        .mounts = mounts,
        .hostname = try std.fmt.allocPrint(a, "cell-{d}", .{id}),
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = abi.layerBytes(null, mc.memoryBound(s, ctx.cfg.server_memory_max).?), // FV-09
        .state_dir = ctx.params.state_dir,
        .command = .{ .exec_path = ms.exe_path, .interpreter = ms.interpreter, .argv = try ms.argv(a, s.exe, s.args) },
        .server = sv,
    };
}

/// The output of a server cell and its worker: a server's log may carry prompts (ML-01).
fn devNull() l.fd_t {
    const rc = l.open("/dev/null", .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    return if (l.errno(rc) == .SUCCESS) @intCast(rc) else -1;
}

/// Opens `path` once, not following a symbolic link, and keeps it only when `fileOk` (MP-08).
fn openFile(arena: std.mem.Allocator, path: []const u8, exec: bool) l.fd_t {
    const z = arena.dupeSentinel(u8, path, 0) catch return -1;
    // Without blocking: a FIFO in the file's place cannot hold the daemon (MP-08).
    const rc = l.open(z.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
    if (l.errno(rc) != .SUCCESS) return -1;
    const fd: l.fd_t = @intCast(rc);
    if (fileOk(fd, exec)) return fd;
    _ = l.close(fd);
    return -1;
}

fn loadConf(arena: std.mem.Allocator, path: [:0]const u8, mem_ceiling: u64) ?mc.Config {
    const rc = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (l.errno(rc) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(rc);
    defer _ = l.close(fd);
    const buf = arena.alloc(u8, 1024 * 1024) catch return null;
    var n: usize = 0;
    while (n < buf.len) {
        const r = l.read(fd, buf[n..].ptr, buf.len - n);
        if (l.errno(r) != .SUCCESS) return null;
        if (r == 0) break;
        n += r;
    }
    const src = arena.dupeSentinel(u8, buf[0..n], 0) catch return null;
    const cfg = mc.parse(arena, arena, src) catch return null;
    if (mc.validate(cfg) != null) return null;
    for (cfg.local) |s| if (mc.memoryBound(s, mem_ceiling) == null) return null; // MP-07
    return cfg;
}

/// The local servers the granted `roles` (`role` or `role<TAB>pin`) map to, each once, in the
/// configuration's order (MP-07). A server whose device is not `cpu` is not started before hardware
/// check H (MP-05).
pub fn wanted(arena: std.mem.Allocator, cfg: mc.Config, roles: []const []const u8) ![]const mc.Local {
    var out = std.ArrayListUnmanaged(mc.Local).empty;
    for (cfg.local) |s| {
        if (!std.mem.eql(u8, s.device, "cpu")) continue;
        if (granted(cfg, roles, s.name)) try out.append(arena, s);
    }
    return out.items;
}

fn granted(cfg: mc.Config, roles: []const []const u8, server: []const u8) bool {
    for (roles) |line| {
        const role = line[0 .. std.mem.indexOfScalar(u8, line, '\t') orelse line.len];
        for (cfg.roles) |r| if (std.mem.eql(u8, r.role, role) and std.mem.eql(u8, r.backend, server)) return true;
    }
    return false;
}

/// Whether `fd` is a file only root changes in place and the server's uid opens (MP-08): regular,
/// root's, not group- or world-writable, readable by others, an executable executable by them.
pub fn fileOk(fd: l.fd_t, exec: bool) bool {
    var st: l.Statx = undefined;
    if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, l.STATX.BASIC_STATS, &st)) != .SUCCESS) return false;
    if (st.mode & l.S.IFMT != l.S.IFREG or st.uid != 0) return false;
    if (st.mode & 0o022 != 0 or st.mode & 0o004 == 0) return false;
    return !exec or st.mode & 0o001 != 0;
}

/// Removes every numbered socket directory under `run_dir`, with the socket and the marker in it,
/// left by a daemon that did not stop cleanly (MP-07). Anything else there is left alone.
pub fn cleanStale(run_dir: []const u8) void {
    var rbuf: [256]u8 = undefined;
    const run = std.fmt.bufPrintSentinel(&rbuf, "{s}", .{run_dir}, 0) catch return;
    const of = l.open(run.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    var dbuf: [8192]u8 = undefined;
    while (true) {
        const n = l.getdents64(fd, &dbuf, dbuf.len);
        if (l.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) l.dirent64 = @ptrCast(&dbuf[off]);
            if (d.reclen == 0) break;
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&dbuf[off + 19])), 0);
            off += d.reclen;
            _ = std.fmt.parseInt(u64, name, 10) catch continue; // a socket directory is a cell id
            var pbuf: [256]u8 = undefined;
            removeDir(std.fmt.bufPrint(&pbuf, "{s}/{s}", .{ run_dir, name }) catch continue);
        }
    }
}

/// Leaves the `unverified` marker in a socket directory (MP-09), as the worker does (SV-03).
fn mark(dir: []const u8) void {
    var buf: [256]u8 = undefined;
    const p = std.fmt.bufPrintSentinel(&buf, "{s}/" ++ ms.unverified, .{dir}, 0) catch return;
    const rc = l.open(p.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o644);
    if (l.errno(rc) == .SUCCESS) _ = l.close(@intCast(rc));
}

/// Removes one socket directory: every entry the server or the worker made in it, then the
/// directory (MP-07). The server may make sockets under any name (SV-02).
fn removeDir(dir: []const u8) void {
    var buf: [256]u8 = undefined;
    const d = std.fmt.bufPrintSentinel(&buf, "{s}", .{dir}, 0) catch return;
    const of = l.open(d.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (l.errno(of) == .SUCCESS) {
        const fd: l.fd_t = @intCast(of);
        defer _ = l.close(fd);
        var dbuf: [8192]u8 = undefined;
        while (true) {
            const n = l.getdents64(fd, &dbuf, dbuf.len);
            if (l.errno(n) != .SUCCESS or n == 0) break;
            var off: usize = 0;
            while (off < n) {
                const e: *align(1) l.dirent64 = @ptrCast(&dbuf[off]);
                if (e.reclen == 0) break;
                const name: [*:0]const u8 = @ptrCast(&dbuf[off + 19]);
                off += e.reclen;
                _ = l.unlinkat(fd, name, 0); // `.` and `..` refuse; the server makes no directory (SV-02)
            }
        }
    }
    _ = l.rmdir(d.ptr);
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "only the cpu servers of granted roles start, each once (MP-07, MP-05)" {
    const h = "abababababababababababababababababababababababababababababababab";
    const locals = [_]mc.Local{
        .{ .name = "a", .kind = "llama.cpp", .exe = "/e", .exe_sha256 = h, .model = "/m", .model_sha256 = h },
        .{ .name = "b", .kind = "llama.cpp", .exe = "/e", .exe_sha256 = h, .model = "/m", .model_sha256 = h },
        .{ .name = "g", .kind = "llama.cpp", .exe = "/e", .exe_sha256 = h, .model = "/m", .model_sha256 = h, .device = "intel-gpu" },
    };
    const names = [_][]const u8{"x"};
    const roles = [_]mc.Role{
        .{ .role = "r1", .backend = "a", .model_id = "m", .names = &names },
        .{ .role = "r2", .backend = "a", .model_id = "m", .names = &names },
        .{ .role = "r3", .backend = "b", .model_id = "m", .names = &names },
        .{ .role = "r4", .backend = "p", .model_id = "m", .names = &names },
        .{ .role = "r5", .backend = "g", .model_id = "m", .names = &names },
    };
    const providers = [_]mc.Provider{.{ .name = "p", .base_url = "https://p", .key_file = "k" }};
    const cfg = mc.Config{ .currency = "USD", .providers = &providers, .local = &locals, .roles = &roles };
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const got = try wanted(arena.allocator(), cfg, &.{ "r1", "r2\t" ++ h, "r4", "r5", "unknown" });
    try t.expectEqual(@as(usize, 1), got.len);
    try t.expectEqualStrings("a", got[0].name);
    try t.expectEqual(@as(usize, 0), (try wanted(arena.allocator(), cfg, &.{"r4"})).len);
}

fn openRead(path: [*:0]const u8) l.fd_t {
    return @intCast(l.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0));
}

test "only a file root alone can change, and others can open, is used (MP-08)" {
    // Debian ships `true` and `passwd` owner root, modes 0755 and 0644.
    const env = openRead("/usr/bin/true");
    defer _ = l.close(env);
    try t.expect(fileOk(env, true));
    try t.expect(fileOk(env, false));
    const passwd = openRead("/etc/passwd");
    defer _ = l.close(passwd);
    try t.expect(fileOk(passwd, false));
    try t.expect(!fileOk(passwd, true)); // not executable
    const dir = openRead("/usr");
    defer _ = l.close(dir);
    try t.expect(!fileOk(dir, false)); // not a regular file
    if (l.getuid() != 0) {
        // A file its non-root owner could rewrite after the check.
        var pbuf: [64]u8 = undefined;
        const p = try std.fmt.bufPrintSentinel(&pbuf, "/tmp/zc-ss-{d}", .{l.getpid()}, 0);
        const fd: l.fd_t = @intCast(l.open(p.ptr, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true }, 0o644));
        defer _ = l.close(fd);
        defer _ = l.unlink(p.ptr);
        try t.expect(!fileOk(fd, false));
    }
}

test "the socket directories a stopped daemon left are removed with every entry, nothing else (MP-07)" {
    var rbuf: [64]u8 = undefined;
    const run = try std.fmt.bufPrintSentinel(&rbuf, "/tmp/zc-run-{d}", .{l.getpid()}, 0);
    _ = l.mkdir(run.ptr, 0o700);
    defer _ = l.rmdir(run.ptr);
    var b: [128]u8 = undefined;
    _ = l.mkdir((try std.fmt.bufPrintSentinel(&b, "{s}/7", .{run}, 0)).ptr, 0o733);
    inline for (.{ ms.sock_name, ms.unverified, ms.ended, "made-by-the-server.sock" }) |f| {
        const fd = l.open((try std.fmt.bufPrintSentinel(&b, "{s}/7/" ++ f, .{run}, 0)).ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600);
        _ = l.close(@intCast(fd));
    }
    const keep = try std.fmt.bufPrintSentinel(&b, "{s}/notes", .{run}, 0);
    _ = l.mkdir(keep.ptr, 0o700);
    cleanStale(run);
    try t.expect(l.errno(l.faccessat(l.AT.FDCWD, (try std.fmt.bufPrintSentinel(&b, "{s}/7", .{run}, 0)).ptr, l.F_OK, 0)) == .NOENT);
    try t.expect(l.errno(l.faccessat(l.AT.FDCWD, (try std.fmt.bufPrintSentinel(&b, "{s}/notes", .{run}, 0)).ptr, l.F_OK, 0)) == .SUCCESS);
    _ = l.rmdir((try std.fmt.bufPrintSentinel(&b, "{s}/notes", .{run}, 0)).ptr);
}

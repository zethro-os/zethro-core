//! Held-mode escape tests (09-testing TK-05): the worker builds a real cell (02-cells
//! sec. 3) and runs each escape technique inside it; the boundaries of C02.4 (the view and
//! namespaces of steps 2 to 8, the seccomp filter of step 10, and the Landlock ruleset of
//! step 9) must block it. Each technique runs in a forked child of the cell (so a call the
//! filter kills with SIGSYS counts as blocked, not as the cell dying), and must report
//! blocked.
//!
//! The techniques that need a mechanism a later increment builds are skipped here: the
//! stand-ins (retargeted with path capabilities and `zc merge`), EC-01 (the cgroup
//! `pids.max` of C02.5), EC-26 (the kernel already restricts it), EC-32 (the relay, C06)
//! and EC-33 (`zc merge`, C05).
//!
//! This builds a cell, so it needs `CAP_SYS_ADMIN`, `CAP_SETUID`, `CAP_SETGID` and a
//! delegated cgroup; it runs on a host or VM with those, never on a GitHub Actions runner
//! (MX-03). It is the `held` build step, not part of `check`.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const worker = @import("worker");
const cat = @import("cat");
const kit = @import("escape_kit.zig");
const Outcome = cat.harness.Outcome;

/// Techniques skipped here because the mechanism that blocks them is built later.
const skip = [_][]const u8{ "EC-01", "EC-26", "EC-32", "EC-33" };

fn skipped(id: []const u8) bool {
    for (skip) |s| if (std.mem.eql(u8, s, id)) return true;
    return false;
}

/// Runs as process 1 of the cell: every technique that is neither a stand-in nor skipped
/// must report blocked. Returns 0 when all do, or a 1-based index of the first that did not.
fn heldBody() u8 {
    var i: u8 = 0;
    for (cat.all) |esc| {
        if (esc.standin or skipped(esc.id)) continue;
        i += 1;
        const outcome = cat.harness.run(esc, .none) catch {
            std.debug.print("held: {s} {s} errored in the cell\n", .{ esc.id, esc.name });
            return i;
        };
        if (outcome != Outcome.blocked) {
            std.debug.print("held: {s} {s} was not blocked in the cell\n", .{ esc.id, esc.name });
            return i;
        }
    }
    return 0;
}

/// A fresh cgroup leaf to clone the cell into, removed on `close`.
pub const Cgroup = struct {
    fd: linux.fd_t,
    path: [64]u8,

    pub fn open() !Cgroup {
        var c: Cgroup = undefined;
        const p = try cat.harness.zprint(&c.path, "/sys/fs/cgroup/zc-held-{d}", .{l.getpid()});
        try linux.mkdir(p.ptr, 0o755);
        const fd = l.open(p.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (l.errno(fd) != .SUCCESS) return error.Cgroup;
        c.fd = @intCast(fd);
        return c;
    }

    pub fn close(c: *Cgroup) void {
        _ = l.close(c.fd);
        _ = l.rmdir(@ptrCast(&c.path));
    }
};

pub fn unusedBody() u8 {
    return 0;
}

pub const interpreter = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";

/// Exit codes the build child uses beyond a body's own small codes.
const build_error_code: u8 = 60;
const caps_held_code: u8 = 61;

/// Builds a cell in a fresh child process (as a real worker is one process per cell, since
/// the worker drops its host capabilities at the end, CB-01), runs `body` or the command in
/// it, and returns the result. The child also checks the worker ended capless (CB-01).
pub fn buildInChild(spec: abi.BuildSpec, cg_fd: linux.fd_t, body: worker.Body) !u8 {
    const ret = try kit.returnPair();
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return error.Fork;
    if (@as(linux.pid_t, @intCast(pid)) == 0) {
        _ = l.close(ret[0]);
        const code = worker.buildAndRun(spec, cg_fd, ret[1], body) catch l.exit(build_error_code);
        if (!worker.hostCapsEmpty()) l.exit(caps_held_code);
        l.exit(code);
    }
    _ = l.close(ret[1]);
    const s = kit.waitAnswering(@intCast(pid), ret[0]);
    if (!l.W.IFEXITED(s)) return error.ChildSignalled;
    const code = l.W.EXITSTATUS(s);
    if (code == build_error_code) return error.BuildFailed;
    if (code == caps_held_code) return error.WorkerNotDropped;
    return code;
}

/// This suite's own state directory, as T01's is `/var/lib/zcore-t01`: a `cells/` directory
/// another identity left under the shared `/var/lib/zcore` (a packaged daemon's, mode 0700)
/// cannot fail these tests. Made here and removed by the teardown test below.
pub const state_dir = "/var/lib/zcore-held";
var made_state = false;

/// FV-02: the state directory is owned by the identity mapped to cell 0 (in production the
/// `zcore` user; here, as this test runs as root, `zcore_host_id` is root). The cell's
/// user-namespace root reaches it only when its owner is mapped, so the test makes it and
/// takes ownership, undoing any owner a prior run under a different identity left.
pub fn ensureStateDir() void {
    linux.mkdir(state_dir, 0o700) catch {};
    _ = l.chown(state_dir, l.getuid(), l.getgid());
    made_state = true;
}

fn viewSpec(id: u64, command: ?abi.Command) abi.BuildSpec {
    const mounts = &[_]abi.Mount{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .scratch, .source = "", .target = "/tmp" },
        .{ .kind = .scratch, .source = "", .target = "/home" ++ "/agent" },
    };
    return .{
        .identity = .{ .host = 1, .id = id, .parent = 0, .profile = std.mem.zeroes([abi.profile_len]u8) },
        .zcore_host_id = l.getuid(),
        .subid_base = 165536,
        .mounts = mounts,
        .hostname = "cell",
        .net = false,
        .agent_sandbox = false,
        .layer_bytes = 64 << 20,
        .state_dir = state_dir,
        .command = command,
    };
}

test "held: the escape techniques are blocked inside a built cell" {
    var cg = Cgroup.open() catch |err| {
        std.debug.print("held: no delegated cgroup here ({s}); needs a host or VM with one\n", .{@errorName(err)});
        return error.SkipZigTest;
    };
    defer cg.close();
    ensureStateDir();
    const code = try buildInChild(viewSpec(1, null), cg.fd, heldBody);
    if (code != 0) {
        std.debug.print("held: check {d} failed (0 means all blocked)\n", .{code});
        return error.NotBlocked;
    }
}

test "held: the cell runs a command and carries its exit status (step 11)" {
    var cg = Cgroup.open() catch return error.SkipZigTest;
    defer cg.close();
    ensureStateDir();
    const true_argv = [_][:0]const u8{"/usr/bin/true"};
    const false_argv = [_][:0]const u8{"/usr/bin/false"};
    // A command under the boundaries runs; its binary and the ELF interpreter have Landlock
    // EXECUTE, nothing else does. Its exit status is carried back.
    try std.testing.expectEqual(@as(u8, 0), try buildInChild(viewSpec(2, .{
        .exec_path = "/usr/bin/true",
        .interpreter = interpreter,
        .argv = &true_argv,
    }), cg.fd, unusedBody));
    try std.testing.expectEqual(@as(u8, 1), try buildInChild(viewSpec(3, .{
        .exec_path = "/usr/bin/false",
        .interpreter = interpreter,
        .argv = &false_argv,
    }), cg.fd, unusedBody));
}

// --- Path capability rendering (C03.3): overlays, no write-through (R-CELL-02, FV-05) ---

const ov_ro = state_dir ++ "/ov-ro";
const ov_rw = state_dir ++ "/ov-rw";

/// Runs as the cell user inside a cell that has a read-only path capability at `/ro` and a
/// write path capability at `/work`. It must read each tree's lower file, be refused a write
/// under `/ro`, and be allowed a write under `/work`. A non-zero return names the step.
fn pathBody() u8 {
    if (!fileIs("/ro/ro.txt", "L")) return 1; // read the read-only tree's lower
    if (canCreate("/ro/x")) return 2; // a write under the read-only tree is refused
    if (!fileIs("/work/rw.txt", "W")) return 3; // read the write tree's lower
    if (!canCreate("/work/created.txt")) return 4; // a write under the write tree is allowed
    return 0;
}

test "held: path capabilities render as binds and overlays with no write-through (R-CELL-02)" {
    var cg = Cgroup.open() catch return error.SkipZigTest;
    defer cg.close();

    // Host trees with a lower file each; clear any file a prior run may have written through.
    ensureStateDir();
    hostMkTree(ov_ro, "ro.txt", "L") catch return error.SkipZigTest;
    hostMkTree(ov_rw, "rw.txt", "W") catch return error.SkipZigTest;
    _ = l.unlink(ov_ro ++ "/x");
    _ = l.unlink(ov_rw ++ "/created.txt");

    const mounts = [_]abi.Mount{
        .{ .kind = .runtime_ro, .source = "/usr", .target = "/usr" },
        .{ .kind = .path_ro, .source = ov_ro, .target = "/ro" },
        .{ .kind = .path_rw, .source = ov_rw, .target = "/work" },
        .{ .kind = .scratch, .source = "", .target = "/tmp" },
    };
    var spec = viewSpec(10, null);
    spec.mounts = &mounts;

    const code = try buildInChild(spec, cg.fd, pathBody);
    if (code != 0) {
        std.debug.print("held: path rendering check {d} failed inside the cell\n", .{code});
        return error.PathRenderFailed;
    }
    // FV-05: nothing the cell wrote reached the host trees; the lower is unchanged.
    try std.testing.expect(!hostExists(ov_rw ++ "/created.txt"));
    try std.testing.expect(!hostExists(ov_ro ++ "/x"));
    try std.testing.expect(hostFileIs(ov_rw ++ "/rw.txt", "W"));
}

test "held: teardown: the private state directory is removed" {
    if (!made_state) return;
    kit.unmountLayers(state_dir);
    kit.hostRun(&.{ "/usr/bin/rm", "-rf", state_dir });
}

/// Whether the file at `path` holds exactly `want` (read inside the cell).
fn fileIs(path: [*:0]const u8, want: []const u8) bool {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return false;
    defer _ = l.close(@intCast(fd));
    var buf: [64]u8 = undefined;
    const n = l.read(@intCast(fd), &buf, buf.len);
    if (l.errno(n) != .SUCCESS) return false;
    return std.mem.eql(u8, buf[0..n], want);
}

/// Whether a new file can be created at `path` (write permitted), creating it if so.
fn canCreate(path: [*:0]const u8) bool {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (l.errno(fd) != .SUCCESS) return false;
    _ = l.write(@intCast(fd), "C", 1);
    _ = l.close(@intCast(fd));
    return true;
}

fn hostMkTree(dir: [*:0]const u8, name: []const u8, data: []const u8) !void {
    try linux.mkdir(dir, 0o755);
    var buf: [128]u8 = undefined;
    const p = try cat.harness.zprint(&buf, "{s}/{s}", .{ std.mem.sliceTo(dir, 0), name });
    const fd = l.open(p.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (l.errno(fd) != .SUCCESS) return error.Host;
    defer _ = l.close(@intCast(fd));
    if (l.errno(l.write(@intCast(fd), data.ptr, data.len)) != .SUCCESS) return error.Host;
}

fn hostExists(path: [*:0]const u8) bool {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return false;
    _ = l.close(@intCast(fd));
    return true;
}

fn hostFileIs(path: [*:0]const u8, want: []const u8) bool {
    return fileIs(path, want);
}

test {
    // The real attempts of the escape suite (T01), in their own file.
    _ = @import("escape_real.zig");
    _ = @import("escape_stack.zig");
    _ = @import("escape_merge.zig");
    _ = @import("merge_revert.zig");
    _ = @import("merge_stack.zig");
    _ = @import("sysdeny_stack.zig");
    // http-tls keep-alive and full duplex (NY-09).
    _ = @import("duplex_stack.zig");
    // An AAAA query answered without a slow host lookup (NR-06).
    _ = @import("resolver_stack.zig");
    // Network bytes charged and bounded, the relay in the cell's cgroup (NY-10).
    _ = @import("netbytes_stack.zig");
    // An IPv6 peer through the relay with the limits and refusals of IPv4 (NF-02, NY-11).
    _ = @import("ipv6_stack.zig");
    // Every zc command, one record each, as the requester and as another uid (C09.3-b).
    _ = @import("commands_stack.zig");
    // A requester's tree mapped into the cell, ownership honoured (PA-13).
    _ = @import("map_stack.zig");
    // The coding agent's profile holds its boundary (09-testing AG-13).
    _ = @import("agent_stack.zig");
    // Every program a cell starts is an entry before it runs (04-ledger LX-05).
    _ = @import("exec_stack.zig");
    // A sub-cell above its CPU share is throttled, not killed (02-cells DL-18).
    _ = @import("cpu_stack.zig");
    // A tree above the old cap of sixteen cells, every cell served (02-cells DL-22).
    _ = @import("tree_stack.zig");
    _ = @import("cells_stack.zig");
    _ = @import("pin_stack.zig");
    // An exec entry grants the run of its file alone (03-capabilities EX-10, EX-08).
    _ = @import("execright_stack.zig");
    // The set-user-ID gateway takes no path from the daemon's user (11-packaging PK-05).
    _ = @import("gwconf_stack.zig");
    _ = @import("failclosed_stack.zig");
    _ = @import("snapbusy_stack.zig");
    // Several runs at once, each its own; the cap across runs; a halt freezes every run (OV-15).
    _ = @import("parallel_stack.zig");
}

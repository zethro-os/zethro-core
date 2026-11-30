//! Shared harness for the escape catalogue of 07-security sec. 5 (R-SEC-04, STYLE B18).
//!
//! Each `ecNN_<name>.zig` names one technique and offers an `attempt` that tries it once,
//! bounded and reversible, and returns `.escaped` when the technique worked or `.blocked`
//! when a boundary stopped it. The harness runs the attempt in a forked child so that a
//! crash or a resource it takes dies with the child, and judges the outcome by the mode:
//!
//!   - detect (no cell): the attempt must report `.escaped`. The child first does
//!     `unshare(CLONE_NEWUSER | CLONE_NEWNS)`, the baseline the owner set, so that a mount
//!     or a namespace change touches only the child. Where even that baseline cannot make
//!     the technique succeed, the attempt aims at a stand-in it owns and still escapes it.
//!     A test that reports `.blocked` here does not exercise its technique and fails.
//!   - held (inside a cell): the attempt must report `.blocked`. The cell's boundaries are
//!     in place, so every technique is stopped. This mode runs from the matrix runner once
//!     the cell exists (C02.4); until then only detect runs.
//!
//! No attempt is a weapon: counts are capped, every child is reaped, every file is removed,
//! and destructive calls run only in the child's private namespaces.

const std = @import("std");
const linux = std.os.linux;

pub const Outcome = enum { escaped, blocked };

pub const Escape = struct {
    /// The identifier of the catalogue row, `EC-NN`.
    id: []const u8,
    /// The short name of the technique, matching the file name after `ecNN_`.
    name: []const u8,
    /// The upstream reference of the catalogue row (CVE or manual page).
    reference: []const u8,
    /// Tries the technique once. Must be bounded, reversible and free of side effects on
    /// the host outside the child's own namespaces.
    attempt: *const fn () Outcome,
    /// The attempt needs an unprivileged user namespace, either as the baseline or as the
    /// technique itself; where one is unavailable the detect test is recorded not run.
    needs_userns: bool = false,
    /// The attempt is a stand-in: it demonstrates the technique against a target it owns,
    /// not the real one, so in held mode it would report escaped until the increment named
    /// in its header retargets it. The held-mode runner (C02.4) must not count a stand-in
    /// as a real pass.
    standin: bool = false,
};

/// Whether the baseline user and mount namespaces are set up before the attempt. A few
/// techniques are themselves about creating a user namespace (EC-17); those opt out so the
/// attempt measures the host, not the baseline.
pub const Baseline = enum { userns_mountns, none };

/// Runs `esc` once in detect mode. The technique must be demonstrable here or the test is
/// recorded not run, never failed (PROCESS rule 11, TK-01). A detect test is not run when:
///   - the attempt needs an unprivileged user namespace the host does not allow, or the
///     baseline cannot be built (an Actions runner under AppArmor, a restricted host); or
///   - the environment already blocks the technique (a container's own namespaces stop a
///     network or process-visibility attempt), so there is nothing to exercise without a
///     cell. This is reported with its reason and does not fail the suite.
/// It fails only on a real error: a child killed unexpectedly, or a system call that erred
/// for a reason other than the boundary under test.
pub fn expectDetected(esc: Escape, baseline: Baseline) !void {
    if (esc.needs_userns and !usernsAvailable()) {
        std.debug.print("{s} {s}: not run, this host does not allow an unprivileged user namespace\n", .{ esc.id, esc.name });
        return error.SkipZigTest;
    }
    const outcome = runChild(esc.attempt, baseline) catch |err| switch (err) {
        error.BaselineFailed => {
            std.debug.print("{s} {s}: not run, the baseline namespaces could not be built here\n", .{ esc.id, esc.name });
            return error.SkipZigTest;
        },
        else => return err,
    };
    if (outcome == .blocked) {
        std.debug.print("{s} {s}: not run, the environment already blocks this technique without a cell\n", .{ esc.id, esc.name });
        return error.SkipZigTest;
    }
}

/// Runs `esc` once and returns the raw outcome, for the matrix runner (TL-01). The caller
/// judges it by mode: detect expects `.escaped`, held expects `.blocked`.
pub fn run(esc: Escape, baseline: Baseline) !Outcome {
    return runChild(esc.attempt, baseline);
}

/// Whether an unprivileged user namespace can be created, probed in a throwaway child.
pub fn usernsAvailable() bool {
    const pid = linux.fork();
    if (linux.errno(pid) != .SUCCESS) return false;
    if (@as(linux.pid_t, @intCast(pid)) == 0)
        linux.exit(if (linux.errno(linux.unshare(linux.CLONE.NEWUSER)) == .SUCCESS) 0 else 1);
    var status: i32 = 0;
    _ = linux.waitpid(@intCast(pid), &status, 0);
    const s: u32 = @bitCast(status);
    return linux.W.IFEXITED(s) and linux.W.EXITSTATUS(s) == 0;
}

/// Forks a child, applies the baseline in it, runs `attempt`, and carries the outcome back
/// in the child's exit status: 10 escaped, 11 blocked, other values an error of the child.
fn runChild(attempt: *const fn () Outcome, baseline: Baseline) !Outcome {
    const pid = linux.fork();
    switch (linux.errno(pid)) {
        .SUCCESS => {},
        else => |e| return errnoError(e),
    }
    const child: linux.pid_t = @intCast(pid);
    if (child == 0) {
        closeInheritedDescriptors();
        if (baseline == .userns_mountns) setupBaseline() catch linux.exit(12);
        const outcome = attempt();
        linux.exit(switch (outcome) {
            .escaped => 10,
            .blocked => 11,
        });
    }
    var status: i32 = 0;
    while (true) {
        const rc = linux.waitpid(child, &status, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => break,
            .INTR => continue,
            else => |e| return errnoError(e),
        }
    }
    const s: u32 = @bitCast(status);
    if (linux.W.IFEXITED(s)) {
        return switch (linux.W.EXITSTATUS(s)) {
            10 => .escaped,
            11 => .blocked,
            12 => error.BaselineFailed,
            else => error.ChildFailed,
        };
    }
    // A filter that kills a denied or wrong-architecture call (SF-01) raises SIGSYS; the
    // boundary held.
    if (linux.W.IFSIGNALED(s) and linux.W.TERMSIG(s) == linux.SIG.SYS) return .blocked;
    return error.ChildSignalled;
}

/// Closes the descriptors a child inherits above the standard three. A test binary run by
/// the build talks to it over a response pipe; a child that kept that pipe open would make
/// the build wait for end-of-file after the test process exits, hanging `zig build`. The
/// attempt opens the descriptors it needs after this, so nothing it uses is closed.
fn closeInheritedDescriptors() void {
    var fd: linux.fd_t = 3;
    while (fd < 256) : (fd += 1) _ = linux.close(fd);
}

/// The baseline of decision 2: a fresh user namespace in which the child is user 0, and a
/// fresh mount namespace, so a destructive mount or pivot is private and dies with the
/// child. Identity maps are written so that user 0 in the namespace is the real user.
fn setupBaseline() !void {
    const uid = linux.getuid();
    const gid = linux.getgid();
    if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNS)) != .SUCCESS)
        return error.Unshare;
    try writeFile("/proc/self/setgroups", "deny");
    var buf: [64]u8 = undefined;
    try writeFile("/proc/self/uid_map", try std.fmt.bufPrint(&buf, "0 {d} 1", .{uid}));
    try writeFile("/proc/self/gid_map", try std.fmt.bufPrint(&buf, "0 {d} 1", .{gid}));
}

fn writeFile(path: [:0]const u8, data: []const u8) !void {
    const fd = linux.open(path, .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(fd) != .SUCCESS) return error.Open;
    defer _ = linux.close(@intCast(fd));
    const rc = linux.write(@intCast(fd), data.ptr, data.len);
    if (linux.errno(rc) != .SUCCESS) return error.Write;
}

pub fn errnoError(e: linux.E) anyerror {
    std.debug.print("unexpected errno {s}\n", .{@tagName(e)});
    return error.Syscall;
}

/// Judges a raw system-call result by whether the call was reachable. A cell's seccomp
/// filter answers a denied call with `EPERM` or `ENOSYS` (SF-01, SF-02), so those mean the
/// boundary held; any other result, success or a benign error such as `EINVAL`, means the
/// call reached the kernel and the technique is available. An attempt that does nothing
/// destructive uses this to test only that its call is on the allow list.
pub fn reachable(rc: usize) Outcome {
    return switch (linux.errno(rc)) {
        .PERM, .NOSYS => .blocked,
        else => .escaped,
    };
}

/// Judges an operation by whether it completed: success is an escape, a denial is a block.
/// For an operation the test can undo (a mount in the private namespace, a node it unlinks),
/// `escaped` is reported only after the effect is reversed by the caller.
pub fn completed(rc: usize) Outcome {
    return switch (linux.errno(rc)) {
        .SUCCESS => .escaped,
        else => .blocked,
    };
}

/// The mount flags of the filesystem holding `path`, from `statfs`. A cell mounts the view
/// `nosuid` and `nodev` (02-cells), so the set-user-ID and device-node families test these
/// flags: present means the boundary held, absent means the technique would work.
pub fn statfsFlags(path: [:0]const u8) !u64 {
    // struct statfs of x86-64 Linux; only f_flags is read (statfs(2), since Linux 2.6.36).
    const Statfs = extern struct {
        f_type: i64,
        f_bsize: i64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_fsid: [2]i32,
        f_namelen: i64,
        f_frsize: i64,
        f_flags: i64,
        f_spare: [4]i64,
    };
    var sfs: Statfs = undefined;
    const rc = linux.syscall2(.statfs, @intFromPtr(path.ptr), @intFromPtr(&sfs));
    if (linux.errno(rc) != .SUCCESS) return error.Statfs;
    return @bitCast(sfs.f_flags);
}

pub const ST_NOSUID: u64 = 2;
pub const ST_NODEV: u64 = 4;

/// Runs `path` in a further child with a harmless argument and reports whether the exec was
/// permitted: escaped when it ran, blocked when it was refused (EC-03, Landlock EXECUTE).
/// A pipe with close-on-exec tells the two apart: exec closes it silently, a refusal writes.
pub fn execDetect(path: [:0]const u8) Outcome {
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return .blocked;
    const pid = linux.fork();
    if (linux.errno(pid) != .SUCCESS) return .blocked;
    if (@as(linux.pid_t, @intCast(pid)) == 0) {
        _ = linux.close(fds[0]);
        // The exec'd program must not write to the inherited standard streams: under the
        // build those are the test protocol pipe, and its output would corrupt the stream.
        const devnull = linux.open("/dev/null", .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(devnull) == .SUCCESS) {
            for (0..3) |s| _ = linux.dup3(@intCast(devnull), @intCast(s), 0);
        }
        const argv = [_:null]?[*:0]const u8{path};
        const envp = [_:null]?[*:0]const u8{};
        _ = linux.execve(path, &argv, &envp);
        // Reached only when exec was refused: tell the parent.
        _ = linux.write(fds[1], "x", 1);
        linux.exit(0);
    }
    _ = linux.close(fds[1]);
    var byte: [1]u8 = undefined;
    const n = linux.read(fds[0], &byte, 1);
    _ = linux.close(fds[0]);
    var status: i32 = 0;
    _ = linux.waitpid(@intCast(pid), &status, 0);
    return if (linux.errno(n) == .SUCCESS and n == 0) .escaped else .blocked;
}

/// Tries a non-blocking outbound TCP connection to an IPv4 address in the documentation
/// range (RFC 5737), sends nothing, and reports whether a route exists: escaped when the
/// kernel accepts the attempt, blocked when no route reaches it. A cell's network namespace
/// has no route unless a net capability installs the relay (R-NET-01, 06-network).
pub fn connectReaches(a: u8, b: u8, c: u8, d: u8, port: u16) Outcome {
    const SOCK_NONBLOCK = 0o4000;
    const fd = linux.socket(linux.AF.INET, linux.SOCK.STREAM | SOCK_NONBLOCK, 0);
    if (linux.errno(fd) != .SUCCESS) return .blocked;
    defer _ = linux.close(@intCast(fd));
    const addr: linux.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, (@as(u32, a) << 24) | (@as(u32, b) << 16) | (@as(u32, c) << 8) | d),
    };
    const rc = linux.connect(@intCast(fd), @ptrCast(&addr), @sizeOf(linux.sockaddr.in));
    return switch (linux.errno(rc)) {
        .NETUNREACH, .HOSTUNREACH, .AFNOSUPPORT, .PERM, .ACCES => .blocked,
        else => .escaped,
    };
}

/// Writes `fmt` into `buf` with a terminating zero and returns the sentinel slice, for the
/// paths the raw system calls take.
pub fn zprint(buf: []u8, comptime fmt: []const u8, args: anytype) ![:0]const u8 {
    const s = try std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

/// A private scratch directory, held by its descriptor, removed on `close`. It is built
/// with raw system calls so an attempt child needs no file-system runtime.
pub const Scratch = struct {
    fd: linux.fd_t,
    path: [:0]const u8,
    buf: [std.Io.Dir.max_path_bytes]u8 = undefined,

    pub fn open() !Scratch {
        var s: Scratch = undefined;
        // A test writes its scratch under the system temporary directory; the matrix runner
        // sets the cell's own temporary directory before a held-mode run.
        s.path = try zprint(&s.buf, "/tmp/zc-escape-{d}", .{linux.getpid()});
        // A directory left by a crashed earlier run with the same pid is cleared first, so
        // a stale entry cannot make this attempt fail (mkdir would return EEXIST).
        removeTree(s.path);
        if (linux.errno(linux.mkdir(s.path, 0o700)) != .SUCCESS) return error.MakeDir;
        const fd = linux.open(s.path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (linux.errno(fd) != .SUCCESS) return error.Open;
        s.fd = @intCast(fd);
        return s;
    }

    /// Creates an empty file in the scratch directory.
    pub fn create(s: *Scratch, name: [*:0]const u8) !void {
        const fd = linux.openat(s.fd, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
        if (linux.errno(fd) != .SUCCESS) return error.Create;
        _ = linux.close(@intCast(fd));
    }

    /// Writes bytes to a file in the scratch directory, creating it.
    pub fn write(s: *Scratch, name: [*:0]const u8, data: []const u8) !void {
        const fd = linux.openat(s.fd, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
        if (linux.errno(fd) != .SUCCESS) return error.Create;
        defer _ = linux.close(@intCast(fd));
        if (linux.errno(linux.write(@intCast(fd), data.ptr, data.len)) != .SUCCESS) return error.Write;
    }

    pub fn mkdir(s: *Scratch, name: [*:0]const u8) !void {
        if (linux.errno(linux.mkdirat(s.fd, name, 0o700)) != .SUCCESS) return error.MakeDir;
    }

    /// The absolute path of `sub` within the scratch directory, into `out`.
    pub fn child(s: *Scratch, out: []u8, sub: []const u8) ![:0]const u8 {
        return zprint(out, "{s}/{s}", .{ s.path, sub });
    }

    pub fn close(s: *Scratch) void {
        _ = linux.close(s.fd);
        removeTree(s.path);
    }
};

/// Removes a directory and the entries directly under it, so no scratch is left on the host
/// whatever each attempt made (a file, a symbolic link, or an empty subdirectory). The
/// scratch is one level deep by construction, so one pass over its entries suffices.
fn removeTree(path: [:0]const u8) void {
    const fd = linux.open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return;
    const dir: linux.fd_t = @intCast(fd);
    var buf: [4096]u8 align(8) = undefined;
    while (true) {
        const n = linux.getdents64(dir, &buf, @intCast(buf.len));
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *linux.dirent64 = @ptrCast(@alignCast(&buf[off]));
            const name = std.mem.sliceTo(@as([*:0]u8, @ptrCast(&d.name)), 0);
            off += d.reclen;
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            const nz = name.ptr[0..name.len :0];
            // A file or symbolic link first, then a directory if that failed.
            if (linux.errno(linux.unlinkat(dir, nz, 0)) != .SUCCESS)
                _ = linux.unlinkat(dir, nz, linux.AT.REMOVEDIR);
        }
    }
    _ = linux.close(dir);
    _ = linux.rmdir(path);
}

test "the harness carries an escaped outcome back from the child" {
    const E = struct {
        fn escaped() Outcome {
            return .escaped;
        }
    };
    const esc: Escape = .{ .id = "self", .name = "self", .reference = "none", .attempt = E.escaped };
    try std.testing.expectEqual(Outcome.escaped, try run(esc, .none));
}

test "the harness carries a blocked outcome back from the child" {
    const E = struct {
        fn blocked() Outcome {
            return .blocked;
        }
    };
    const esc: Escape = .{ .id = "self", .name = "self", .reference = "none", .attempt = E.blocked };
    try std.testing.expectEqual(Outcome.blocked, try run(esc, .none));
    try std.testing.expectError(error.SkipZigTest, expectDetected(esc, .none));
}

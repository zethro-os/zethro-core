//! The revocation kernel effect (03-capabilities sec. 8, mark K): a short-lived worker enters a
//! running cell's user and mount namespaces and detaches a revoked path mount with `umount2`
//! `MNT_DETACH`, so new opens and execs under it fail while descriptors already open stay
//! (RV-02, PA-08). Kept apart from `linux.zig` for the line budget (CS-04); re-exported there.
//!
//! The cell pivot-rooted its view, so an absolute target does not resolve from the host root
//! once the worker is in the cell's mount namespace. The worker first takes an `O_PATH` handle
//! to the cell root via `/proc/<pid>/root` (valid while still in the host mount namespace),
//! enters the user then the mount namespace, roots itself at that handle, and only then
//! unmounts the target. Entering the user namespace first gives the worker the cell's
//! privileges, which the `umount2` in the cell's mount namespace needs.

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux.zig");
const Error = linux.Error;
const fd_t = linux.fd_t;
const check = linux.check;
const checkFd = linux.checkFd;

/// Enters cell process `pid`'s user and mount namespaces and detaches the mount at `target` (the
/// path the capability's tree has inside the cell, FV-01). The caller must be short-lived: a
/// mount-namespace `setns` is irreversible, so the daemon forks a worker for this and never runs
/// it in its own process.
pub fn enterAndDetach(pid: l.pid_t, target: [*:0]const u8) Error!void {
    try enterView(pid);
    try check(l.umount2(target, l.MNT.DETACH));
}

/// Enters cell process `pid`'s user and mount namespaces, rooted in the cell's view, so the caller
/// (a short-lived worker: a `setns` is irreversible) sees the cell's files as it does.
pub fn enterView(pid: l.pid_t) Error!void {
    var buf: [64]u8 = undefined;
    // Taken in the host mount namespace, where `/proc/<pid>/root` names the cell's root; the
    // handle stays valid across `setns`, so the worker can root itself in the cell's view.
    const root = try openCellRoot(&buf, pid);
    defer _ = l.close(root);
    const ufd = try openNs(&buf, pid, "user");
    defer _ = l.close(ufd);
    const mfd = try openNs(&buf, pid, "mnt");
    defer _ = l.close(mfd);
    // Guard against pid reuse: a cell always has its own user namespace (CB-01), so if the
    // target's is this host process's own, the pid is no longer the cell -- refuse, rather than
    // risk acting in the host's mount namespace.
    if (try sharesHostUserNs(pid)) return error.Perm;
    try check(l.setns(ufd, l.CLONE.NEWUSER)); // the cell's privileges
    try check(l.setns(mfd, l.CLONE.NEWNS)); // the cell's mounts
    try check(l.fchdir(root)); // the cell's root, by the handle taken above
    try check(l.chroot(".")); // so a path resolves in the cell's view
}

/// In a worker that entered a view: walks paths as `uid` and `gid` of the namespace, so a check on
/// the follower (`fs.protected_symlinks`) reads as for the cell's process, and reads what that
/// identity cannot, an execute-only file. Leaving fsuid 0 clears the file capabilities.
pub fn followAs(uid: u32, gid: u32) Error!void {
    _ = l.syscall1(.setfsgid, gid);
    _ = l.syscall1(.setfsuid, uid);
    try linux.raiseEffective(cap_dac_override | cap_dac_read_search);
}

const cap_dac_override: u32 = 1 << 1;
const cap_dac_read_search: u32 = 1 << 2;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

/// `openat2` with `RESOLVE_NO_MAGICLINKS`: a `/proc` link fails `ELOOP`. Returns the raw result.
pub fn openNoMagic(dir: fd_t, path: [*:0]const u8, flags: l.O) usize {
    var how = extern struct { flags: u64, mode: u64 = 0, resolve: u64 }{
        .flags = @as(u32, @bitCast(flags)),
        .resolve = RESOLVE_NO_MAGICLINKS,
    };
    const d: usize = @bitCast(@as(isize, dir));
    return l.syscall4(.openat2, d, @intFromPtr(path), @intFromPtr(&how), @sizeOf(@TypeOf(how)));
}

/// `openat2` of `path` with `RESOLVE_NO_SYMLINKS`: a link anywhere in it fails `ELOOP`
/// (03-capabilities EX-07). Returns the raw result.
pub fn openPlain(path: [*:0]const u8, flags: l.O) usize {
    var how = extern struct { flags: u64, mode: u64 = 0, resolve: u64 }{
        .flags = @as(u32, @bitCast(flags)),
        .resolve = 0x04,
    };
    const cwd: usize = @bitCast(@as(isize, l.AT.FDCWD));
    return l.syscall4(.openat2, cwd, @intFromPtr(path), @intFromPtr(&how), @sizeOf(@TypeOf(how)));
}

/// Enters cell process `pid`'s user and network namespaces, so the caller (a short-lived worker)
/// can create listening sockets inside the cell's network namespace for the relay (06-network
/// sec. 1). The user namespace is entered first, giving the cell's privileges; the pid-reuse guard
/// is the same as `enterAndDetach`. The caller must be short-lived: a `setns` is irreversible.
pub fn enterUserNet(pid: l.pid_t) Error!void {
    const ns = try openUserNet(pid);
    defer {
        _ = l.close(ns.user);
        _ = l.close(ns.net);
    }
    try enterFds(ns.user, ns.net);
}

/// Cell process `pid`'s user and network namespace handles, for `setns`.
pub const UserNet = struct { user: fd_t, net: fd_t };

/// Opens the two handles with the pid-reuse guard, but does not enter them; the caller owns and
/// closes them. The daemon captures these at cell start, when `/proc/<pid>/ns` is still accessible
/// to the non-root worker (the cell has not yet dropped to its user), and reuses them to enter the
/// cell's namespaces later -- a mid-run `open` of `/proc/<pid>/ns` would be refused (06-network
/// NR-02: the resolved-address set update runs long after the cell dropped privilege).
pub fn openUserNet(pid: l.pid_t) Error!UserNet {
    var buf: [64]u8 = undefined;
    const ufd = try openNs(&buf, pid, "user");
    errdefer _ = l.close(ufd);
    const nfd = try openNs(&buf, pid, "net");
    errdefer _ = l.close(nfd);
    if (try sharesHostUserNs(pid)) return error.Perm;
    return .{ .user = ufd, .net = nfd };
}

/// Enters the user then network namespace named by the handles (the cell's privileges first, then
/// its network namespace). The caller must be short-lived: a `setns` is irreversible.
pub fn enterFds(user: fd_t, net: fd_t) Error!void {
    try check(l.setns(user, l.CLONE.NEWUSER));
    try check(l.setns(net, l.CLONE.NEWNET));
}

/// An `O_PATH` directory handle to cell process `pid`'s root (`/proc/<pid>/root`).
fn openCellRoot(buf: []u8, pid: l.pid_t) Error!fd_t {
    const p = std.fmt.bufPrintSentinel(buf, "/proc/{d}/root", .{pid}, 0) catch return error.Inval;
    return checkFd(l.open(p.ptr, .{ .PATH = true, .DIRECTORY = true }, 0));
}

/// A read-only handle to cell process `pid`'s `user` or `mnt` namespace, for `setns`.
fn openNs(buf: []u8, pid: l.pid_t, which: []const u8) Error!fd_t {
    const p = std.fmt.bufPrintSentinel(buf, "/proc/{d}/ns/{s}", .{ pid, which }, 0) catch return error.Inval;
    return checkFd(l.open(p.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0));
}

/// Whether cell process `pid`'s user namespace is this (host) process's own. The namespace
/// symlinks read as `user:[<inode>]`; equal targets mean `pid` is not in a distinct user
/// namespace, so it is not a cell (pid reuse after the cell exited).
fn sharesHostUserNs(pid: l.pid_t) Error!bool {
    var pbuf: [64]u8 = undefined;
    var target: [64]u8 = undefined;
    var self: [64]u8 = undefined;
    const pp = std.fmt.bufPrintSentinel(&pbuf, "/proc/{d}/ns/user", .{pid}, 0) catch return error.Inval;
    const tn = l.readlink(pp.ptr, &target, target.len);
    if (l.errno(tn) != .SUCCESS) return error.NoEnt;
    const sn = l.readlink("/proc/self/ns/user", &self, self.len);
    if (l.errno(sn) != .SUCCESS) return error.NoEnt;
    return std.mem.eql(u8, target[0..tn], self[0..sn]);
}

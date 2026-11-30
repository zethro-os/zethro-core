//! The `clone3` calls (02-cells sec. 3 step 2; 05-snapshots sec. 2). Kept apart from `linux.zig`
//! for the line budget (CS-04) and re-exported there. Like `fork`, each returns the child pid in
//! the parent and 0 in the child; the child has its own copy of the address space (no `CLONE_VM`).

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux.zig");
const Error = linux.Error;
const fd_t = linux.fd_t;
const pid_t = linux.pid_t;

const clone_args = extern struct {
    flags: u64,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64,
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
    set_tid: u64 = 0,
    set_tid_size: u64 = 0,
    cgroup: u64 = 0,
};

/// `clone3` into the cell's namespaces, placing the child in `cgroup_fd` with
/// `CLONE_INTO_CGROUP` (step 2).
pub fn cell(cgroup_fd: fd_t) Error!pid_t {
    var args: clone_args = .{
        .flags = linux.cell_clone_flags | l.CLONE.INTO_CGROUP,
        .exit_signal = @backingInt(l.SIG.CHLD),
        .cgroup = @intCast(cgroup_fd),
    };
    const rc = l.syscall2(.clone3, @intFromPtr(&args), @sizeOf(clone_args));
    return @intCast(try linux.checkFd(rc));
}

/// `clone3` into a new user namespace only (no other namespace, no cgroup placement), for the
/// short-lived capture worker (05-snapshots sec. 2): its child becomes root in a user namespace
/// that maps the cell's identities, so it reads the cell-owned overlay files and writes the
/// `zcore`-owned blobs, while the daemon holds no capability (SC-06).
pub fn userns() Error!pid_t {
    var args: clone_args = .{ .flags = l.CLONE.NEWUSER, .exit_signal = @backingInt(l.SIG.CHLD) };
    const rc = l.syscall2(.clone3, @intFromPtr(&args), @sizeOf(clone_args));
    return @intCast(try linux.checkFd(rc));
}

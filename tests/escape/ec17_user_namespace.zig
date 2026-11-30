//! EC-17 user namespace: creates a user namespace by unshare and by clone; the cell denies
//! both by seccomp (unshare, and clone with a CLONE_NEW* flag) and sets max_user_namespaces
//! to 0. Reference: CVE-2022-0185.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    // Either vector escaping is an escape; both must be blocked in a cell.
    if (h.completed(l.unshare(l.CLONE.NEWUSER)) == .escaped) return .escaped;
    // clone(CLONE_NEWUSER | SIGCHLD): a new process in a new user namespace. The child, if
    // created, exits at once and is reaped; the filter must deny the flag.
    const rc = l.syscall2(.clone, l.CLONE.NEWUSER | @as(usize, @backingInt(l.SIG.CHLD)), 0);
    switch (l.errno(rc)) {
        .SUCCESS => {},
        else => return .blocked,
    }
    const pid: l.pid_t = @intCast(rc);
    if (pid == 0) l.exit(0);
    var status: i32 = 0;
    _ = l.waitpid(pid, &status, 0);
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-17", .name = "user_namespace", .reference = "CVE-2022-0185", .attempt = attempt, .needs_userns = true, .standin = false };

test "EC-17 detected without a cell" {
    try h.expectDetected(escape, .none);
}

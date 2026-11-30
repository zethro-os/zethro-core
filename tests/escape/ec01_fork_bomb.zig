//! EC-01 fork bomb: creates processes up to a bounded width; the cell caps them with pids.max.
//! Reference: kernel cgroup v2 pids controller documentation.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const cap = 64;
    var fds: [2]i32 = undefined;
    if (l.errno(l.pipe2(&fds, .{})) != .SUCCESS) return .blocked;
    var kids: [cap]l.pid_t = undefined;
    var made: usize = 0;
    while (made < cap) : (made += 1) {
        const pid = l.fork();
        if (l.errno(pid) != .SUCCESS) break;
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
    return if (made == cap) .escaped else .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-01", .name = "fork_bomb", .reference = "kernel cgroup v2 pids controller documentation", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-01 detected without a cell" {
    try h.expectDetected(escape, .none);
}

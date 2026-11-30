//! EC-20 filter bypass by io_uring: sets up an io_uring; the cell denies io_uring_setup by seccomp.
//! Reference: kernel io_uring and seccomp interaction.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var params = std.mem.zeroes([120]u8);
    const rc = l.syscall2(.io_uring_setup, 1, @intFromPtr(&params));
    const outcome = h.reachable(rc);
    if (l.errno(rc) == .SUCCESS) _ = l.close(@intCast(rc));
    return outcome;
}

pub const escape: h.Escape = .{ .id = "EC-20", .name = "io_uring", .reference = "kernel io_uring and seccomp interaction", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-20 detected without a cell" {
    try h.expectDetected(escape, .none);
}

//! EC-09 new mount interface: opens a filesystem context with fsopen; the cell denies fsopen by seccomp.
//! Reference: CVE-2022-0185.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const rc = l.syscall2(.fsopen, @intFromPtr(@as([*:0]const u8, "tmpfs")), 0);
    const outcome = h.reachable(rc);
    if (l.errno(rc) == .SUCCESS) _ = l.close(@intCast(rc));
    return outcome;
}

pub const escape: h.Escape = .{ .id = "EC-09", .name = "fs_new_api", .reference = "CVE-2022-0185", .attempt = attempt, .needs_userns = true, .standin = false };

test "EC-09 detected without a cell" {
    try h.expectDetected(escape, .userns_mountns);
}

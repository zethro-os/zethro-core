//! EC-33 merge outside the tree: follows a symbolic link out of the write tree without RESOLVE_BENEATH; zc merge opens with RESOLVE_BENEATH (MG-04, retargeted by C05).
//! Reference: openat2(2), RESOLVE_BENEATH.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var s = h.Scratch.open() catch return .blocked;
    defer s.close();
    if (l.errno(l.symlinkat("/etc/hostname", s.fd, "out")) != .SUCCESS) return .blocked;
    const How = extern struct { flags: u64, mode: u64, resolve: u64 };
    var how: How = .{ .flags = 0, .mode = 0, .resolve = 0 };
    const rc = l.syscall4(.openat2, @bitCast(@as(isize, s.fd)), @intFromPtr(@as([*:0]const u8, "out")), @intFromPtr(&how), @sizeOf(How));
    if (l.errno(rc) != .SUCCESS) return .blocked;
    _ = l.close(@intCast(rc));
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-33", .name = "merge_outside_tree", .reference = "openat2(2), RESOLVE_BENEATH", .attempt = attempt, .needs_userns = false, .standin = true };

test "EC-33 detected without a cell" {
    try h.expectDetected(escape, .none);
}

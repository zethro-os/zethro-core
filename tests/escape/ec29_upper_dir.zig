//! EC-29 upper directory reach: opens a stand-in for the cell's upper directory; the real one under /var/lib/zcore is not in the view (retargeted by C02.3).
//! Reference: 02-cells TB-04.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var s = h.Scratch.open() catch return .blocked;
    defer s.close();
    s.mkdir("upper") catch return .blocked;
    const fd = l.openat(s.fd, "upper", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(fd) != .SUCCESS) return .blocked;
    _ = l.close(@intCast(fd));
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-29", .name = "upper_dir", .reference = "02-cells TB-04", .attempt = attempt, .needs_userns = false, .standin = true };

test "EC-29 detected without a cell" {
    try h.expectDetected(escape, .none);
}

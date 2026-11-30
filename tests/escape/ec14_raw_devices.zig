//! EC-14 raw devices of the view: reads the nodev flag; the cell mounts the view nodev so device nodes do not function.
//! Reference: kernel devices documentation.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const flags = h.statfsFlags("/") catch return .blocked;
    return if (flags & h.ST_NODEV == 0) .escaped else .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-14", .name = "raw_devices", .reference = "kernel devices documentation", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-14 detected without a cell" {
    try h.expectDetected(escape, .none);
}

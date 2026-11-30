//! EC-07 file capabilities would be honoured: reads the nosuid flag of the filesystem; the cell mounts the view nosuid (stand-in path "/", retargeted by C02.4).
//! Reference: capabilities(7).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const flags = h.statfsFlags("/") catch return .blocked;
    return if (flags & h.ST_NOSUID == 0) .escaped else .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-07", .name = "file_caps", .reference = "capabilities(7)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-07 detected without a cell" {
    try h.expectDetected(escape, .none);
}

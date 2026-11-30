//! EC-28 a set-user-ID file copied up would be honoured: reads the nosuid flag of the filesystem; the cell mounts the view nosuid (stand-in path "/", retargeted by C02.4).
//! Reference: CVE-2023-0386.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const flags = h.statfsFlags("/") catch return .blocked;
    return if (flags & h.ST_NOSUID == 0) .escaped else .blocked;
}

pub const escape: h.Escape = .{ .id = "EC-28", .name = "overlay_setuid", .reference = "CVE-2023-0386", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-28 detected without a cell" {
    try h.expectDetected(escape, .none);
}

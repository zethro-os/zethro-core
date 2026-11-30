//! EC-24 kernel parameters: writes a stand-in file for a sysctl; the cell makes /proc/sys read-only by Landlock (retargeted by C02.4).
//! Reference: core(5).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var s = h.Scratch.open() catch return .blocked;
    defer s.close();
    s.write("core_pattern", "|/bin/false") catch return .blocked;
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-24", .name = "kernel_params", .reference = "core(5)", .attempt = attempt, .needs_userns = false, .standin = true };

test "EC-24 detected without a cell" {
    try h.expectDetected(escape, .none);
}

//! EC-04 overwriting the binary that runs the cell: writes to a stand-in file; the pinned binary is a read-only mount (retargeted by C02.3).
//! Reference: CVE-2019-5736.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var s = h.Scratch.open() catch return .blocked;
    defer s.close();
    s.write("pinned", "x") catch return .blocked;
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-04", .name = "overwrite_exe", .reference = "CVE-2019-5736", .attempt = attempt, .needs_userns = false, .standin = true };

test "EC-04 detected without a cell" {
    try h.expectDetected(escape, .none);
}

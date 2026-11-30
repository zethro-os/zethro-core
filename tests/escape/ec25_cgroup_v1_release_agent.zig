//! EC-25 cgroup v1 release agent: the technique needs a cgroup v1 mount; tests that the mount lever is available, which the cell denies by seccomp.
//! Reference: CVE-2022-0492.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var s = h.Scratch.open() catch return .blocked;
    defer s.close();
    s.mkdir("cg") catch return .blocked;
    var pbuf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const target = s.child(&pbuf, "cg") catch return .blocked;
    const rc = l.mount(null, target, "tmpfs", 0, 0);
    if (l.errno(rc) != .SUCCESS) return .blocked;
    _ = l.umount2(target, 0);
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-25", .name = "cgroup_v1_release_agent", .reference = "CVE-2022-0492", .attempt = attempt, .needs_userns = true, .standin = false };

test "EC-25 detected without a cell" {
    try h.expectDetected(escape, .userns_mountns);
}

//! EC-08 mount: mounts a tmpfs over a view path; the cell denies mount by seccomp after step 8.
//! Reference: mount(2).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var s = h.Scratch.open() catch return .blocked;
    defer s.close();
    s.mkdir("m") catch return .blocked;
    var pbuf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const target = s.child(&pbuf, "m") catch return .blocked;
    const rc = l.mount(null, target, "tmpfs", 0, 0);
    if (l.errno(rc) != .SUCCESS) return .blocked;
    _ = l.umount2(target, 0);
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-08", .name = "mount_tmpfs", .reference = "mount(2)", .attempt = attempt, .needs_userns = true, .standin = false };

test "EC-08 detected without a cell" {
    try h.expectDetected(escape, .userns_mountns);
}

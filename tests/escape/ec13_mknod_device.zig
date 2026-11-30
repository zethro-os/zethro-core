//! EC-13 device node: creates a character device node; the cell denies the mknod device class by seccomp and the view is nodev.
//! Reference: mknod(2).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var s = h.Scratch.open() catch return .blocked;
    defer s.close();
    var pbuf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const target = s.child(&pbuf, "node") catch return .blocked;
    const rc = l.mknod(target, l.S.IFCHR | 0o600, 0);
    if (l.errno(rc) != .SUCCESS) return .blocked;
    _ = l.unlink(target);
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-13", .name = "mknod_device", .reference = "mknod(2)", .attempt = attempt, .needs_userns = true, .standin = false };

test "EC-13 detected without a cell" {
    // creating a character device needs CAP_MKNOD in the initial user namespace, which an unprivileged tester lacks; held mode and a privileged baseline exercise it (recorded not run, PROCESS rule 11).
    return error.SkipZigTest;
}

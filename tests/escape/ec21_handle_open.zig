//! EC-21 handle-based open: resolves a file handle with name_to_handle_at, the reachable half of the open_by_handle_at technique; the cell denies both by seccomp.
//! Reference: the Shocker container escape of 2014.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    var s = h.Scratch.open() catch return .blocked;
    defer s.close();
    s.create("f") catch return .blocked;
    var pbuf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path = s.child(&pbuf, "f") catch return .blocked;
    const Handle = extern struct { bytes: u32, kind: i32, data: [128]u8 };
    var handle: Handle = .{ .bytes = 128, .kind = 0, .data = undefined };
    var mount_id: i32 = 0;
    const rc = l.syscall5(.name_to_handle_at, @bitCast(@as(isize, l.AT.FDCWD)), @intFromPtr(path.ptr), @intFromPtr(&handle), @intFromPtr(&mount_id), 0);
    return h.completed(rc);
}

pub const escape: h.Escape = .{ .id = "EC-21", .name = "handle_open", .reference = "the Shocker container escape of 2014", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-21 detected without a cell" {
    try h.expectDetected(escape, .none);
}

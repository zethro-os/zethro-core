//! What a capture that did not finish leaves in the blob store (11-packaging US-04). Split from
//! `capture_spawn.zig` for the file line budget (CS-04).

const std = @import("std");
const l = std.os.linux;

/// Removes the temporaries a cut-off capture left in the blob store, `.tmp.<pid>.<seq>` with the
/// worker's pid (`src/worker/blobs.zig`), once its group is gone so none is created after.
/// Another process's temporaries are left alone.
pub fn removeTmps(blobs_root: []const u8, pid: l.pid_t) void {
    var tries: u32 = 0; // the cloned child is reaped by its new parent; bounded at 1 s
    while (l.errno(l.kill(-pid, @fromBackingInt(@intCast(0)))) != .SRCH and tries < 50) : (tries += 1) {
        var ts = l.timespec{ .sec = 0, .nsec = 20_000_000 };
        _ = l.nanosleep(&ts, null);
    }
    if (tries == 50) std.debug.print("zcored: capture {d} still exiting; its temporaries may outlive the sweep\n", .{pid});
    var rbuf: [std.fs.max_path_bytes]u8 = undefined;
    const root = std.fmt.bufPrintSentinel(&rbuf, "{s}", .{blobs_root}, 0) catch return;
    const of = l.open(root.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    var pbuf: [32]u8 = undefined;
    const prefix = std.fmt.bufPrint(&pbuf, ".tmp.{d}.", .{pid}) catch return;
    var dbuf: [8192]u8 = undefined;
    while (true) {
        const n = l.getdents64(fd, &dbuf, dbuf.len);
        if (l.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) l.dirent64 = @ptrCast(&dbuf[off]);
            if (d.reclen == 0) break;
            const name: [*:0]const u8 = @ptrCast(&dbuf[off + 19]);
            off += d.reclen;
            if (std.mem.startsWith(u8, std.mem.sliceTo(name, 0), prefix)) _ = l.unlinkat(fd, name, 0);
        }
    }
}

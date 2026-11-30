//! The file calls a ledger stream makes (`stream.zig`): whole reads and writes that go on
//! through the daemon's interval timer, the syncs that make a write and a new name durable
//! (LE-05, LS-04), and the segments a stream's directory holds (LE-07).

const std = @import("std");
const l = std.os.linux;

pub fn lseekEnd(fd: l.fd_t) usize {
    const rc = l.lseek(fd, 0, l.SEEK.END);
    if (l.errno(rc) != .SUCCESS) return 0;
    return @intCast(rc);
}

pub fn readAllAt(fd: l.fd_t, buf: []u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const n = l.pread(fd, buf[off..].ptr, buf.len - off, @intCast(off));
        const e = l.errno(n);
        if (e == .INTR) continue; // the daemon's 1 s interval timer (SIGALRM); retry
        if (e != .SUCCESS or n == 0) return false;
        off += n;
    }
    return true;
}

pub fn writeAllAt(fd: l.fd_t, bytes: []const u8, at: u64) bool {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = l.pwrite(fd, bytes[off..].ptr, bytes.len - off, @intCast(at + off));
        const e = l.errno(n);
        if (e == .INTR) continue; // the daemon's 1 s interval timer (SIGALRM); retry
        if (e != .SUCCESS or n == 0) return false;
        off += n;
    }
    return true;
}

/// `fdatasync` that retries on `EINTR` (the daemon's 1 s interval timer): the entry, seal or
/// name is not durable until the sync succeeds, so a signal must not be mistaken for a failure.
pub fn syncAll(fd: l.fd_t) bool {
    while (true) {
        const e = l.errno(l.fdatasync(fd));
        if (e == .SUCCESS) return true;
        if (e != .INTR) return false;
    }
}

/// Creates `path` and every missing parent, each 0700 (LC-04), and syncs the parent of each
/// directory it made (LS-04). The last two parts' parents are synced whether made here or not:
/// a crash between making one and syncing it would else leave it unsynced for good.
pub fn mkdirAll(path: [:0]const u8) !void {
    var i: usize = 1; // skip the leading '/'
    while (i <= path.len) : (i += 1) {
        if (i < path.len and path[i] != '/') continue;
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const part = std.fmt.bufPrintSentinel(&buf, "{s}", .{path[0..i]}, 0) catch return error.Io;
        const e = l.errno(l.mkdir(part.ptr, 0o700));
        if (e != .SUCCESS and e != .EXIST) return error.Io;
        const near = i == path.len or std.mem.indexOfScalarPos(u8, path, i + 1, '/') == null;
        if (e == .EXIST and !near) continue;
        try syncDir(std.fs.path.dirname(path[0..i]) orelse "/");
    }
}

pub fn syncDir(path: []const u8) !void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&buf, "{s}", .{path}, 0) catch return error.Io;
    const of = l.open(z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return error.Io;
    defer _ = l.close(@intCast(of));
    if (!syncAll(@intCast(of))) return error.Io;
}

/// The highest `n` of the names `<n>.seg` in directory `dir_fd`, read from its start; null when
/// it holds none. Only a number as the stream writes it counts.
pub fn highest(dir_fd: l.fd_t) !?u32 {
    var top: ?u32 = null;
    var dbuf: [4096]u8 = undefined;
    while (true) {
        const n = l.getdents64(dir_fd, &dbuf, dbuf.len);
        if (l.errno(n) != .SUCCESS) return error.Io;
        if (n == 0) return top;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) l.dirent64 = @ptrCast(&dbuf[off]);
            if (d.reclen == 0) return error.Io;
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&dbuf[off + 19])), 0);
            off += d.reclen;
            const number = segmentNumber(name) orelse continue;
            if (top == null or number > top.?) top = number;
        }
    }
}

fn segmentNumber(name: []const u8) ?u32 {
    if (!std.mem.endsWith(u8, name, ".seg")) return null;
    const digits = name[0 .. name.len - ".seg".len];
    const n = std.fmt.parseInt(u32, digits, 10) catch return null;
    var buf: [12]u8 = undefined;
    const written = std.fmt.bufPrint(&buf, "{d}", .{n}) catch return null;
    return if (std.mem.eql(u8, digits, written)) n else null;
}

test "a segment's name is its number as the stream writes it (LC-01)" {
    try std.testing.expectEqual(@as(?u32, 0), segmentNumber("0.seg"));
    try std.testing.expectEqual(@as(?u32, 12), segmentNumber("12.seg"));
    for ([_][]const u8{ "01.seg", "+1.seg", "1_0.seg", "0.seal.tmp", ".seg", "a.seg" }) |bad|
        try std.testing.expectEqual(@as(?u32, null), segmentNumber(bad));
}

//! The cell's writable layer (02-cells FV-09): a tmpfs of the specification's size on the cell's
//! directory, in the daemon's mount namespace, mounted before the build or a restore writes
//! there. Its pages count against the cgroup that writes them. `zcore-worker release
//! <cell_dir>` unmounts it once the cell's end capture has succeeded.

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux");

const tmpfs_magic: u64 = 0x01021994;

/// One inode per 4 KiB, within these bounds, so that empty files are bounded too.
const min_inodes: u64 = 1024;
const max_inodes: u64 = 1 << 18;

pub fn inodes(bytes: u64) u64 {
    return std.math.clamp(bytes / 4096, min_inodes, max_inodes);
}

/// Mounts the layer of `bytes` on `cell_dir`, its root owned by `owner` (the identifier cell 0
/// maps to), making the directory and its parents first. A layer already there is kept, with
/// what it holds: a restore filled it, or a rollback left it.
pub fn ensure(cell_dir: [:0]const u8, bytes: u64, owner: u32) linux.Error!void {
    var i: usize = 1;
    while (i <= cell_dir.len) : (i += 1) {
        if (i < cell_dir.len and cell_dir[i] != '/') continue;
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const part = std.fmt.bufPrintSentinel(&buf, "{s}", .{cell_dir[0..i]}, 0) catch return error.Inval;
        try linux.mkdir(part.ptr, 0o700);
    }
    if (mounted(cell_dir)) return;
    var dbuf: [128]u8 = undefined;
    const data = std.fmt.bufPrintSentinel(&dbuf, "size={d},nr_inodes={d},mode=0700,uid={d},gid={d}", .{ bytes, inodes(bytes), owner, owner }, 0) catch return error.Inval;
    try linux.raiseEffective(linux.cap_sys_admin);
    defer linux.lowerEffective(linux.cap_sys_admin) catch {};
    try linux.mountFs("tmpfs", cell_dir.ptr, "tmpfs", linux.MS.NOSUID | linux.MS.NODEV, @intFromPtr(data.ptr));
}

/// Unmounts the layer on `cell_dir`; nothing when none is there. Only a tmpfs mounted on the
/// directory itself is unmounted.
pub fn release(cell_dir: [:0]const u8) linux.Error!void {
    if (!mounted(cell_dir)) return;
    try linux.raiseEffective(linux.cap_sys_admin);
    defer linux.lowerEffective(linux.cap_sys_admin) catch {};
    try linux.detachMount(cell_dir.ptr);
}

/// Whether a tmpfs is mounted on `dir`: it is one, on another device than the directory above.
fn mounted(dir: [:0]const u8) bool {
    var fs: [15]u64 = undefined;
    if (l.errno(l.syscall2(.statfs, @intFromPtr(dir.ptr), @intFromPtr(&fs))) != .SUCCESS) return false;
    if (fs[0] != tmpfs_magic) return false;
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const above = std.fmt.bufPrintSentinel(&pbuf, "{s}/..", .{dir}, 0) catch return false;
    const here = device(dir) orelse return false;
    const there = device(above) orelse return false;
    return here != there;
}

fn device(path: [:0]const u8) ?u64 {
    var st: l.Statx = undefined;
    const rc = l.statx(l.AT.FDCWD, path.ptr, l.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &st);
    if (l.errno(rc) != .SUCCESS) return null;
    return (@as(u64, st.dev_major) << 32) | st.dev_minor;
}

/// `cell_dir` as the daemon names it: absolute, without `..`, ending in `cells/<id>`.
pub fn isCellDir(path: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    var parts = std.mem.splitScalar(u8, path[1..], '/');
    var last: []const u8 = "";
    var above: []const u8 = "";
    while (parts.next()) |p| {
        if (p.len == 0 or std.mem.eql(u8, p, ".") or std.mem.eql(u8, p, "..")) return false;
        above = last;
        last = p;
    }
    if (!std.mem.eql(u8, above, "cells")) return false;
    return (std.fmt.parseInt(u64, last, 10) catch 0) != 0;
}

test "a layer has an inode per 4 KiB within its bounds (FV-09)" {
    try std.testing.expectEqual(@as(u64, 1024), inodes(1 << 20));
    try std.testing.expectEqual(@as(u64, 65536), inodes(256 << 20));
    try std.testing.expectEqual(@as(u64, 1 << 18), inodes(1 << 40));
}

test "only a cell's directory is released (FV-09)" {
    try std.testing.expect(isCellDir("/var/lib/zcore/cells/7"));
    for ([_][]const u8{ "", "cells/7", "/var/lib/zcore", "/var/lib/zcore/cells", "/var/lib/zcore/cells/0", "/var/lib/zcore/cells/x", "/var/lib/zcore/cells/../7", "/var/lib/zcore/cells/7/", "/proc/1" }) |bad|
        try std.testing.expect(!isCellDir(bad));
}

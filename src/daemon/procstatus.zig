//! A process's pids as the cell numbers them, from `/proc/<host pid>/status`, the kernel's file,
//! read bounded. 0 when they cannot be read.

const std = @import("std");
const l = std.os.linux;

/// The caller's pid in its own (the cell's) pid namespace: the last field of the `NSpid` line.
pub fn cellPid(host_pid: u32) u32 {
    var buf: [4096]u8 = undefined;
    return nsPid(status(host_pid, &buf));
}

/// The parent's pid in the cell; 0 for the cell's process 1, whose parent is outside it.
pub fn cellParent(host_pid: u32, cell_pid: u32) u32 {
    if (cell_pid == 1) return 0;
    var buf: [4096]u8 = undefined;
    const parent = field(status(host_pid, &buf), "\nPPid:") orelse return 0;
    return cellPid(std.fmt.parseInt(u32, parent, 10) catch return 0);
}

fn status(host_pid: u32, buf: []u8) []const u8 {
    var pb: [32]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "/proc/{d}/status", .{host_pid}, 0) catch return "";
    const fd = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (l.errno(fd) != .SUCCESS) return "";
    defer _ = l.close(@intCast(fd));
    const n = l.read(@intCast(fd), buf.ptr, buf.len);
    return if (l.errno(n) == .SUCCESS) buf[0..n] else "";
}

/// The last word of the line beginning `key`.
fn field(text: []const u8, key: []const u8) ?[]const u8 {
    const at = std.mem.indexOf(u8, text, key) orelse return null;
    const rest = text[at + key.len ..];
    const line = rest[0 .. std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len];
    var it = std.mem.tokenizeAny(u8, line, " \t");
    var last: ?[]const u8 = null;
    while (it.next()) |tok| last = tok;
    return last;
}

/// The last number of the `NSpid:` line of a status text, 0 if absent or malformed.
fn nsPid(text: []const u8) u32 {
    return std.fmt.parseInt(u32, field(text, "\nNSpid:") orelse return 0, 10) catch 0;
}

const t = std.testing;

test "the pid in the cell is the last NSpid field" {
    try t.expectEqual(@as(u32, 7), nsPid("Name:\tpython3\nNSpid:\t40211\t7\nNSpgid:\t1\n"));
    try t.expectEqual(@as(u32, 40211), nsPid("Name:\tx\nNSpid:\t40211\n"));
    try t.expectEqual(@as(u32, 0), nsPid("Name:\tx\n"));
    try t.expectEqual(@as(u32, 0), nsPid("Name:\tx\nNSpid:\t-1\n"));
}

test "the parent is read from PPid, and process 1 has none in the cell" {
    try t.expectEqualStrings("321", field("Name:\tx\nPPid:\t321\nTracerPid:\t0\n", "\nPPid:").?);
    try t.expectEqual(@as(u32, 0), cellParent(1, 1));
}

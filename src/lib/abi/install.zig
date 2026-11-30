//! What the package installed, as its root-owned environment file says it (01-overview OV-14,
//! 11-packaging sec. 2): the daemon's user and the base of its subordinate range, which the
//! worker and the gateway take from there and never from a caller. Pure; each reads the file.

const std = @import("std");

pub const env_path = "/etc/zcore/zcored.env";
/// The only place the worker writes state (OV-14).
pub const state_root = "/var/lib/zcore";

pub const Install = struct { zcore_uid: u32, subid_base: u32 };

/// Both identities from the file's `NAME=number` lines, or null: a line of another shape, or
/// either missing. Other names are passed over.
pub fn parse(text: []const u8) ?Install {
    var uid: ?u32 = null;
    var base: ?u32 = null;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return null;
        const value = std.fmt.parseInt(u32, line[eq + 1 ..], 10) catch return null;
        if (std.mem.eql(u8, line[0..eq], "ZCORE_HOST_ID")) uid = value;
        if (std.mem.eql(u8, line[0..eq], "ZCORE_SUBID_BASE")) base = value;
    }
    return .{ .zcore_uid = uid orelse return null, .subid_base = base orelse return null };
}

/// Whether a helper started by real user `uid` was started by the daemon's.
pub fn callerOk(inst: Install, uid: u32) bool {
    return uid == inst.zcore_uid;
}

/// Whether `path` is the state root or lies beneath it on a component boundary, with no empty,
/// `.` or `..` component to lead out of it again.
pub fn underState(path: []const u8) bool {
    if (!std.mem.startsWith(u8, path, state_root)) return false;
    if (path.len == state_root.len) return true;
    if (path[state_root.len] != '/') return false;
    var parts = std.mem.splitScalar(u8, path[state_root.len + 1 ..], '/');
    while (parts.next()) |p|
        if (p.len == 0 or std.mem.eql(u8, p, ".") or std.mem.eql(u8, p, "..")) return false;
    return true;
}

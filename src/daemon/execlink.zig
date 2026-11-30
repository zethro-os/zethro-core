//! A profile's `exec` path with a symbolic link in it (03-capabilities EX-10): the daemon refuses
//! it, since the probe names a program by its target (04-ledger LX-10), and says where it leads.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");

/// Whether `z` has a symbolic link in it: opened with no link followed, it fails with `ELOOP`.
pub fn linked(z: [:0]const u8) bool {
    const rc = linux.openPlain(z, .{ .PATH = true, .CLOEXEC = true }); // no read needed
    if (l.errno(rc) == .SUCCESS) _ = l.close(@intCast(rc));
    return l.errno(rc) == .LOOP;
}

/// Why a profile cannot be built when an `exec` path has a link in it: the first such path and
/// the path it resolves to (EX-10). Null when the source names none or cannot be read again.
pub fn linkReason(arena: std.mem.Allocator, source: []const u8) ?[]const u8 {
    if (source.len == 0) return null;
    const z0 = arena.dupeSentinel(u8, source, 0) catch return null;
    const p = abi.parseProfile(arena, arena, z0) catch return null;
    for (p.exec) |e| {
        const z = arena.dupeSentinel(u8, e.path, 0) catch return null;
        if (!linked(z)) continue;
        const fd = l.open(z, .{ .PATH = true, .CLOEXEC = true }, 0);
        if (l.errno(fd) != .SUCCESS) return null;
        defer _ = l.close(@intCast(fd));
        var nb: [32]u8 = undefined;
        var to: [4096]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&nb, "/proc/self/fd/{d}", .{fd}, 0) catch return null;
        const n = l.readlink(name, &to, to.len);
        if (l.errno(n) != .SUCCESS) return null;
        const fmt = "exec {s} is a symbolic link to {s}";
        return std.fmt.allocPrint(arena, fmt, .{ e.path, to[0..n] }) catch null;
    }
    return null;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "a linked exec path is refused with the path it resolves to (EX-10)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const hex: [64]u8 = @splat('0');
    const src = ".{ .version=1, .name=\"l\", .command=.{\"/usr/bin/true\"}, .exec=.{" ++
        ".{.path=\"/usr\",.sha256=\"" ++ hex ++ "\",.args=.any}," ++
        ".{.path=\"/proc/self/exe\",.sha256=\"" ++ hex ++ "\",.args=.any}} }";
    const why = linkReason(arena.allocator(), src) orelse return error.TestExpectedReason;
    try t.expect(std.mem.startsWith(u8, why, "exec /proc/self/exe is a symbolic link to /"));
    try t.expect(linkReason(arena.allocator(), "") == null);
}

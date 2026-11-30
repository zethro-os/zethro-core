//! The subordinate-identifier range the package reserves for `zcore` (11-packaging MS-01,
//! 02-cells CB-06): 65,536 identifiers starting at the first multiple of 65,536 at or above
//! 2,147,483,648 that overlaps no entry of `/etc/subuid` or `/etc/subgid`, none at or above
//! 4,294,901,760. `zcored --subid-range` prints it as `<first>-<last>` for the post-install
//! script's `usermod --add-subuids`/`--add-subgids`; it prints nothing and fails when there is
//! none, so the install stops (fails closed).

const std = @import("std");
const l = std.os.linux;

pub const size: u64 = 65536;
pub const floor: u64 = 2_147_483_648;
pub const ceiling: u64 = 4_294_901_760;

/// One `name:first:count` line's range, or null for a line that is not one.
fn entry(line: []const u8) ?[2]u64 {
    var it = std.mem.splitScalar(u8, std.mem.trim(u8, line, " \t\r"), ':');
    const name = it.next() orelse return null;
    if (name.len == 0 or name[0] == '#') return null;
    const first = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
    const count = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
    if (it.next() != null or count == 0) return null;
    return .{ first, first +| count };
}

/// Whether `[base, base + size)` overlaps an entry of `text`.
fn overlaps(text: []const u8, base: u64) bool {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const r = entry(line) orelse continue;
        if (r[0] < base + size and r[1] > base) return true;
    }
    return false;
}

/// The first identifier of the range (MS-01), or null when none is left below the ceiling.
pub fn pick(subuid: []const u8, subgid: []const u8) ?u64 {
    var base = floor;
    while (base < ceiling) : (base += size) {
        if (!overlaps(subuid, base) and !overlaps(subgid, base)) return base;
    }
    return null;
}

/// `zcored --subid-range`: reads both files (an absent one is empty) and prints the range, or
/// exits 1 with nothing on standard output.
pub fn run() void {
    var ub: [64 * 1024]u8 = undefined;
    var gb: [64 * 1024]u8 = undefined;
    const u = readAll("/etc/subuid", &ub) orelse l.exit(1);
    const g = readAll("/etc/subgid", &gb) orelse l.exit(1);
    const base = pick(u, g) orelse l.exit(1);
    var ob: [32]u8 = undefined;
    const out = std.fmt.bufPrint(&ob, "{d}-{d}\n", .{ base, base + size - 1 }) catch l.exit(1);
    _ = l.write(1, out.ptr, out.len);
    l.exit(0);
}

/// The whole file, empty when it does not exist, null when it cannot be read or does not fit.
fn readAll(path: [*:0]const u8, buf: []u8) ?[]const u8 {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (l.errno(fd) == .NOENT) return buf[0..0];
    if (l.errno(fd) != .SUCCESS) return null;
    defer _ = l.close(@intCast(fd));
    var n: usize = 0;
    while (n < buf.len) {
        const r = l.read(@intCast(fd), buf[n..].ptr, buf.len - n);
        if (l.errno(r) != .SUCCESS) return null;
        if (r == 0) return buf[0..n];
        n += r;
    }
    return null;
}

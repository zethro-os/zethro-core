//! Stages the package tree for `dpkg-deb` (11-packaging sec. 2, RE-02): `debstage <out> (<mode>
//! <path> <source>)...` copies each source to `<out>/<path>` with the octal mode given, making
//! every directory on the way 0755, in byte order of the paths, so the tree carries the modes
//! of the chapter's table whatever the build host's umask or the sources' own modes. A path is
//! relative, with no `.` or `..` component; anything else is refused. Host tool, never shipped.

const std = @import("std");
const l = std.os.linux;

const Entry = struct { mode: u32, path: []const u8, src: [:0]const u8 };

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2 or (args.len - 2) % 3 != 0) return fail("usage: debstage <out> (<mode> <path> <source>)...", "");
    const out = args[1];
    const entries = try arena.alloc(Entry, (args.len - 2) / 3);
    for (entries, 0..) |*e, i| {
        const a = args[2 + 3 * i ..][0..3];
        e.* = .{ .mode = std.fmt.parseInt(u32, a[0], 8) catch return fail("bad mode", a[0]), .path = a[1], .src = a[2] };
        if (e.mode > 0o7777 or !safePath(e.path)) return fail("bad entry", e.path);
    }
    std.mem.sort(Entry, entries, {}, lessThan);
    for (entries[1..], 0..) |e, i| if (std.mem.eql(u8, e.path, entries[i].path)) return fail("a path twice", e.path);
    try mkdirMode(try z(arena, out), 0o755);
    for (entries) |e| {
        const dst = try std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ out, e.path }, 0);
        try parents(arena, out, e.path);
        try copy(arena, e.src, dst, e.mode);
    }
}

fn lessThan(_: void, a: Entry, b: Entry) bool {
    return std.mem.lessThan(u8, a.path, b.path);
}

/// A relative path of plain components: no leading `/`, no empty, `.` or `..` component.
fn safePath(p: []const u8) bool {
    if (p.len == 0 or p[0] == '/') return false;
    var it = std.mem.splitScalar(u8, p, '/');
    while (it.next()) |c| {
        if (c.len == 0 or std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return false;
    }
    return true;
}

/// Makes every directory above `path` under `out`, each 0755.
fn parents(arena: std.mem.Allocator, out: []const u8, path: []const u8) !void {
    var i: usize = 0;
    while (std.mem.indexOfScalarPos(u8, path, i, '/')) |slash| : (i = slash + 1) {
        try mkdirMode(try std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ out, path[0..slash] }, 0), 0o755);
    }
}

fn mkdirMode(dir: [:0]const u8, mode: u32) !void {
    const rc = l.mkdir(dir, mode);
    if (l.errno(rc) != .SUCCESS and l.errno(rc) != .EXIST) return fail("cannot make", dir);
    if (l.errno(l.chmod(dir, mode)) != .SUCCESS) return fail("cannot set the mode of", dir);
}

/// Copies `src` to `dst` and sets `mode` on it, whatever the umask. A file a cut-off earlier run
/// left in the same output directory is overwritten (never followed, if a link).
fn copy(arena: std.mem.Allocator, src: [:0]const u8, dst: [:0]const u8, mode: u32) !void {
    const in = l.open(src, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (l.errno(in) != .SUCCESS) return fail("cannot read", src);
    defer _ = l.close(@intCast(in));
    const o = l.open(dst, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
    if (l.errno(o) != .SUCCESS) return fail("cannot create", dst);
    defer _ = l.close(@intCast(o));
    const buf = try arena.alloc(u8, 1 << 20);
    while (true) {
        const r = l.read(@intCast(in), buf.ptr, buf.len);
        if (l.errno(r) != .SUCCESS) return fail("cannot read", src);
        if (r == 0) break;
        var off: usize = 0;
        while (off < r) {
            const w = l.write(@intCast(o), buf[off..r].ptr, r - off);
            if (l.errno(w) != .SUCCESS or w == 0) return fail("cannot write", dst);
            off += w;
        }
    }
    if (l.errno(l.fchmod(@intCast(o), mode)) != .SUCCESS) return fail("cannot set the mode of", dst);
}

fn z(arena: std.mem.Allocator, s: []const u8) ![:0]const u8 {
    return std.fmt.allocPrintSentinel(arena, "{s}", .{s}, 0);
}

fn fail(what: []const u8, arg: []const u8) error{Stage} {
    std.debug.print("debstage: {s} {s}\n", .{ what, arg });
    return error.Stage;
}

test "a staged path is relative with plain components" {
    try std.testing.expect(safePath("usr/sbin/zcored"));
    try std.testing.expect(safePath("DEBIAN/postinst"));
    try std.testing.expect(!safePath("/usr/sbin/zcored"));
    try std.testing.expect(!safePath("usr/../etc/passwd"));
    try std.testing.expect(!safePath("usr//x"));
    try std.testing.expect(!safePath("./x"));
    try std.testing.expect(!safePath(""));
}

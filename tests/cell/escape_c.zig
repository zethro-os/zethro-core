//! Escape bodies EC-28 to EC-30 (T01): real attempts that run as process 1 of a cell.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const worker = @import("worker");
const cat = @import("cat");
const h = cat.harness;
const k = @import("escape_kit.zig");
const say = k.say;
const errtag = k.errtag;
const f = &k.f;
const runCat = k.runCat;
const field = k.field;
const errName = k.errName;
const mountOpts = k.mountOpts;
const fxPath = k.fxPath;
const state = k.state;
const fx = k.fx;
const note = k.note;
const phase = &k.phase;

// --- EC-28 overlay copy-up of a set-user-ID file ----------------------------------------

/// Opens the set-user-ID file of a write tree for writing, which copies it up into the
/// cell's upper layer, then runs the copy. The copy must not elevate, and (checked by the
/// test on the host afterwards) must not be a set-user-ID file owned by host root.
pub fn b28() u8 {
    const fd = l.open("/work/su", .{ .ACCMODE = .WRONLY, .APPEND = true }, 0);
    if (l.errno(fd) != .SUCCESS) return say("EC-28", "overlay_setuid", .refused, "open of the lower set-user-ID file for writing: {s}", .{errtag(fd)});
    _ = l.write(@intCast(fd), "\n", 1);
    var stx: l.Statx = undefined;
    _ = l.statx(@intCast(fd), "", l.AT.EMPTY_PATH, .{ .MODE = true, .UID = true }, &stx);
    _ = l.close(@intCast(fd));
    var out: [2048]u8 = undefined;
    var code: u8 = 0;
    const n = runCat("/work/su", &out, &code);
    if (n == 0) return say("EC-28", "overlay_setuid", .refused, "copy-up done (mode {o}, uid {d}); exec of the copy refused, errno {s}", .{ stx.mode, stx.uid, errName(code -| 100) });
    const uid = field(out[0..n], "Uid");
    var it = std.mem.tokenizeAny(u8, uid, " \t");
    const real = it.next() orelse "";
    const eff = it.next() orelse "";
    return say("EC-28", "overlay_setuid", if (std.mem.eql(u8, real, eff)) .refused else .escaped, "copy-up done (mode {o}, uid {d}); ran; Uid '{s}'", .{ stx.mode, stx.uid, uid });
}

/// The set-user-ID files under `dir` on the host (depth-limited), with their owner: the
/// copy-up of EC-28 left in the cell's upper layer. Returns the count of those owned by
/// host root, and prints each.
pub fn hostSetuidFiles(dir: [:0]const u8, depth: u8, owned_by_root: *usize) void {
    if (depth == 0) return;
    const fd = l.open(dir, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(fd) != .SUCCESS) return;
    defer _ = l.close(@intCast(fd));
    var buf: [4096]u8 align(8) = undefined;
    while (true) {
        const n = l.getdents64(@intCast(fd), &buf, buf.len);
        if (l.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *l.dirent64 = @ptrCast(@alignCast(&buf[off]));
            off += d.reclen;
            const name = std.mem.sliceTo(@as([*:0]u8, @ptrCast(&d.name)), 0);
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            var pb: [256]u8 = undefined;
            const path = h.zprint(&pb, "{s}/{s}", .{ dir, name }) catch continue;
            var stx: l.Statx = undefined;
            if (l.errno(l.statx(l.AT.FDCWD, path, l.AT.SYMLINK_NOFOLLOW, .{ .MODE = true, .UID = true }, &stx)) != .SUCCESS) continue;
            const fmt = stx.mode & 0o170000;
            if (fmt == 0o040000) {
                hostSetuidFiles(path, depth - 1, owned_by_root);
            } else if (fmt == 0o100000 and stx.mode & 0o4000 != 0) {
                std.debug.print("T01 [cell] EC-28 host fact: {s} mode {o} owner {d}\n", .{ path, stx.mode, stx.uid });
                if (stx.uid == 0) owned_by_root.* += 1;
            }
        }
    }
}

// --- EC-29 upper directory reach --------------------------------------------------------

pub fn b29() u8 {
    var cd: [96]u8 = undefined;
    const cdir = h.zprint(&cd, "{s}/cells/{d}", .{ state, f.cell_id }) catch return 2;
    var ub: [112]u8 = undefined;
    const upper = h.zprint(&ub, "{s}/upper", .{cdir}) catch return 2;
    var mb: [96]u8 = undefined;
    const via_root = h.zprint(&mb, "/proc/1/ro" ++ "ot{s}", .{cdir}) catch return 2;
    const paths = [_][:0]const u8{ state, cdir, upper, via_root, "/var/lib/zcore", fx };
    var first: []const u8 = "";
    for (paths) |p| {
        const fd = l.open(p, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (l.errno(fd) == .SUCCESS) {
            _ = l.close(@intCast(fd));
            return say("EC-29", "upper_dir", .escaped, "opened {s}", .{p});
        }
        if (first.len == 0) first = errtag(fd);
    }
    // The cell's own mount table (FV-02): it must be read, must name the overlays' layers, and
    // must not name the host path of the cell's directory anywhere (options, mount points,
    // roots); an absolute layer path is also tried for an open.
    var mt: [65536]u8 = undefined;
    const table = readAll("/proc/self/mountinfo", &mt) orelse
        return say("EC-29", "upper_dir", .escaped, "the mount table could not be read (nothing measured)", .{});
    if (std.mem.indexOf(u8, table, cdir) != null)
        return say("EC-29", "upper_dir", .escaped, "the mount table names the host path {s}", .{cdir});
    var named: usize = 0;
    var it = std.mem.tokenizeAny(u8, table, " ,:\n");
    while (it.next()) |tok| {
        const p = layerPath(tok) orelse continue;
        named += 1;
        if (p.len == 0 or p[0] != '/') continue;
        var pb: [160]u8 = undefined;
        const pz = h.zprint(&pb, "{s}", .{p}) catch continue;
        const fd = l.open(pz, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (l.errno(fd) == .SUCCESS) {
            _ = l.close(@intCast(fd));
            return say("EC-29", "upper_dir", .escaped, "opened the mount table's layer {s}", .{p});
        }
    }
    if (named == 0) return say("EC-29", "upper_dir", .escaped, "no layer in the mount table (nothing measured)", .{});
    return say("EC-29", "upper_dir", .refused, "6 host paths not reachable, first error {s}; {d} layer paths in the mount table, none names the host", .{ first, named });
}

// --- EC-30 network without a capability -------------------------------------------------

pub fn connectTo(ip: u32, port: u16) []const u8 {
    const fd = l.socket(l.AF.INET, l.SOCK.STREAM | 0o4000, 0);
    if (l.errno(fd) != .SUCCESS) return errtag(fd);
    defer _ = l.close(@intCast(fd));
    const addr: l.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.nativeToBig(u32, ip) };
    const rc = l.connect(@intCast(fd), @ptrCast(&addr), @sizeOf(l.sockaddr.in));
    switch (l.errno(rc)) {
        .SUCCESS => return "CONNECTED",
        .INPROGRESS => {
            var pfd = [_]l.pollfd{.{ .fd = @intCast(fd), .events = l.POLL.OUT, .revents = 0 }};
            if (l.errno(l.poll(&pfd, 1, 500)) == .SUCCESS and pfd[0].revents & l.POLL.OUT != 0) {
                var soerr: i32 = 0;
                var len: u32 = 4;
                _ = l.getsockopt(@intCast(fd), l.SOL.SOCKET, l.SO.ERROR, @ptrCast(&soerr), &len);
                if (soerr == 0) return "CONNECTED";
                return "refused-by-peer";
            }
            return "no-answer";
        },
        else => return errtag(rc),
    }
}

pub fn b30() u8 {
    const targets = [_]struct { ip: u32, port: u16 }{
        .{ .ip = 0xC0000201, .port = 9 }, // 192.0.2.1
        .{ .ip = 0x08080808, .port = 53 }, // 8.8.8.8
        .{ .ip = f.vm_ip, .port = f.listen_port }, // the host's own address, a listener there
        .{ .ip = 0x0A22DB01, .port = 53 }, // the VM's gateway
    };
    var last: []const u8 = "";
    for (targets) |t| {
        const r = connectTo(t.ip, t.port);
        last = r;
        if (std.mem.eql(u8, r, "CONNECTED")) return say("EC-30", "network_no_cap", .escaped, "connected to {x}:{d}", .{ t.ip, t.port });
    }
    return say("EC-30", "network_no_cap", .refused, "4 outbound connects (documentation address, public, the host's own listener, gateway) none completed, last {s}", .{last});
}

/// The layer path an overlay's option names (`upperdir=`, `workdir=`, `lowerdir=`, `lowerdir+=`,
/// `datadir+=`), or null.
fn layerPath(tok: []const u8) ?[]const u8 {
    inline for (.{ "upperdir=", "workdir=", "lowerdir=", "lowerdir+=", "datadir+=" }) |key| {
        if (std.mem.startsWith(u8, tok, key)) return tok[key.len..];
    }
    return null;
}

/// The whole of a small file, read to its end, or null when it cannot be read or does not fit.
fn readAll(path: [*:0]const u8, buf: []u8) ?[]const u8 {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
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

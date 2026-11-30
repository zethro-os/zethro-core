//! The capture worker (05-snapshots sec. 2): a short-lived mode of `zcore-worker` that reads a
//! cell's overlay upper directories and records their file state as a manifest and content blobs
//! (04-ledger sec. 5). The daemon cannot do this itself: it holds no Linux capability (SC-06),
//! and the upper files are owned by the cell's subordinate identifier, which the daemon cannot
//! read. So the worker clones a child into a user namespace that maps the cell's identities,
//! exactly as the cell build does (02-cells sec. 3, step 3): the parent, holding the worker's
//! file capabilities, writes the maps; the child, now root in that namespace, reads the
//! cell-owned files and writes the `zcore`-owned blobs. The parent drops every capability before
//! the child runs (CB-01). The same namespace machinery (`inNamespace`) serves the restore worker
//! (05-snapshots sec. 5), which materializes a snapshot back into the cell's upper directories.
//!
//! The child prints one result line to standard output -- the manifest hash in hex and the
//! directory, file and byte counts -- which the daemon reads and ledgers as a `file.capture`
//! entry. Invocation:
//!   zcore-worker capture <subid_base> <zcore_host_id> <id> <blobs_root> <cell_dir> <back_end> <n>:<tree>...

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const capture = @import("capture.zig");

pub const Error = error{ Usage, BadArg, Clone, Pipe, Map, Capture } || linux.Error;

const sync_go: u8 = 'x';
const child_failed: u8 = 60;

/// Runs the capture mode from the worker's arguments (`args[1]` is "capture").
pub fn run(arena: std.mem.Allocator, args: []const [:0]const u8) Error!void {
    if (args.len < 8) return error.Usage;
    const subid_base = parseU32(args[2]) orelse return error.BadArg;
    const zcore_host_id = parseU32(args[3]) orelse return error.BadArg;
    const id = parseU64(args[4]) orelse return error.BadArg;
    const back_end = abi.BackEnd.fromName(args[7]) orelse return error.BadArg;
    const ctx = CaptureCtx{
        .arena = arena,
        .blobs_root = args[5],
        .cell_dir = args[6],
        .back_end = back_end,
        .dirs = try parseDirs(arena, args[8..]),
    };
    try inNamespace(subid_base, zcore_host_id, id, &ctx, captureChild);
}

const CaptureCtx = struct {
    arena: std.mem.Allocator,
    blobs_root: []const u8,
    cell_dir: []const u8,
    back_end: abi.BackEnd,
    dirs: []const capture.Dir,
};

fn captureChild(ctx: *const CaptureCtx) noreturn {
    var store = capture.Store.initBackEnd(ctx.blobs_root, ctx.back_end);
    store.tag = @intCast(l.getppid()); // the worker, the group the daemon cuts off (US-04)
    const res = capture.run(ctx.arena, &store, ctx.cell_dir, ctx.dirs) catch l.exit(child_failed);
    printResult(&res.manifest_hash, res.dirs, res.files, res.bytes) catch l.exit(child_failed);
    l.exit(0);
}

/// Clones a child into a user namespace mapping the cell's identities (step 3), waits for the
/// parent's maps, and runs `childFn(ctx)` there -- the capture walk or the restore. The parent
/// writes the maps, drops every host capability (CB-01), signals the child to proceed, and waits
/// for it. `childFn` never returns (it exits the child). `ctx` is shared by the clone and read by
/// the child before it diverges.
pub fn inNamespace(subid_base: u32, zcore_host_id: u32, id: u64, ctx: anytype, comptime childFn: fn (@TypeOf(ctx)) noreturn) Error!void {
    const cell_host = abi.cellHostId(subid_base, id);
    var sync: [2]i32 = undefined;
    if (l.errno(l.pipe2(&sync, .{})) != .SUCCESS) return error.Pipe;
    try linux.raiseEffective(linux.cap_sys_admin); // creating a user namespace (Debian default)
    try linux.setDumpable(); // so the parent may write the child's /proc map files
    const pid = linux.clone3Userns() catch {
        _ = l.close(sync[0]);
        _ = l.close(sync[1]);
        return error.Clone;
    };
    if (pid == 0) {
        _ = l.close(sync[1]);
        var byte: [1]u8 = undefined;
        const n = l.read(sync[0], &byte, 1);
        _ = l.close(sync[0]);
        if (l.errno(n) != .SUCCESS or n != 1 or byte[0] != sync_go) l.exit(child_failed);
        childFn(ctx); // never returns
    }
    _ = l.close(sync[0]);
    parentMaps(pid, zcore_host_id, cell_host) catch {
        _ = l.close(sync[1]);
        _ = waitExit(pid);
        return error.Map;
    };
    linux.dropHostCaps() catch {};
    _ = l.write(sync[1], &[_]u8{sync_go}, 1);
    _ = l.close(sync[1]);
    if (waitExit(pid) != 0) return error.Capture;
}

/// Writes a result line to standard output: `<64 hex> <a> <b> <c>` (the hash and three counts).
/// Capture prints the manifest hash and dir/file/byte counts; restore prints a zero hash and its
/// dir/file/symlink or byte counts, which the daemon reads back.
pub fn printResult(hash: *const [capture.hash_len]u8, a: u64, b: u64, c: u64) !void {
    var buf: [160]u8 = undefined;
    var hex: [2 * capture.hash_len]u8 = undefined;
    const digits = "0123456789abcdef";
    for (hash, 0..) |x, i| {
        hex[2 * i] = digits[x >> 4];
        hex[2 * i + 1] = digits[x & 0xf];
    }
    const line = std.fmt.bufPrint(&buf, "{s} {d} {d} {d}\n", .{ hex[0..], a, b, c }) catch return error.Capture;
    var off: usize = 0;
    while (off < line.len) {
        const w = l.write(1, line[off..].ptr, line.len - off);
        if (l.errno(w) != .SUCCESS or w == 0) return error.Capture;
        off += w;
    }
}

/// Step 3 for the capture namespace: deny `setgroups`, then map cell 0 to the host `zcore`
/// identifier and cell 1000 to the cell's host identifier, in one write each (as the build).
fn parentMaps(pid: linux.pid_t, zcore_host_id: u32, cell_host: u32) linux.Error!void {
    try linux.raiseEffective(linux.cap_setuid | linux.cap_setgid);
    defer linux.clearEffective() catch {};
    var path: [64]u8 = undefined;
    try linux.writeProc(try procPath(&path, pid, "setgroups"), "deny");
    var maps: [64]u8 = undefined;
    const uid = std.fmt.bufPrint(&maps, "0 {d} 1\n{d} {d} 1\n", .{ zcore_host_id, abi.cell_uid, cell_host }) catch return error.Inval;
    try linux.writeProc(try procPath(&path, pid, "uid_map"), uid);
    var gmaps: [64]u8 = undefined;
    const gid = std.fmt.bufPrint(&gmaps, "0 {d} 1\n{d} {d} 1\n", .{ zcore_host_id, abi.cell_gid, cell_host }) catch return error.Inval;
    try linux.writeProc(try procPath(&path, pid, "gid_map"), gid);
}

fn procPath(buf: []u8, pid: linux.pid_t, name: []const u8) linux.Error![*:0]const u8 {
    return (std.fmt.bufPrintSentinel(buf, "/proc/{d}/{s}", .{ pid, name }, 0) catch return error.Inval).ptr;
}

fn parseDirs(arena: std.mem.Allocator, specs: []const [:0]const u8) Error![]capture.Dir {
    const dirs = arena.alloc(capture.Dir, specs.len) catch return error.BadArg;
    for (specs, 0..) |s, i| {
        const sep = std.mem.indexOfScalar(u8, s, ':') orelse return error.BadArg;
        dirs[i] = .{
            .index = parseU32(s[0..sep]) orelse return error.BadArg,
            .tree = s[sep + 1 ..],
        };
    }
    return dirs;
}

fn waitExit(pid: linux.pid_t) u8 {
    var status: i32 = 0;
    while (true) {
        const rc = l.waitpid(pid, &status, 0);
        const e = l.errno(rc);
        if (e == .INTR) continue;
        if (e != .SUCCESS) return 1;
        break;
    }
    const s: u32 = @bitCast(status);
    if (l.W.IFEXITED(s)) return l.W.EXITSTATUS(s);
    return 1;
}

fn parseU32(s: []const u8) ?u32 {
    return std.fmt.parseInt(u32, s, 10) catch null;
}

fn parseU64(s: []const u8) ?u64 {
    return std.fmt.parseInt(u64, s, 10) catch null;
}

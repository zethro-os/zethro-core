//! The restore worker (05-snapshots sec. 5, step 4): a short-lived mode of `zcore-worker` that
//! materializes a snapshot back into a cell's overlay upper directories, the inverse of capture.
//! It uses the capture worker's namespace machinery (`capture_worker.inNamespace`): a child in a
//! user namespace mapping the cell's identities writes the files, so they are owned by the cell
//! user, as the cell's own writes were; the daemon holds no capability (SC-06). Invocation:
//!   zcore-worker restore <subid_base> <zcore_host_id> <id> <blobs_root> <cell_dir> <snap_hex> <bytes> <n>:<tree>...
//! `bytes` is the size of the cell's writable layer, mounted here when the cell has none yet
//! (02-cells FV-09), so a restore writes into the bounded layer as the cell does.
//!
//! The child prints one result line -- a zero hash and the dir, file and byte counts restored --
//! which the daemon reads to confirm the restore ran.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const restore = @import("restore.zig");
const cw = @import("capture_worker.zig");
const layer = @import("layer.zig");

pub const Error = cw.Error;

const child_failed: u8 = 60;

/// Runs the restore mode from the worker's arguments (`args[1]` is "restore").
pub fn run(arena: std.mem.Allocator, args: []const [:0]const u8) Error!void {
    if (args.len < 9) return error.Usage;
    const subid_base = parseU32(args[2]) orelse return error.BadArg;
    const zcore_host_id = parseU32(args[3]) orelse return error.BadArg;
    const id = parseU64(args[4]) orelse return error.BadArg;
    const snapshot_hash = parseHash(args[7]) orelse return error.BadArg;
    const ctx = Ctx{
        .arena = arena,
        .blobs_root = args[5],
        .cell_dir = args[6],
        .snapshot_hash = snapshot_hash,
        .dirs = try parseDirs(arena, args[9..]),
    };
    const bytes = parseU64(args[8]) orelse return error.BadArg;
    if (bytes < abi.layer_min or !layer.isCellDir(args[6])) return error.BadArg;
    layer.ensure(args[6], bytes, zcore_host_id) catch return error.BadArg;
    try cw.inNamespace(subid_base, zcore_host_id, id, &ctx, child);
}

const Ctx = struct {
    arena: std.mem.Allocator,
    blobs_root: []const u8,
    cell_dir: []const u8,
    snapshot_hash: [restore.hash_len]u8,
    dirs: []const restore.Dir,
};

fn child(ctx: *const Ctx) noreturn {
    // The child stays namespace-root so it can read the `zcore`-owned blobs (0600); it chowns every
    // file and directory it creates to the cell's uid/gid (`restore.run`), so the restored upper is
    // owned by the cell user, as the cell's own writes were -- not by `zcore`.
    var store = restore.Store.init(ctx.blobs_root); // restore only reads blobs; no clone staging
    const res = restore.run(ctx.arena, &store, ctx.cell_dir, ctx.snapshot_hash, ctx.dirs) catch l.exit(child_failed);
    const zero = std.mem.zeroes([restore.hash_len]u8);
    cw.printResult(&zero, res.dirs, res.files, res.bytes) catch l.exit(child_failed);
    l.exit(0);
}

fn parseDirs(arena: std.mem.Allocator, specs: []const [:0]const u8) Error![]restore.Dir {
    const dirs = arena.alloc(restore.Dir, specs.len) catch return error.BadArg;
    for (specs, 0..) |s, i| {
        const sep = std.mem.indexOfScalar(u8, s, ':') orelse return error.BadArg;
        dirs[i] = .{
            .index = parseU32(s[0..sep]) orelse return error.BadArg,
            .tree = s[sep + 1 ..],
        };
    }
    return dirs;
}

fn parseHash(s: []const u8) ?[restore.hash_len]u8 {
    if (s.len != 2 * restore.hash_len) return null;
    var h: [restore.hash_len]u8 = undefined;
    for (0..restore.hash_len) |i| {
        h[i] = std.fmt.parseInt(u8, s[2 * i .. 2 * i + 2], 16) catch return null;
    }
    return h;
}

fn parseU32(s: []const u8) ?u32 {
    return std.fmt.parseInt(u32, s, 10) catch null;
}

fn parseU64(s: []const u8) ?u64 {
    return std.fmt.parseInt(u64, s, 10) catch null;
}

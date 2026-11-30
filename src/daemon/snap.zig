//! The daemon side of a snapshot (05-snapshots sec. 3, SN-07). `snap` is a control-socket op
//! served in the monitor loop while the one cell runs (`revoke.zig` owns the control connection
//! and dispatches it here), because a snapshot of a running cell's file state is only meaningful
//! against a live cell and the daemon serves one run at a time.
//!
//! A snapshot follows the capture steps of sec. 2 against the running cell: freeze the cell and
//! wait for `frozen 1` (step 1), `syncfs` the cell's file system (step 2), run the capture worker
//! -- which enters a user namespace mapping the cell's identities, walks the frozen overlay upper
//! directories, stages the regular files as blobs and writes the full manifest as a blob (steps
//! 3 and 5; `copy` back end, SB-03) -- then thaw the cell (step 4), and append `snap.create`
//! naming the manifest's hash, which is the snapshot's identifier (SN-08). The cell is frozen only
//! for steps 1 to 4 (SN-05). The daemon reads no cell file or blob itself (SC-06): the worker
//! does, in the cell's user namespace. A failed snapshot thaws the cell and reports a failure; it
//! never leaves the cell frozen.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const capture_spawn = @import("capture_spawn.zig");
const denials = @import("denials.zig");
const subcells = @import("subcells.zig");
const mon = @import("monitor.zig");
const Config = @import("config.zig").Config;
const Ledger = @import("ledger.zig").Ledger;
const cgroup = linux.cgroup;

/// What a snapshot needs beyond the running cell's cgroup and ledger: the worker to fork, the
/// identities it maps, the state directory holding the blobs and the cell directory, and the
/// upper directories to walk (built once from the cell's mounts, `capture_spawn.dirsOf`).
pub const Ctx = struct {
    worker_path: [:0]const u8,
    subid_base: u32,
    zcore_host_id: u32,
    state_dir: []const u8,
    back_end: abi.BackEnd,
    dirs: []const capture_spawn.Dir,
    /// The listeners of the cells the freeze takes, whose owed answers the wait gives (SN-13):
    /// the cell's, first of `deny` (the rest are server cells'), and the sub-cells' of `tree`.
    deny: []denials.Listener = &.{},
    tree: ?*subcells.Tree = null,
};

/// Builds the snapshot context for the one running cell from its config, the back end the daemon
/// probed (SB-01), and the mounts the view built: the upper directories are named once (SN-08),
/// so a `snap` walks the same directories the cell-end capture does. An allocation failure yields
/// an empty directory set (a snapshot of nothing), never a crash; the cell still runs.
pub fn ctxFor(arena: std.mem.Allocator, cfg: Config, back_end: abi.BackEnd, mounts: []const abi.Mount) Ctx {
    return .{
        .worker_path = cfg.worker_path,
        .subid_base = cfg.subid_base,
        .zcore_host_id = cfg.zcore_host_id,
        .state_dir = cfg.state_dir,
        .back_end = back_end,
        .dirs = capture_spawn.dirsOf(arena, mounts) orelse &.{},
    };
}

/// The longest the snapshot waits for the freeze to take effect (step 1) before giving up and
/// thawing, by the monotonic clock: freezing is asynchronous, so the caller polls
/// `cgroup.events` for `frozen 1`. It covers the checks the daemon still owes (SN-13); a cell
/// that never freezes is a failed capture, not a hang. Polled in `poll_ms` steps.
const freeze_wait_ms = 5000;
const poll_ms: u32 = 1;

/// Makes a snapshot of the running cell `id` and ledgers `snap.create`. Returns the snapshot's
/// identifier (the manifest's hash, SN-08) or null on any failure, which is a `file.capture` of
/// outcome failed (SN-11); the caller then stops the cell. The cell is thawed on every path out
/// once it was frozen, so a failure never leaves it suspended (SN-05).
pub fn create(arena: std.mem.Allocator, ctx: Ctx, id: u64, cell: *cgroup.Cell, ledger: *Ledger) ?[abi.entry_hash_len]u8 {
    cell.freeze(arena); // step 1
    if (!waitFrozen(ctx, cell, arena, ledger)) return failed(arena, id, cell, ledger);
    cell.liftPids(arena); // CG-04
    syncCellFs(arena, ctx.state_dir, id); // step 2 (advisory; the freeze gives the consistent view)
    const blobs_root = std.fmt.allocPrint(arena, "{s}/blobs", .{ctx.state_dir}) catch
        return failed(arena, id, cell, ledger);
    const cell_dir = std.fmt.allocPrint(arena, "{s}/cells/{d}", .{ ctx.state_dir, id }) catch
        return failed(arena, id, cell, ledger);
    // Steps 3 and 5 in the worker (the `copy` back end stages by copying, so the copy is inside
    // the frozen window; SN-10 marks `copy` as not meeting the target rather than skip the freeze).
    const res = capture_spawn.run(arena, ctx.worker_path, ctx.subid_base, ctx.zcore_host_id, id, blobs_root, cell_dir, ctx.back_end, ctx.dirs, cell.capture);
    const r = res orelse return failed(arena, id, cell, ledger);
    cell.thaw(arena); // step 4
    ledger.snapCreated(id, r.manifest_hash, r.dirs, r.files, r.bytes);
    return r.manifest_hash;
}

fn failed(arena: std.mem.Allocator, id: u64, cell: *cgroup.Cell, ledger: *Ledger) ?[abi.entry_hash_len]u8 {
    cell.thaw(arena);
    _ = capture_spawn.record(ledger, id, .failed);
    return null;
}

/// Polls `cgroup.events` until the cell is fully frozen (step 1) or the bound elapses. True once
/// `frozen 1` holds; false if the freeze did not take effect in time (the caller thaws and fails).
fn waitFrozen(ctx: Ctx, cell: *cgroup.Cell, arena: std.mem.Allocator, ledger: *Ledger) bool {
    const deadline = mon.nowMs() + freeze_wait_ms;
    while (mon.nowMs() < deadline) {
        if (cell.frozen(arena)) return true;
        if (ctx.deny.len > 0) finishOwed(&ctx.deny[0], ledger);
        if (ctx.tree) |t| for (t.subs.items) |*s| if (s.live) finishOwed(&s.deny, ledger);
        sleep(poll_ms);
    }
    return cell.frozen(arena);
}

/// Finishes the check `d` owes its cell once the reply is there: the entry, then the answer. A
/// task waiting for it cannot be frozen (SN-13). No new call is taken here, so after this the
/// cell owes none, and one not taken yet is stopped by the freezer.
fn finishOwed(d: *denials.Listener, ledger: *Ledger) void {
    if (d.exec.fd < 0) return;
    var pfd = [1]l.pollfd{.{ .fd = d.exec.fd, .events = l.POLL.IN, .revents = 0 }};
    const n = l.poll(&pfd, 1, 0);
    if (l.errno(n) == .SUCCESS and n > 0) d.ready(pfd[0].revents, ledger, mon.nowMs());
}

/// `syncfs` on the cell's directory file system (step 2), so a later crash cannot lose a write the
/// snapshot recorded. Advisory: the frozen upper directories are already a consistent view, so a
/// failure to open or sync does not fail the snapshot. The daemon holds no capability for this and
/// needs none: `syncfs` takes any descriptor on the file system (SC-06).
fn syncCellFs(arena: std.mem.Allocator, state_dir: []const u8, id: u64) void {
    const dir = std.fmt.allocPrintSentinel(arena, "{s}/cells/{d}", .{ state_dir, id }, 0) catch return;
    const of = l.open(dir.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(of) != .SUCCESS) return;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    _ = l.syncfs(fd);
}

fn sleep(ms: u32) void {
    const req = l.timespec{ .sec = 0, .nsec = @as(i64, ms) * 1_000_000 };
    _ = l.nanosleep(&req, null);
}

//! Rolling a cell back to a snapshot (05-snapshots sec. 5). The control op (`revoke.zig`) records
//! the request (`cell.rollback`, step 1) and signals the monitor loop; this module then performs
//! the middle of the sequence while `serve` drives the rebuild:
//!   - stop the cell: `cgroup.kill`, wait for the leaf to empty, which unmounts the overlays with
//!     the mount namespace (step 3). The processes stop before any file state changes (RB-01);
//!   - capture the state left behind as a `file.capture`, so it stays in the ledger (step 2);
//!   - restore the snapshot into the (now unmounted) upper directories by a short-lived `restore`
//!     worker in the cell's user namespace -- the inverse of capture (step 4).
//! `serve` then builds the cell again with a new worker and the same identity and capability table
//! (step 5, RB-02). The daemon reads and writes no cell file itself (SC-06): the worker does.

const std = @import("std");
const trace = @import("trace.zig");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const Config = @import("config.zig").Config;
const Ledger = @import("ledger.zig").Ledger;
const capture_spawn = @import("capture_spawn.zig");
const layerctl = @import("layerctl.zig");
const cgroup = linux.cgroup;

const empty_wait_ms: u32 = 5000; // the longest to wait for the killed cell's leaf cgroup to empty
const poll_ms: u32 = 1;

/// How the middle of a rollback ended.
pub const Rolled = enum { restored, capture_failed, restore_failed };

/// Where a restore writes: the size of the cell's writable layer, and the cgroup leaf the
/// restore worker runs in (02-cells FV-09, CG-04).
pub const Layer = struct { bytes: u64, leaf: ?[:0]const u8 };

/// Stops the running cell, captures the state left behind, and restores the snapshot into the
/// upper directories (steps 2 to 4). Anything but `restored` leaves `serve` to end the cell
/// without a rebuild; with `capture_failed` nothing was restored (RB-04). The
/// `cell.rollback` entry (step 1) is appended by the caller before this runs; the rebuild and the
/// restart entry (step 5) are the caller's after it returns true.
pub fn perform(arena: std.mem.Allocator, cfg: Config, back_end: abi.BackEnd, id: u64, mounts: []const abi.Mount, snapshot: [abi.entry_hash_len]u8, cell: *cgroup.Cell, worker_pid: l.pid_t, ledger: *Ledger, layer_bytes: u64) Rolled {
    cell.kill(arena); // step 3: stop every process
    trace.emit(.cgroup_event, @intCast(worker_pid), 0);
    _ = waitExit(worker_pid); // reap the daemon's worker child so the leaf can empty (no zombie)
    trace.emit(.worker_ended, @intCast(worker_pid), 0);
    if (!waitEmpty(cell, arena)) {
        std.debug.print("zcored: cell {d} rollback: cgroup did not empty\n", .{id});
        return .restore_failed;
    }
    // Step 2: capture the state left behind (a `file.capture`), reading the now-static upper
    // directories exactly as the cell-end capture does. Without it nothing is replaced (RB-04).
    const left = capture_spawn.atEnd(arena, cfg, id, mounts, back_end, ledger, null, cell.capture);
    if (left != .ok) return .capture_failed;
    // Step 4: restore the snapshot into the upper directories.
    const layer: Layer = .{ .bytes = layer_bytes, .leaf = cell.capture };
    return if (materialize(arena, cfg, id, snapshot, mounts, layer)) .restored else .restore_failed;
}

/// Waits for the killed cell's leaf cgroup to empty (its last process gone, so the overlays are
/// unmounted). True once empty; false if it did not empty within the bound.
fn waitEmpty(cell: *cgroup.Cell, arena: std.mem.Allocator) bool {
    var waited: u32 = 0;
    while (waited < empty_wait_ms) : (waited += poll_ms) {
        if (cell.initPid(arena) == null) return true;
        sleep(poll_ms);
    }
    return cell.initPid(arena) == null;
}

/// Forks `zcore-worker restore ...` and waits; true if it exited 0. The worker enters the cell's
/// user namespace, empties each upper directory and materializes the snapshot's manifest into it.
/// Shared by rollback (step 4) and by `fork`, which materializes the snapshot into the new cell's
/// upper directories before it is built (FK-03); the worker creates the cell-directory skeleton
/// for a fork of a cell that does not exist yet.
pub fn materialize(arena: std.mem.Allocator, cfg: Config, id: u64, snapshot: [abi.entry_hash_len]u8, mounts: []const abi.Mount, layer: Layer) bool {
    const dirs = capture_spawn.dirsOf(arena, mounts) orelse return false;
    const blobs_root = std.fmt.allocPrint(arena, "{s}/blobs", .{cfg.state_dir}) catch return false;
    const cell_dir = std.fmt.allocPrint(arena, "{s}/cells/{d}", .{ cfg.state_dir, id }) catch return false;
    var hex: [2 * abi.entry_hash_len]u8 = undefined;
    abi.blob.hexLower(snapshot, &hex);
    const argv = buildArgv(arena, cfg, id, blobs_root, cell_dir, &hex, layer.bytes, dirs) catch return false;
    const envp = [_:null]?[*:0]const u8{};
    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) return false;
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        if (layer.leaf) |group| if (!layerctl.enter(group)) l.exit(126); // CG-04
        linux.closeFrom(3);
        _ = l.execve(cfg.worker_path.ptr, argv.ptr, &envp);
        l.exit(127);
    }
    return waitExit(@intCast(fr)) == 0;
}

fn buildArgv(arena: std.mem.Allocator, cfg: Config, id: u64, blobs_root: []const u8, cell_dir: []const u8, hex: []const u8, bytes: u64, dirs: []const capture_spawn.Dir) !([:null]?[*:0]const u8) {
    const fixed = 9; // prog, "restore", subid_base, zcore_host_id, id, blobs_root, cell_dir, snap_hex, bytes
    const argv = try arena.allocSentinel(?[*:0]const u8, fixed + dirs.len, null);
    argv[0] = cfg.worker_path.ptr;
    argv[1] = "restore";
    argv[2] = (try std.fmt.allocPrintSentinel(arena, "{d}", .{cfg.subid_base}, 0)).ptr;
    argv[3] = (try std.fmt.allocPrintSentinel(arena, "{d}", .{cfg.zcore_host_id}, 0)).ptr;
    argv[4] = (try std.fmt.allocPrintSentinel(arena, "{d}", .{id}, 0)).ptr;
    argv[5] = (try std.fmt.allocPrintSentinel(arena, "{s}", .{blobs_root}, 0)).ptr;
    argv[6] = (try std.fmt.allocPrintSentinel(arena, "{s}", .{cell_dir}, 0)).ptr;
    argv[7] = (try std.fmt.allocPrintSentinel(arena, "{s}", .{hex}, 0)).ptr;
    argv[8] = (try std.fmt.allocPrintSentinel(arena, "{d}", .{bytes}, 0)).ptr;
    for (dirs, 0..) |d, i| {
        argv[fixed + i] = (try std.fmt.allocPrintSentinel(arena, "{d}:{s}", .{ d.index, d.tree }, 0)).ptr;
    }
    return argv;
}

fn waitExit(pid: l.pid_t) u8 {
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

fn sleep(ms: u32) void {
    const req = l.timespec{ .sec = 0, .nsec = @as(i64, ms) * 1_000_000 };
    _ = l.nanosleep(&req, null);
}

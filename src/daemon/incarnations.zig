//! The incarnation loop of a served run (05-snapshots sec. 5): the daemon monitors the running
//! cell and, on a `rollback` op, stops it, restores the snapshot and builds the cell again with
//! the same identity (RB-01, RB-02, the one place a cell is built again, 02-cells CL-07), then
//! re-enters the monitor. Kept out of `main.zig`'s `serve` so the control it threads does not
//! bloat that function (CS-04). The daemon owns the output pipe, so the client's stream survives
//! the rebuild.

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const caps = @import("caps.zig");
const Ledger = @import("ledger.zig").Ledger;
const Config = @import("config.zig").Config;
const worker = @import("spawn.zig");
const rollback = @import("rollback.zig");
const snap = @import("snap.zig");
const revoke = @import("revoke.zig");
const mon = @import("monitor.zig");
const profile_caps = @import("profile_caps.zig");
const secrets = @import("secrets.zig");
const gwreport = @import("gatewayreport.zig");
const denials = @import("denials.zig");
const relaygate = @import("relaygate.zig");
const subcells = @import("subcells.zig");
const capture_spawn = @import("capture_spawn.zig");
const endcause = @import("endcause.zig");
const control = @import("control.zig");
const l = std.os.linux;

/// The context of one served run, carried through the loop so a `rollback` can build the cell
/// again without threading a dozen arguments.
pub const Run = struct {
    base: std.mem.Allocator,
    arena: std.mem.Allocator,
    cfg: Config,
    back_end: abi.BackEnd,
    id: u64,
    cell_id: abi.cap.CellId,
    subtree: []const u8,
    cell: *linux.cgroup.Cell,
    tables: *caps.Tables,
    ledger: *Ledger,
    /// The run's entry in the daemon's table: its tree, servers and control, its mail (OV-15).
    live: *@import("runs.zig").Live,
    cell_listener: l.fd_t,
    params: worker.Params,
    plan: profile_caps.Plan,
    cell_sock: [:0]const u8,
    argv: []const []const u8,
    wall_secs: u32,
    out_write: l.fd_t,
    /// The host's stop (11-packaging US-04): the daemon's stop flag; the monitor stops the cell.
    host: mon.Host = .{},
    /// The relay's pipes and worker path for a net cell (06-network sec. 5), else the default (no
    /// relay). The monitor reads the report pipe, ledgers each event, and serves a set-add request
    /// by running the `nftadd` worker and acking it (NR-02). The pipes survive a rollback, but the
    /// relay does not: it is in the cell's cgroup (NY-10), which the rollback kills, and is not
    /// restarted yet (carried).
    relay_io: mon.RelayIo = .{},
    /// The model gateway's report socket and content setting for a cell with a `model` capability
    /// (08-models GW-04, ML-02); `report` is -1 otherwise. Survives a rollback.
    gateway: gwreport.Io = .{},
    /// The seccomp listeners the monitor serves (SF-02): the cell's first, then its server cells'.
    /// A rollback rebuild replaces the cell's with the new worker's.
    deny: []denials.Listener = &.{},
    /// The run's tree of sub-cells (02-cells sec. 10 to 13), served in the monitor loop.
    tree: subcells.Tree = undefined,
    /// The model cell's server cells, which `stop` refuses and `top` lists (CM-07, CM-08).
    servers: []const @import("serverstart.zig").Server = &.{},
    /// The requester stopped the top-level cell: its end's cause (10-interfaces CM-07).
    requester_stop: bool = false,
    /// A capture of the top-level cell failed while it ran: its cause, and its layer kept
    /// (05-snapshots SN-11, RB-04).
    capture_failed: bool = false,
};

/// Assembles the run context from `serve`'s locals.
pub fn make(base: std.mem.Allocator, arena: std.mem.Allocator, cfg: Config, back_end: abi.BackEnd, subtree: []const u8, cell_id: abi.cap.CellId, cell: *linux.cgroup.Cell, tables: *caps.Tables, ledger: *Ledger, live: *@import("runs.zig").Live, cell_listener: l.fd_t, cell_sock: [:0]const u8, params: worker.Params, plan: profile_caps.Plan, req: abi.RunArgs, out_write: l.fd_t, relay_io: mon.RelayIo, gateway: gwreport.Io, stop: *const std.atomic.Value(bool), stop_at: *const std.atomic.Value(i64), next_id: *u64, uid: u32) Run {
    return .{
        .base = base,
        .arena = arena,
        .cfg = cfg,
        .back_end = back_end,
        .id = cell_id.id,
        .cell_id = cell_id,
        .subtree = subtree,
        .cell = cell,
        .tables = tables,
        .ledger = ledger,
        .live = live,
        .cell_listener = cell_listener,
        .params = params,
        .plan = plan,
        .cell_sock = cell_sock,
        .argv = req.argv,
        .wall_secs = req.wall_secs,
        .out_write = out_write,
        .relay_io = relay_io,
        .gateway = gateway,
        .host = .{ .flag = stop, .at = stop_at },
        // The top-level cell's ceilings are the daemon's settings (DL-20) and its deadline its run's.
        .tree = .{ .gpa = base, .gpa_arena = arena, .cfg = cfg, .params = params, .back_end = back_end, .ledger = ledger, .tables = tables, .next_id = next_id, .root_id = cell_id.id, .root_cell = cell, .root_deadline_ms = mon.nowMs() + @as(i64, req.wall_secs) * 1000, .root_mem = cfg.memory_max, .root_pids = cfg.pids_max, .root_rate = plan.exec_rate, .root_quota = plan.refused_rate, .root_uid = uid, .root_mounts = plan.mounts },
    };
}

/// Ends the cell: its file state captured (SN-04, bounded under the host's stop), its end entry
/// with the cause (02-cells sec. 2; `stop:host`, US-04), then the client's end frame with the
/// cause for a client of version 2 (10-interfaces SP-11). Ledgered before the client learns it,
/// so no acknowledged state outlives it (OV-12, CL-06, LE-05). A failed capture is the cause
/// (SN-11); true when the cell's writable layer is to be kept.
pub fn finish(r: *Run, client: l.fd_t, rid: u64, client_v: u32, result: abi.RunResult) bool {
    // The sub-cells first, deepest first, their captures beside the cell's under one deadline (DL-25).
    const captured = r.tree.endRoot(r.host.captureDeadline());
    const failed = r.capture_failed or captured.stops(r.host.captureDeadline() != null);
    var b: [32]u8 = undefined;
    var c: [64]u8 = undefined;
    var end = if (r.requester_stop) endcause.by_requester else endcause.of(result, r.host.done, &b);
    if (failed) end = endcause.by_capture;
    end = endcause.withCapture(end, captured == .cut, &c);
    r.ledger.endedAs(r.id, end);
    control.sendEnd(r.arena, client, rid, result, end.cause, client_v); // the entry's cause (SP-11)
    return failed or captured != .ok;
}

/// The rollback's middle (05-snapshots sec. 5): false when the cell cannot be built again. A
/// capture that failed refused it, and is kept in `r` (RB-04).
fn rolledBack(r: *Run, snapshot: [abi.entry_hash_len]u8, pid: l.pid_t) bool {
    const bytes = abi.layerBytes(r.plan.write_mib, r.cell.memory_max);
    const done = rollback.perform(r.arena, r.cfg, r.back_end, r.id, r.plan.mounts, snapshot, r.cell, pid, r.ledger, bytes);
    r.capture_failed = r.capture_failed or done == .capture_failed;
    return done == .restored;
}

/// The control of one incarnation, which serves the ops handed to the run (10-interfaces CM-11).
fn controlOf(r: *Run, store: *const secrets.Store) revoke.Server {
    var rev = revoke.Server.init(r.cell_id.host, r.id, r.tables, r.ledger, r.cfg.worker_path, r.cell, snap.ctxFor(r.arena, r.cfg, r.back_end, r.plan.mounts), r.base);
    rev.tree = &r.tree; // a rollback with sub-cells running is refused (DL-25)
    rev.snap_ctx.deny = r.deny; // a snapshot's wait answers what the freeze would wait on
    rev.snap_ctx.tree = &r.tree; // in the cell and its sub-cells (05-snapshots SN-13)
    rev.requester = r.tree.root_uid; // only the requester changes a cell (CM-11)
    rev.servers = r.live.servers;
    rev.store = store;
    return rev;
}

/// Monitors the running cell and rebuilds it on a `rollback`, re-entering the monitor for the new
/// incarnation; otherwise returns how the cell ended.
const killed: abi.RunResult = .{ .signalled = @intCast(@backingInt(l.SIG.KILL)) };

pub fn run(r: *Run, first_pid: l.pid_t) abi.RunResult {
    var pid = first_pid;
    defer r.tree.set.close();
    // The host secret store serves the cell's `secret` fd requests (SE-02); it stays open across a
    // rollback rebuild. A missing directory yields a store that denies every delivery.
    var store = secrets.Store.open(r.cfg.secrets_dir);
    defer store.close();
    // The cell's one mapped host uid (CB-06); the per-cell socket checks the peer is this uid.
    const cell_uid = abi.cellHostId(r.cfg.subid_base, r.id);
    r.tree.store = &store; // sub-cells hold no secret (DL-17); their sockets refuse through it
    r.tree.host = &r.host; // no spawn after the host's stop; its deadline over every capture
    var server_ids: [8]u64 = undefined; // at most 8 local servers (10-interfaces sec. 3)
    const n_servers = @min(server_ids.len, r.servers.len);
    for (server_ids[0..n_servers], r.servers[0..n_servers]) |*id, s| id.* = s.id;
    r.live.tree = &r.tree;
    r.live.servers = server_ids[0..n_servers];
    defer r.live.servers = &.{};
    while (true) {
        var rev = controlOf(r, &store);
        r.tree.root_deadline_ms = mon.nowMs() + @as(i64, r.wall_secs) * 1000; // this incarnation's
        r.live.rev = &rev; // the ops handed to the run go to this incarnation's control (CM-11)
        const result = mon.run(r.base, r.cell, r.wall_secs, pid, r.cell_listener, r.cell_id, r.tables, r.ledger, r.live, &rev, r.relay_io, &store, cell_uid, r.gateway, r.deny, &r.host, &r.tree);
        r.live.rev = null;
        if (rev.rollback_to == null) @import("trace.zig").emit(.worker_ended, @intCast(pid), 0);
        r.requester_stop = rev.requester_stop;
        r.capture_failed = r.capture_failed or rev.capture_failed;
        const snap_hash = rev.rollback_to orelse return result;
        if (r.deny.len > 0) r.deny[0].exec.end(); // it holds the old mounts (04-ledger LX-05)
        if (r.host.done or r.host.stopNow(false)) { // the host's stop: no rebuild (US-04)
            mon.stopCell(r.arena, r.cell, pid);
            mon.reap(pid);
            return killed;
        }
        r.ledger.rolledBack(r.id, snap_hash); // step 1: the request, before the file state changes
        if (!rolledBack(r, snap_hash, pid)) return .worker_failed;
        if (r.host.stopNow(false)) return killed; // the host's stop during the rollback: no rebuild
        // Step 5: build the cell again with a fresh cgroup (the old one was killed and emptied),
        // its bounds re-applied before any process enters (BE-03), the same identity (RB-02).
        r.cell.* = linux.cgroup.Cell.create(r.arena, r.subtree, r.id, r.cfg.memory_max, r.cfg.pids_max) catch return .worker_failed;
        // `from_snapshot` keeps the upper directories the restore worker just materialized (step 4).
        const re = worker.start(r.arena, r.params, r.cell, r.id, r.argv, r.cell_sock, r.plan, r.out_write, true) catch return .worker_failed;
        pid = re.pid;
        // A rebuilt net cell waits for its relay (NY-12); the relay is not restarted (carried), so
        // the go-ahead follows the wait at once. A cell that does not wait is stopped and reaped.
        const w = if (r.plan.net_caps > 0) relaygate.awaitCell(re.deny_return, r.wall_secs, r.host.flag) else .ok;
        if (w != .ok or (r.plan.net_caps > 0 and !relaygate.release(re.deny_return))) {
            if (w == .stopped) r.host.latch(); // stopped by the host as it waits (US-04)
            mon.stopCell(r.arena, r.cell, re.pid);
            mon.reap(re.pid);
            _ = l.close(re.deny_return);
            return .worker_failed;
        }
        if (r.deny.len > 0) {
            r.deny[0].end(r.ledger, mon.nowMs()); // the stopped incarnation's
            r.deny[0] = denials.Listener.init(r.id, re.deny_return, r.cfg.deny_lines, r.plan.exec_rate, r.plan.refused_rate, r.cfg.worker_path, r.tables, r.plan.memfd_exec);
        } else _ = l.close(re.deny_return);
        r.ledger.started(r.id, pid); // the restart
    }
}

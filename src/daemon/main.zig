//! zcored, the daemon: holds the capability tables, the ledger, the snapshots and the
//! budgets, and decides every request; it holds no Linux capability (01-overview sec. 2,
//! OV-02). It never builds a cell itself: it starts a worker per cell (ZC-03) and bounds
//! the cell with a cgroup (02-cells sec. 8). It serves several runs at once, each connection of
//! its socket on a thread of its own (OV-15, `conn.zig`), writes the profile-shaped build
//! specification to the worker's pipe, and owns the cell's listening socket (HD-01).

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const Ledger = @import("ledger.zig").Ledger;
const cellsock = @import("cellsock.zig");
const revoke = @import("revoke.zig");
const snap = @import("snap.zig");
const rollback = @import("rollback.zig");
const fork = @import("fork.zig");
const mergeop = @import("mergeop.zig");
const relaystart = @import("relaystart.zig");
const relaygate = @import("relaygate.zig");
const gatewaystart = @import("gatewaystart.zig");
const serverstart = @import("serverstart.zig");
const gwreport = @import("gatewayreport.zig");
const denyset = @import("denyset.zig");
const backend = @import("backend.zig");
const mon = @import("monitor.zig");
const incarnations = @import("incarnations.zig");
const capture_spawn = @import("capture_spawn.zig");
const layerctl = @import("layerctl.zig");
const caps = @import("caps.zig");
const control = @import("control.zig");
const profile_caps = @import("profile_caps.zig");
const execlink = @import("execlink.zig");
const worker = @import("spawn.zig");
const keys = @import("keys.zig");
const config = @import("config.zig");
const runs = @import("runs.zig");
const conn = @import("conn.zig");
const Config = config.Config;
const l = std.os.linux;

const sig = @import("startup.zig");

pub fn main(init: std.process.Init) !void {
    const base = std.heap.page_allocator;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    linux.setUndumpable() catch l.exit(1); // the daemon and the relay hold secrets (SR-04)
    // The per-cell network relay (06-network sec. 5), started by the daemon with its sockets as
    // descriptors 3..; the subordinate range the post-install script reserves (11-packaging MS-01).
    if (args.len >= 2 and std.mem.eql(u8, args[1], "--relay")) return @import("relay.zig").run(args);
    if (args.len == 2 and std.mem.eql(u8, args[1], "--subid-range")) return @import("subids.zig").run();
    const cfg = config.parse(args) catch {
        std.debug.print("usage: zcored --worker <path> [--sock p] [--cgroup-name n | --cgroup-delegated] [--subid-base n]" ++
            " [--zcore-host-id n] [--mem-max b] [--pids-max n] [--ledger-dir p] [--keys-dir p]\n", .{});
        l.exit(2);
    };

    sig.installSignals();
    @import("trace.zig").setup(base, cfg.trace_records) catch l.exit(1);
    const subtree = (if (cfg.cgroup_delegated) linux.cgroup.initDelegated(base) else linux.cgroup.initSubtree(base, cfg.cgroup_name)) catch |err| {
        std.debug.print("zcored: cannot prepare the cgroup subtree: {s}\n", .{@errorName(err)});
        l.exit(1);
    };

    const listener = control.listen(cfg.sock_path) catch |err| {
        std.debug.print("zcored: cannot serve {s}: {s}\n", .{ cfg.sock_path, @errorName(err) });
        l.exit(1);
    };
    if (cfg.client_gid) |gid| control.openTo(cfg.sock_path, gid) catch l.exit(1); // OV-05
    std.debug.print("zcored: serving on {s}\n", .{cfg.sock_path});

    // The snapshot back end, probed once from the blob store's file system (SB-01); `host.start`
    // records it and every capture of this run stages with it.
    const back_end = backend.probe(cfg.state_dir);
    var ledger = @import("startup.zig").openLedger(base, cfg, subtree, back_end);
    @import("modelsconf.zig").recordStart(&ledger); // an unreadable models.zon (MM-05)
    // On start, reconcile with a prior daemon that may have crashed (OV-13): the next cell id
    // continues past the highest in the ledger (never reused, OV-11), and any in-flight cell is
    // ended in the ledger and its orphaned cgroup stopped.
    var inflight: @import("recover.zig").Inflight = .{};
    runs.next_id = ledger.reconcile(&inflight);
    @import("startup.zig").reapLeft(base, subtree, inflight.slice());
    serverstart.cleanStale(abi.model_server.run_dir); // socket directories of a prior run (MP-07)
    served = .{ .base = base, .cfg = cfg, .subtree = subtree, .ledger = &ledger, .back_end = back_end };
    conn.ctx = .{ .base = base, .cfg = cfg, .ledger = &ledger, .stop = &sig.stop_requested };
    conn.serve_run = serveRun;
    sig.armTick(); // startup is past; begin the 1 s tick for the 60 s seal trigger (LS-01)
    while (!sig.stop_requested.load(.seq_cst)) {
        runs.lock();
        ledger.tick(mon.nowMs()); // the 60 s seal trigger (LS-01); the interval timer wakes us here
        runs.unlock();
        conn.acceptOne(listener); // on a thread of its own (OV-15)
    }
    // A stop signal was received: once every run's loop has ended its cells (US-04), seal the
    // open segments and record the stop (LS-01, LC-02), the lock kept to the exit so no thread
    // writes after, then remove the socket so a restart binds cleanly.
    runs.awaitNone();
    ledger.deinit();
    _ = l.unlink(cfg.sock_path.ptr);
}

/// What every run is served with, set once before the first accept.
var served: struct { base: std.mem.Allocator, cfg: Config, subtree: []const u8, ledger: *Ledger, back_end: abi.BackEnd } = undefined;

/// A connection's run (`conn.zig`), entered and left with the lock held.
fn serveRun(client: l.fd_t, req: abi.RunArgs, uid: u32) void {
    const s = served;
    serve(s.base, s.cfg, s.subtree, s.ledger, client, req, uid, s.back_end) catch |err| {
        std.debug.print("zcored: a run failed: {s}\n", .{@errorName(err)});
    };
}

const ServeError = error{Spawn} || abi.RunError;

/// Serves one run (10-interfaces sec. 1): the `run` or `fork` request its connection read, the
/// start response that hands the command's output pipe to the client (SP-05), and the final
/// `end` frame with how the cell ended (SP-06). Its entry in the daemon's table lives as long.
fn serve(base: std.mem.Allocator, cfg: Config, subtree: []const u8, ledger: *Ledger, client: l.fd_t, req_in: abi.RunArgs, uid: u32, back_end: abi.BackEnd) ServeError!void {
    var arena_state = std.heap.ArenaAllocator.init(base);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var live: runs.Live = .{ .uid = uid };
    var req = req_in;
    if (!accept(arena, client, ledger, &req, &live)) return;
    defer runs.table.remove(&live);
    const id = live.root;
    const rid = req.id;
    const is_fork = std.mem.eql(u8, req.op, "fork");
    var tables = caps.Tables.init(arena);
    const cell_id = abi.cap.CellId{ .host = 1, .id = id };
    var fk: fork.Ctx = .{};
    const plan = prepareCaps(base, arena, cfg, ledger, client, rid, cell_id, &tables, req, is_fork, uid, &fk) orelse return;
    var cell = linux.cgroup.Cell.create(arena, subtree, id, cfg.memory_max, cfg.pids_max) catch |err| {
        std.debug.print("zcored: cell {d} cgroup: {s}\n", .{ id, @errorName(err) });
        buildFailed(arena, client, rid, ledger, id, null);
        return;
    };
    defer cell.remove(arena);
    var keep_layer = false; // only a capture that failed keeps what the cell wrote (FV-09)
    defer if (!keep_layer) layerctl.release(arena, cfg, id);
    const socks = cellSocket(arena, cfg, id, &cell, client, rid, ledger) orelse return error.Spawn; // HD-01
    defer {
        _ = l.close(socks.listener);
        _ = l.unlink(socks.sock.ptr);
    }
    // The daemon owns the cell's output pipe, so the stream survives a rollback rebuild (sec. 5).
    const outfd = outputPipe(arena, client, rid, ledger, id) orelse return error.Spawn;
    defer _ = l.close(outfd[1]);

    const params = worker.Params.of(cfg, linux.peerCred(client) orelse return error.Spawn);
    if (is_fork and !fork.build(arena, cfg, ledger, id, req.source, fk, plan.mounts, .{ .bytes = abi.layerBytes(plan.write_mib, cell.memory_max), .leaf = cell.capture })) {
        cell.kill(arena);
        buildFailed(arena, client, rid, ledger, id, null);
        return error.Spawn;
    }
    const spawn = startWorker(arena, params, &cell, id, req, socks.sock, plan, outfd[1], is_fork, client, ledger) orelse return error.Spawn;
    ledger.started(id, spawn.pid);
    var deny = denyset.Set.init(id, spawn.deny_return, cfg.deny_lines, plan.exec_rate, plan.refused_rate, cfg.worker_path, &tables, plan.memfd_exec); // the seccomp listeners (SF-02)
    defer deny.endAll(ledger, mon.nowMs()); // on an early return; ending is idempotent
    // The relay listens before the cell goes on and before the client learns it started (NY-12).
    const relay = relaygate.start(arena, &cell, .{ .cfg = cfg, .plan = plan, .spawn = spawn, .out_read = outfd[0], .wall_secs = req.wall_secs, .stop = &sig.stop_requested, .client = client, .rid = rid, .ledger = ledger, .id = id, .deny = &deny }) catch return;
    defer relaystart.end(relay);
    if (!handOff(arena, client, rid, id, &cell, spawn.pid, outfd[0], ledger, cfg, plan.mounts, back_end, &keep_layer)) return;
    const relay_io: mon.RelayIo = if (relay) |rl| .{ .report = rl.report, .ack_w = rl.ack_w, .ns_user = rl.ns_user, .ns_net = rl.ns_net, .worker_path = cfg.worker_path } else .{};
    const srv_ctx = serverstart.Ctx{ .arena = arena, .cfg = cfg, .params = params, .subtree = subtree, .ledger = ledger, .next_id = &runs.next_id, .parent = id, .uid = uid };
    const servers, const gw = startModel(arena, cfg, plan, &tables, cell_id, spawn.gateway_listen, srv_ctx);
    defer gatewaystart.end(gw);
    const gw_io: gwreport.Io = if (gw) |g| .{ .report = g.report, .content = plan.model_content, .worker_path = cfg.worker_path, .blobs_root = std.fmt.allocPrintSentinel(arena, "{s}/blobs", .{cfg.state_dir}, 0) catch "" } else .{};
    deny.addServers(servers, cfg.deny_lines, cfg.exec_rate, cfg.worker_path, &tables);
    var r = incarnations.make(base, arena, cfg, back_end, subtree, cell_id, &cell, &tables, ledger, &live, socks.listener, socks.sock, params, plan, req, outfd[1], relay_io, gw_io, &sig.stop_requested, &sig.stop_at_ms, &runs.next_id, uid);
    r.deny = deny.slice();
    r.servers = servers;
    const result = incarnations.run(&r, spawn.pid);
    deny.endCell(id, ledger, mon.nowMs()); // the cell's summary before its end entry
    serverstart.endAll(srv_ctx, servers, &deny, r.host.done); // before the model cell's end entry (SV-05)
    keep_layer = incarnations.finish(&r, client, rid, req.v, result); // file.capture (SN-04), cell.end, then the client (OV-12)
}

/// Starts the cell's worker (02-cells sec. 3); on failure, stops the cgroup and answers the client
/// that the cell could not be built.
fn startWorker(arena: std.mem.Allocator, params: worker.Params, cell: *linux.cgroup.Cell, id: u64, req: abi.RunArgs, sock: [:0]const u8, plan: profile_caps.Plan, out_write: l.fd_t, is_fork: bool, client: l.fd_t, ledger: *Ledger) ?worker.Spawn {
    return worker.start(arena, params, cell, id, req.argv, sock, plan, out_write, is_fork) catch |err| {
        std.debug.print("zcored: cell {d} spawn: {s}\n", .{ id, @errorName(err) });
        cell.kill(arena);
        buildFailed(arena, client, req.id, ledger, id, null);
        return null;
    };
}

/// A model cell's server cells and gateway (08-models sec. 1, MP-07): the servers first, since the
/// gateway is told their sockets. Neither for a cell without a `model` capability.
fn startModel(arena: std.mem.Allocator, cfg: Config, plan: profile_caps.Plan, tables: *caps.Tables, cell_id: abi.cap.CellId, listen: l.fd_t, srv_ctx: serverstart.Ctx) struct { []serverstart.Server, ?gatewaystart.Gateway } {
    defer if (listen >= 0) {
        _ = l.close(listen); // the daemon's copy; the gateway has its own
    };
    if (plan.model_caps == 0) return .{ &.{}, null };
    const servers = serverstart.startAll(srv_ctx, plan.model_roles);
    const budget = if (gwreport.budgetOf(tables, cell_id)) |b| b.* else abi.cap.Budget{};
    const locals = serverstart.localLines(arena, servers, cfg.subid_base);
    const setup = gatewaystart.Setup{ .roles = plan.model_roles, .budget = budget, .content = plan.model_content, .locals = locals };
    return .{ servers, gatewaystart.start(arena, cfg, setup, listen) };
}

/// The cell's per-cell listening socket (HD-01) and its path. Null (after a build failure) means
/// the socket could not be created and the run is refused.
const Sockets = struct { sock: [:0]const u8, listener: l.fd_t };

fn cellSocket(arena: std.mem.Allocator, cfg: Config, id: u64, cell: *linux.cgroup.Cell, client: l.fd_t, rid: u64, ledger: *Ledger) ?Sockets {
    const sock = cellsock.sockPath(arena, cfg.sock_path, id) catch {
        buildFailed(arena, client, rid, ledger, id, null);
        return null;
    };
    const listener = control.listen(sock) catch |err| {
        std.debug.print("zcored: cell {d} socket: {s}\n", .{ id, @errorName(err) });
        cell.kill(arena);
        buildFailed(arena, client, rid, ledger, id, null);
        return null;
    };
    // The cell is the intended client of its own socket (HD-01), but runs as a subordinate uid that
    // does not own this node (the capless daemon cannot chown it). Widen it to 0666 so the cell can
    // connect; `cellsock` then checks (SO_PEERCRED) that the peer is the cell's one mapped uid, so no
    // other host-local uid can impersonate the cell. The daemon attributes by the accepting socket,
    // never by a message (R-API-03); the run directory is owner-only in a release (SC-09).
    _ = l.fchmodat(l.AT.FDCWD, sock.ptr, 0o666);
    return .{ .sock = sock, .listener = listener };
}

/// The cell's output pipe, CLOEXEC on both ends. Null (after a build failure): the run is refused.
fn outputPipe(arena: std.mem.Allocator, client: l.fd_t, rid: u64, ledger: *Ledger, id: u64) ?[2]l.fd_t {
    var outfd: [2]l.fd_t = undefined;
    if (l.errno(l.pipe2(&outfd, .{ .CLOEXEC = true })) != .SUCCESS) {
        buildFailed(arena, client, rid, ledger, id, null);
        return null;
    }
    return outfd;
}

/// Hands the output pipe to the client (SP-05), closing the daemon's read copy (the write end stays
/// for a rollback rebuild). False (the cell stopped and reaped): the client went away.
fn handOff(arena: std.mem.Allocator, client: l.fd_t, rid: u64, id: u64, cell: *linux.cgroup.Cell, pid: l.pid_t, out_read: l.fd_t, ledger: *Ledger, cfg: Config, mounts: []const abi.Mount, back_end: abi.BackEnd, keep_layer: *bool) bool {
    if (!control.sendStart(arena, client, rid, id, out_read)) {
        _ = l.close(out_read);
        mon.stopCell(arena, cell, pid);
        mon.reap(pid);
        // The command may have run: what it wrote is captured before its layer goes (SN-11).
        const captured = capture_spawn.atEnd(arena, cfg, id, mounts, back_end, ledger, null, cell.capture);
        keep_layer.* = captured != .ok;
        if (captured == .ok) ledger.ended(id, .worker_failed);
        if (captured != .ok) ledger.endedAs(id, @import("endcause.zig").by_capture);
        return false;
    }
    _ = l.close(out_read);
    return true;
}

/// For a fork, gates the profile against the source cell (FK-02) and fills `fk`; builds the table
/// and view from the profile (CR-01), recording each grant (KV-04). Null: the run is refused.
fn prepareCaps(base: std.mem.Allocator, arena: std.mem.Allocator, cfg: Config, ledger: *Ledger, client: l.fd_t, rid: u64, cell_id: abi.cap.CellId, tables: *caps.Tables, req: abi.RunArgs, is_fork: bool, uid: u32, fk: *fork.Ctx) ?profile_caps.Plan {
    if (is_fork and !fork.preflight(arena, cfg, ledger, cell_id, req, uid, fk)) {
        buildFailed(arena, client, rid, ledger, cell_id.id, null);
        return null;
    }
    const plan = profile_caps.plan(base, arena, tables, cell_id, req.profile, cfg.secrets_dir, cfg.exec_rate) catch |err| {
        const why = if (err == error.Linked) execlink.linkReason(arena, req.profile) else null;
        buildFailed(arena, client, rid, ledger, cell_id.id, why);
        return null;
    };
    for (tables.cellRecords(cell_id)) |r| ledger.granted(r, 0, 0); // CR-03: each grant a ledger entry (KV-04)
    return plan;
}

/// The run prologue: the request's argument check, its admission under the daemon's cell cap,
/// which gives it its identifier (02-cells DL-22), and the ledger request entry; the requester's
/// uid is the kernel's (R-API-03). A fork takes its command from the profile (05-snapshots
/// sec. 6). False (after answering any error) means serve nothing.
fn accept(arena: std.mem.Allocator, client: l.fd_t, ledger: *Ledger, req: *abi.RunArgs, live: *runs.Live) bool {
    if (!validProfile(arena, client, req.id, req.profile)) return false;
    if (std.mem.eql(u8, req.op, "fork")) {
        if (!fork.requestArgs(arena, client, req)) return false;
    } else if (req.argv.len == 0) {
        control.sendErr(arena, client, req.id, .bad_message, "empty argument vector");
        return false;
    }
    const wake = l.eventfd(0, l.EFD.CLOEXEC | l.EFD.NONBLOCK); // a mail for the run's loop (CM-11)
    if (l.errno(wake) != .SUCCESS) {
        control.sendErr(arena, client, req.id, .unavailable, "no descriptor for the run");
        return false;
    }
    live.wake = @intCast(wake); // closed when the run leaves the table
    if (!runs.table.admit(live, served.cfg.max_cells, &runs.next_id)) {
        control.sendErr(arena, client, req.id, .unavailable, "the daemon's cells are at their cap");
        _ = l.close(live.wake);
        return false;
    }
    var profile_hash: [abi.entry_hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(req.profile, &profile_hash, .{});
    ledger.requested(.{ .cell = live.root, .parent = 0, .profile = profile_hash, .uid = live.uid }, req.argv[0]);
    return true;
}

/// Validates the run's profile (CA-04, SP-02); an empty profile is a valid no-rights cell.
/// False (after answering `invalid_profile` with the offending line and reason, or `unavailable`
/// if validation itself could not run) means refuse the run before any cell is built (EP-02).
fn validProfile(arena: std.mem.Allocator, client: l.fd_t, rid: u64, source: []const u8) bool {
    if (source.len == 0) return true;
    // The ZON validator needs a NUL-terminated source; the frame's bytes are not, so copy them.
    const z = arena.allocSentinel(u8, source.len, 0) catch {
        control.sendErr(arena, client, rid, .unavailable, "out of memory");
        return false;
    };
    @memcpy(z, source);
    const result = abi.validateProfile(arena, z) catch {
        control.sendErr(arena, client, rid, .unavailable, "profile validation failed");
        return false;
    };
    switch (result) {
        .ok => return true,
        .refused => |r| {
            var buf: [256]u8 = undefined;
            const detail = std.fmt.bufPrint(&buf, "line {d}: {s}", .{ r.line, r.reason }) catch r.reason;
            control.sendErr(arena, client, rid, .invalid_profile, detail);
            return false;
        },
    }
}

/// Answers a run whose cell could not be built (SP-03), with `why` when it is known (EX-10). The
/// end is ledgered (append, sync) before the client is told, so no acknowledged state outlives
/// the ledger (OV-12/CL-06), as on the normal end path.
fn buildFailed(arena: std.mem.Allocator, client: l.fd_t, rid: u64, ledger: *Ledger, id: u64, why: ?[]const u8) void {
    ledger.ended(id, .worker_failed);
    control.sendErr(arena, client, rid, .unavailable, why orelse "cell could not be built");
}

test {
    _ = @import("caps.zig");
    _ = @import("render.zig");
    _ = @import("cellsock.zig");
    _ = @import("control.zig");
    _ = @import("revoke.zig");
    _ = @import("snap.zig");
    _ = @import("rollback.zig");
    _ = @import("fork.zig");
    _ = @import("mergeop.zig");
    _ = @import("mergerevert.zig");
    _ = @import("mergestore.zig");
    _ = @import("relaystart.zig");
    _ = @import("gatewaystart.zig");
    _ = @import("serverstart.zig");
    _ = @import("gatewayreport.zig");
    _ = @import("relay.zig");
    _ = @import("resolver.zig");
    _ = @import("denylog.zig");
    _ = @import("incarnations.zig");
    _ = @import("backend.zig");
    _ = @import("monitor.zig");
    _ = @import("endcause.zig");
    _ = @import("profile_caps.zig");
    _ = @import("spawn.zig");
    _ = @import("config.zig");
    _ = @import("denials.zig");
    _ = @import("denyrate.zig");
    _ = @import("denyset.zig");
    _ = @import("stream.zig");
    _ = @import("recover.zig");
    _ = @import("stream_test.zig");
    _ = @import("replay_equality_test.zig");
    _ = @import("recovery_test.zig");
    _ = @import("runs_test.zig");
    _ = @import("conn_test.zig");
    _ = @import("failclosed_test.zig");
    _ = @import("startup.zig");
    _ = @import("layerctl.zig");
    _ = @import("ledger_test.zig");
    _ = @import("replay_test.zig");
    _ = @import("keys.zig");
    _ = @import("subids_test.zig");
    _ = @import("capture_spawn.zig");
    _ = @import("httptls.zig");
    _ = @import("secrets.zig");
}

//! The ledger the daemon starts with, or no daemon (04-ledger LE-10), what its halt does to the
//! cells (LE-09), and its signals.

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const Config = @import("config.zig").Config;
const Ledger = @import("ledger.zig").Ledger;
const keys = @import("keys.zig");
const mon = @import("monitor.zig");
const l = std.os.linux;

/// The daemon's cgroup subtree, kept for the halt; set once, before the ledger is opened.
var subtree: []const u8 = "";

fn freezeCells() void {
    var buf: [4096]u8 = undefined;
    var arena = std.heap.FixedBufferAllocator.init(&buf); // a halt may be for want of memory
    linux.cgroup.freezeAll(arena.allocator(), subtree, true);
}

/// Opens the ledger with the host keys (04-ledger sec. 6): the seed under the keys directory,
/// the key pairs that sign a segment seal, and the host identifier every entry carries. Without
/// keys or a host stream the daemon logs one line naming the directory and exits (LE-10).
pub fn openLedger(base: std.mem.Allocator, cfg: Config, cells: []const u8, back_end: abi.BackEnd) Ledger {
    subtree = cells;
    const host = keys.loadOrCreate(cfg.keys_dir) catch |err| refuse("host keys", cfg.keys_dir, err);
    const models = @import("modelsconf.zig").atStart(cfg.models_conf);
    var ledger = Ledger.init(base, cfg.ledger_dir, host.host_id, host.keys, host.key_id, back_end, models) catch |err|
        refuse("ledger", cfg.ledger_dir, err);
    ledger.on_halt = freezeCells;
    return ledger;
}

/// Stops the cgroups of the cells a prior daemon left in flight (OV-13), then thaws what a halt
/// left frozen, so that no new cell starts frozen (LE-09).
pub fn reapLeft(base: std.mem.Allocator, cells: []const u8, ids: []const u64) void {
    for (ids) |id| {
        linux.cgroup.Cell.reap(base, cells, id);
        std.debug.print("zcored: stopped in-flight cell {d} from a prior run (OV-13)\n", .{id});
    }
    linux.cgroup.freezeAll(base, cells, false);
}

fn refuse(what: []const u8, dir: []const u8, err: anyerror) noreturn {
    std.debug.print("zcored: error: {s} in {s}: {s}; not starting\n", .{ what, dir, @errorName(err) });
    std.process.exit(1);
}

/// Set by the stop signal handler (SIGTERM/SIGINT); the accept loop sees it and shuts down
/// cleanly, sealing the open segments (LS-01), a signal-safe flag the loop acts on.
pub var stop_requested = std.atomic.Value(bool).init(false);
pub var stop_at_ms = std.atomic.Value(i64).init(0); // when it arrived: the capture's deadline (US-04)

fn onStop(_: l.SIG) callconv(.c) void {
    if (!stop_requested.load(.seq_cst)) stop_at_ms.store(mon.nowMs(), .seq_cst); // clock_gettime: signal-safe
    stop_requested.store(true, .seq_cst);
}

/// The interval timer (SIGALRM, ~1 Hz) interrupts `accept4`/`poll` for `ledger.tick` (LS-01).
fn onTick(_: l.SIG) callconv(.c) void {}

/// Installs the daemon's signal handlers. No handler sets `SA_RESTART`, so a signal makes the
/// blocking `accept4` and `poll` return `EINTR`: a stop signal ends the accept loop (which seals
/// the open segments), and SIGALRM lets it run `ledger.tick`. SIGPIPE is ignored so a client that
/// closes mid-stream cannot kill the daemon. The interval timer is armed later (`armTick`), so
/// startup IO (keys, ledger open, reconcile) is never interrupted.
pub fn installSignals() void {
    const ign = l.Sigaction{ .handler = .{ .handler = l.SIG.IGN }, .mask = l.sigemptyset(), .flags = 0 };
    _ = l.sigaction(l.SIG.PIPE, &ign, null);
    const on_stop = l.Sigaction{ .handler = .{ .handler = onStop }, .mask = l.sigemptyset(), .flags = 0 };
    _ = l.sigaction(l.SIG.TERM, &on_stop, null);
    _ = l.sigaction(l.SIG.INT, &on_stop, null);
    const on_tick = l.Sigaction{ .handler = .{ .handler = onTick }, .mask = l.sigemptyset(), .flags = 0 };
    _ = l.sigaction(l.SIG.ALRM, &on_tick, null);
}

/// Arms the 1 s interval timer (SIGALRM) that drives `ledger.tick` for LS-01's 60 s seal trigger.
/// Armed once the daemon is about to serve; the blocking frame and durability IO retry on `EINTR`.
pub fn armTick() void {
    const every = l.itimerspec{ .it_interval = .{ .sec = 1, .nsec = 0 }, .it_value = .{ .sec = 1, .nsec = 0 } };
    _ = l.setitimer(@backingInt(l.ITIMER.REAL), &every, null);
}

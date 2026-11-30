//! The cell life-cycle ledger (R-CELL-04, 04-ledger). Every cell requested, started and ended, and
//! every refused derivation, passes through this one interface, which writes entries to on-disk
//! hash-chained streams (`stream.zig`, LC-01): a host stream and one per cell (sec. 3), the entry
//! form `abi`'s (sec. 2). A segment is sealed with the host key pair (sec. 4) on its cell's end, at
//! 4 MiB, 60 s after its first unsealed entry, and on daemon stop (LS-01); a cell seal is mirrored
//! on the host stream (LC-02). On start the daemon reconciles with a prior crash (`reconcile`,
//! OV-13) and never reuses a cell id (OV-11). A write that fails halts the daemon (LE-09), and
//! without keys and a host stream there is no ledger (LE-10); in a test build alone a default
//! `Ledger{}` writes nothing and prints its entries as lines (07-security TH-01).

const std = @import("std");
const abi = @import("abi");
const Stream = @import("stream.zig").Stream;
const recover = @import("recover.zig");
const endcause = @import("endcause.zig");
const clock = @import("ledgerclock.zig");
const files = @import("ledgerfiles.zig");
const test_build = @import("builtin").is_test;

/// What a `cell.request` needs that is not in the kind: the cell's identity (LE-04). The
/// profile hash is the SHA-256 of the cell's `cell.zon` (sec. 2, `profile`).
pub const CellInfo = struct {
    cell: u64,
    parent: u64 = 0,
    profile: [abi.entry_hash_len]u8,
    /// The requester's user id (`SO_PEERCRED`), kept so a later op that names this cell can check
    /// the caller is its requester (SP-10, MG-02); carried in `cell.request`'s `handle` field.
    uid: u32 = 0,
};

/// The longest command string kept in a `cell.request`'s detail; a longer path is truncated.
const max_command_detail = 256;

pub const Ledger = struct {
    gpa: std.mem.Allocator = undefined,
    /// Whether this ledger writes. Only a test build has the choice; any other ledger does.
    live: if (test_build) bool else void = if (test_build) false else {},
    root: []const u8 = "",
    host_id: [16]u8 = std.mem.zeroes([16]u8),
    /// The host key pair that signs seals, and the id a seal names (sec. 4/6).
    keys: abi.SealKeys = undefined,
    key_id: u32 = 0,
    /// What a halt does before the daemon exits: it freezes every cell (LE-09).
    on_halt: ?*const fn () void = null,
    /// Whether the last append reached stable storage (LE-05); a caller that answers on it clears it.
    last_ok: bool = false,
    /// The hash of the last entry written on a cell stream.
    last_cell_hash: [abi.entry_hash_len]u8 = @splat(0),
    host: Stream = undefined,
    cells: std.AutoHashMapUnmanaged(u64, Stream) = .empty,

    pub const InitError = error{NoHostStream};

    /// Whether the ledger writes (TH-01).
    pub fn recording(self: *const Ledger) bool {
        if (test_build) return self.live;
        return true;
    }

    /// Opens the ledger under `root` (sec. 3), records `host.start` and the public keys;
    /// `seal_keys` and `key_id` sign every seal. Without a host stream there is none (LE-10).
    pub fn init(gpa: std.mem.Allocator, root: []const u8, host_id: [16]u8, seal_keys: abi.SealKeys, key_id: u32, back_end: abi.BackEnd, models: [abi.entry_hash_len]u8) InitError!Ledger {
        var self = Ledger{ .gpa = gpa, .root = root, .host_id = host_id, .keys = seal_keys, .key_id = key_id };
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const host_dir = std.fmt.bufPrintSentinel(&buf, "{s}/host", .{root}, 0) catch
            return error.NoHostStream;
        self.host = Stream.open(gpa, host_dir, 0, seal_keys.pub_keys()) catch |err| {
            warn("host stream", err);
            return error.NoHostStream;
        };
        if (test_build) self.live = true;
        // A crash may have left the host segment with an unsealed tail (`Stream.open` recovers it);
        // start its 60 s timer now so the restart seals it within the minute (LS-01).
        if (!self.host.isEmpty()) self.host.first_ms = clock.monoMs();
        // `host.start` names the snapshot back end probed (SB-01) and, as its content, the hash of the
        // host configuration the daemon started with (08-models MM-05).
        var start = self.blank(.host_start, 0, 0);
        start.detail = back_end.name();
        start.content = models;
        self.record(&self.host, start, "host.start", false);
        // Record the public keys on the host stream (a `host.key` entry, sec. 6): a verifier holds
        // them to the ones it expects (LV-03). The private seed never appears (LK-02).
        var e = self.blank(.host_key, 0, 0);
        e.handle = key_id;
        const pub_bytes = abi.pubKeysToBytes(seal_keys.pub_keys());
        e.detail = &pub_bytes;
        self.record(&self.host, e, "host.key", false);
        return self;
    }

    /// A write the record needs has failed (LE-09): every cell is frozen, one line says what
    /// failed, and the daemon exits. Nothing is answered.
    pub fn halt(self: *const Ledger, what: []const u8, err: anyerror) noreturn {
        if (self.on_halt) |freeze| freeze();
        std.debug.print("zcored: error: ledger {s}: {s}; halting\n", .{ what, @errorName(err) });
        std.process.exit(74);
    }

    /// Records `host.stop`, seals every still-open cell segment and then the host segment (the
    /// daemon-stop trigger of LS-01), and closes the streams. A restart recovers across the
    /// sealed segments and begins the next one (`Stream.open`).
    pub fn deinit(self: *Ledger) void {
        if (!self.recording()) return;
        var it = self.cells.valueIterator();
        while (it.next()) |s| {
            self.sealCell(s);
            s.close();
        }
        self.cells.deinit(self.gpa);
        self.record(&self.host, self.blank(.host_stop, 0, 0), "host.stop", false);
        // Seal the host segment last, so `host.stop` and every `host.seal` are inside it; the
        // daemon is exiting, so it is not rolled. Unlike a cell seal, a host seal is not mirrored
        // (LC-02 is for cell segments).
        _ = self.sealMirror(&self.host, false);
        self.host.close();
        self.* = undefined;
    }

    /// On start, reconciles with a prior daemon that may have crashed (OV-13): each cell of every
    /// run it served (`recover.inflightRuns`, DL-26) without a `cell.end` is ended (cause `restart`),
    /// sealed and returned in `inflight` for its cgroup to be stopped. Returns the highest id + 1.
    pub fn reconcile(self: *Ledger, inflight: *recover.Inflight) u64 {
        inflight.n = 0;
        if (!self.recording()) return 1;
        const max_id = recover.highestCellId(self.root);
        if (max_id == 0) return 1;
        recover.inflightRuns(self.gpa, self.root, max_id, inflight);
        for (inflight.slice()) |id| self.endInflight(id);
        return max_id + 1;
    }

    /// Ends an in-flight cell's segment on restart (OV-13): a failed `cell.end` (cause `restart`),
    /// then seals the segment and mirrors it on the host (LC-02), so every started cell has a
    /// recorded, sealed end even across a crash.
    fn endInflight(self: *Ledger, id: u64) void {
        var s = self.reopen(id) catch |err| return self.notReopened("reconcile open", err);
        var e = blankFor(self.host_id, .cell_end, id, 0);
        e.outcome = .failed;
        e.detail = "restart"; // the daemon restarted without seeing this cell end (OV-13)
        self.record(&s, e, "cell.end(restart)", true);
        self.sealCell(&s);
        s.close();
    }

    /// Opens cell `id`'s closed stream; a sealed stream opens in a new segment (LS-04).
    fn reopen(self: *Ledger, id: u64) !Stream {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const dir = try std.fmt.bufPrintSentinel(&buf, "{s}/cells/{d}", .{ self.root, id }, 0);
        return Stream.open(self.gpa, dir, id, self.keys.pub_keys());
    }

    /// A cell's stream that did not open again: one that fails verification is left as it is,
    /// its cell stopped (LE-07); anything else is a write that cannot be made (LE-09).
    fn notReopened(self: *const Ledger, what: []const u8, err: anyerror) void {
        if (err != error.Chain) self.halt(what, err);
        warn(what, err);
    }

    /// A merge entry of an ended cell, on its own stream: one sealed, mirrored segment (LS-06).
    fn appendEnded(self: *Ledger, e: abi.LedgerEntry, what: []const u8) void {
        if (!recover.hasStream(self.root, e.cell)) return;
        var s = self.reopen(e.cell) catch |err| return self.notReopened(what, err);
        defer s.close();
        self.record(&s, e, what, true);
        self.sealCell(&s);
    }

    /// A cell has been requested and its identity assigned, before it is built: opens the
    /// cell's stream and records `cell.request` (the first entry of the stream, LC-03).
    pub fn requested(self: *Ledger, info: CellInfo, command: []const u8) void {
        if (!self.recording()) {
            line("cell.request id={d} command={s}", .{ info.cell, command });
            return;
        }
        // A second request for the same id (never today: ids are unique) would leak the first
        // stream's descriptor; close it first.
        if (self.cells.fetchRemove(info.cell)) |kv| {
            var old = kv.value;
            old.close();
        }
        var s = self.reopen(info.cell) catch |err| self.halt("cell stream", err);
        var e = blankFor(self.host_id, .cell_request, info.cell, info.parent);
        e.profile = info.profile;
        e.handle = info.uid; // the requester's uid, for the SP-10/MG-02 check of a later op
        e.detail = command[0..@min(command.len, max_command_detail)];
        self.record(&s, e, "cell.request", true);
        self.cells.put(self.gpa, info.cell, s) catch |err| self.halt("cell map", err);
    }

    /// The worker has been started for the cell.
    pub fn started(self: *Ledger, id: u64, worker_pid: i32) void {
        if (!self.recording()) return line("cell.start id={d} worker={d}", .{ id, worker_pid });
        var buf: [32]u8 = undefined;
        self.appendCell(id, .cell_start, .allowed, std.mem.zeroes([abi.entry_hash_len]u8), std.fmt.bufPrint(&buf, "worker={d}", .{worker_pid}) catch "");
    }

    /// The cell has ended (`result` says how): records `cell.end` with the cause and closes its stream.
    pub fn ended(self: *Ledger, id: u64, result: abi.RunResult) void {
        var buf: [32]u8 = undefined;
        self.endedAs(id, endcause.of(result, false, &buf));
    }

    /// Records a cell's end with its cause (02-cells sec. 2; `stop:host`, US-04), then seals it.
    pub fn endedAs(self: *Ledger, id: u64, end: endcause.End) void {
        if (!self.recording()) return line("cell.end id={d} cause={s}", .{ id, end.cause });
        self.appendCell(id, .cell_end, end.outcome, std.mem.zeroes([abi.entry_hash_len]u8), end.cause);
        // The cell has ended: seal its segment (LS-01) with the host entry (LC-02), then close.
        if (self.cells.fetchRemove(id)) |kv| {
            var s = kv.value;
            self.sealCell(&s);
            s.close();
        }
    }

    /// Seals a cell's segment at its end (LS-01's cell-end trigger) and mirrors it on the host
    /// stream (LC-02); the cell is ending, so the segment is not rolled.
    fn sealCell(self: *Ledger, s: *Stream) void {
        _ = self.sealMirror(s, true);
    }

    /// Appends `entry` to `stream` with the LS-01 triggers: an empty segment's first entry starts
    /// its 60 s timer, 4 MiB seals and rolls (`is_cell` mirrors on the host, LC-02). Durable (OV-12).
    pub fn record(self: *Ledger, stream: *Stream, entry: abi.LedgerEntry, what: []const u8, is_cell: bool) void {
        const was_empty = stream.isEmpty();
        const a = stream.append(self.gpa, entry) catch |err| self.halt(what, err);
        if (is_cell) self.last_cell_hash = a.hash; // a merge's entry hash (05-snapshots MV-02)
        self.last_ok = true;
        if (was_empty) stream.first_ms = clock.monoMs();
        if (stream.full()) self.sealRoll(stream, is_cell);
    }

    /// Seals a full or timed-out segment and begins the next (LS-01's 4 MiB/60 s triggers),
    /// mirroring on the host (`is_cell`).
    fn sealRoll(self: *Ledger, stream: *Stream, is_cell: bool) void {
        if (self.sealMirror(stream, is_cell) == null) return;
        stream.roll() catch |err| self.halt("roll", err);
    }

    /// The 60 s seal trigger of LS-01, called about once a second: a stream whose first unsealed
    /// entry is `seal_after_ms` old is sealed and rolled, so the unsealed tail stays under 60 s.
    pub fn tick(self: *Ledger, now_ms: i64) void {
        if (!self.recording()) return;
        self.tickStream(&self.host, now_ms, false);
        var it = self.cells.valueIterator();
        while (it.next()) |s| self.tickStream(s, now_ms, true);
    }

    fn tickStream(self: *Ledger, s: *Stream, now_ms: i64, is_cell: bool) void {
        if (s.sealed or s.isEmpty() or s.first_ms == 0) return;
        if (now_ms - s.first_ms < seal_after_ms) return;
        self.sealRoll(s, is_cell);
    }

    /// Seals `s`'s open segment with the host key pair (sec. 4) and, if `mirror`, records it on the
    /// host stream (LC-02); clears the 60 s timer. Null if empty or already sealed.
    fn sealMirror(self: *Ledger, s: *Stream, mirror: bool) ?abi.Seal {
        if (s.sealed) return null;
        const seal = s.seal(self.keys, self.key_id) catch |err| {
            if (err != error.Empty) self.halt("seal", err);
            return null;
        };
        s.first_ms = 0;
        if (mirror) self.mirrorOnHost(seal);
        return seal;
    }

    /// Records a cell seal on the host stream (LC-02): a `host.seal` naming the sealed stream
    /// (`cell`), its segment (`handle`) and the seal's hash (`content`), chaining the cell's record.
    fn mirrorOnHost(self: *Ledger, seal: abi.Seal) void {
        var e = blankFor(self.host_id, .host_seal, seal.stream, 0);
        e.handle = seal.segment;
        e.content = abi.hashSeal(seal);
        self.record(&self.host, e, "host.seal", false);
    }

    /// A derivation refused as a widening (AT-02): a refused `cap.widen` on the requesting stream.
    pub fn widened(self: *Ledger, want: abi.cap.Record, source: abi.cap.Ref) void {
        if (!self.recording()) return line("cap.widen cell={d}:{d} type={s} source={d}:{d}#{d}", .{ want.cell.host, want.cell.id, @tagName(want.type), source.cell.host, source.cell.id, source.handle });
        var buf: [64]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "type={s} source={d}#{d}", .{ @tagName(want.type), source.cell.id, source.handle }) catch "";
        self.appendCell(want.cell.id, .cap_widen, .refused, std.mem.zeroes([abi.entry_hash_len]u8), detail);
    }

    /// Records a revocation on the holder cell's stream (RV-04, `cap.revoke`): the handle, how many
    /// records it took (it and its descendants), and the effect on the running cell.
    pub fn revoked(self: *Ledger, cell: u64, handle: u32, count: u32, effect: []const u8) void {
        if (!self.recording()) {
            line("cap.revoke cell={d} handle={d} revoked={d} effect={s}", .{ cell, handle, count, effect });
            return;
        }
        const s = self.cells.getPtr(cell) orelse return;
        var buf: [64]u8 = undefined;
        const detail = std.fmt.bufPrint(&buf, "revoked={d} effect={s}", .{ count, effect }) catch "";
        var e = blankFor(self.host_id, .cap_revoke, cell, 0);
        e.handle = handle;
        e.outcome = .allowed;
        e.detail = detail;
        self.record(s, e, "cap.revoke", true);
    }

    /// Records a new record (CR-03): `cap.grant`, naming the uid of a `zc grant` (`by`, else 0),
    /// or `cap.derive`, naming its source (LC-03). `above` is the holder's parent cell.
    pub fn granted(self: *Ledger, rec: abi.cap.Record, by: u32, above: u64) void {
        if (!self.recording()) return line("cap.grant cell={d} handle={d} type={s}", .{ rec.cell.id, rec.handle, @tagName(rec.type) });
        const s = self.cells.getPtr(rec.cell.id) orelse return;
        var buf: [abi.max_detail]u8 = undefined;
        const made = abi.encodeCapEntry(rec, by, &buf) catch |err| self.halt("cap.grant", err);
        var e = blankFor(self.host_id, made.kind, rec.cell.id, above);
        e.handle = rec.handle;
        e.detail = made.detail;
        self.record(s, e, @tagName(made.kind), true);
    }

    pub const captured = files.captured;
    pub const snapCreated = files.snapCreated;
    pub const rolledBack = files.rolledBack;
    pub const forked = files.forked;

    /// Appends an entry naming cell `id`: on its own stream while open, else on the host stream,
    /// and a merge of an ended cell on both (LS-06); `content` is the content hash, zero for none
    /// (MG-08, ML-02).
    pub fn appendCell(self: *Ledger, id: u64, kind: abi.LedgerKind, outcome: abi.LedgerOutcome, content: [abi.entry_hash_len]u8, detail: []const u8) void {
        const cell_stream = self.cells.getPtr(id);
        const s = cell_stream orelse (if (self.recording()) &self.host else return);
        var e = blankFor(self.host_id, kind, id, 0);
        e.outcome = outcome;
        e.content = content;
        e.detail = detail;
        const merge = switch (kind) {
            .merge_show, .merge_approve, .merge_result, .merge_revert, .merge_refuse => true,
            else => false,
        };
        if (cell_stream == null and merge) self.appendEnded(e, @tagName(kind));
        self.record(s, e, @tagName(kind), cell_stream != null);
    }

    /// Records a relay event the capless relay reported (06-network sec. 5, 7; SC-06): `handle` is
    /// the capability (0 = none, a denial that matched none); `detail` the relay's opaque payload.
    pub fn netEvent(self: *Ledger, cell: u64, kind: abi.LedgerKind, outcome: abi.LedgerOutcome, handle: u32, detail: []const u8) void {
        if (!self.recording()) return line("{s} cell={d} handle={d} detail={d}B", .{ @tagName(kind), cell, handle, detail.len });
        const s = self.cells.getPtr(cell) orelse return;
        var e = blankFor(self.host_id, kind, cell, 0);
        e.handle = handle;
        e.outcome = outcome;
        e.detail = detail;
        self.record(s, e, @tagName(kind), true);
    }

    fn blank(self: *Ledger, kind: abi.LedgerKind, cell: u64, parent: u64) abi.LedgerEntry {
        return blankFor(self.host_id, kind, cell, parent);
    }
};

/// A ledger entry with the common fields set (LE-04) and the time read once (OV-11); the caller
/// sets the kind-specific `detail`, `outcome`, `profile` and `content`. `seq` and `prev` are the
/// stream's (set by `append`).
pub fn blankFor(host_id: [16]u8, kind: abi.LedgerKind, cell: u64, parent: u64) abi.LedgerEntry {
    const t = clock.nowNs();
    return .{ .kind = kind, .seq = 0, .time = t, .host = host_id, .cell = cell, .parent = parent };
}

/// The 60 s trigger of LS-01. The daemon polls the ledger about once a second (its `SIGALRM`
/// interval timer while idle, and its monitor loop during a run), so a segment is sealed once its
/// first unsealed entry is 59 s old; the unsealed tail is then at most 60 s old, as LS-01 requires.
const seal_after_ms: i64 = 59_000;

fn warn(what: []const u8, err: anyerror) void {
    std.debug.print("zcored: ledger {s}: {s}\n", .{ what, @errorName(err) });
}

pub fn line(comptime fmt: []const u8, args: anytype) void {
    std.debug.print("zcored: " ++ fmt ++ "\n", args);
}

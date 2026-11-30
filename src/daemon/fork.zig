//! Forking a cell from a snapshot (05-snapshots sec. 6). `zc fork <cell> <snapshot>` makes a new
//! cell -- a sibling of the source (same parent, a new id, its own stream, FK-01) -- whose file
//! state is the snapshot and whose capabilities are the source's, unchanged or narrowed by the
//! requester's profile; a capability the source lacks is refused (FK-02, AT-02).
//!
//! The source cell may have ended, so its capability records are read from its ledger stream and
//! replayed (`caps.replay`, KV-04). This module is the fork-time gate: every capability the
//! forked profile asks for must be a subset of some live source record (03-capabilities sec. 6,
//! `attenuates`). The forked cell then holds those capabilities as its own grants on its own
//! stream -- a fork is an independent sibling, not a sub-cell of the source, so there is no
//! ongoing derivation link by which the source could revoke them; the subset check is FK-02's
//! "the same or narrower" for capability records. A record that widens is refused with a
//! `cap.widen` entry and the fork does not start. The snapshot is materialized into the new
//! cell's upper directories by the `restore` worker before the build (FK-03, the shared
//! `from_snapshot` path), and the stream opens with `snap.fork` naming the source (FK-03).

const std = @import("std");
const execrecord = @import("execrecord.zig");
const abi = @import("abi");
const cap = abi.cap;
const caps = @import("caps.zig");
const recover = @import("recover.zig");
const control = @import("control.zig");
const rollback = @import("rollback.zig");
const Ledger = @import("ledger.zig").Ledger;
const Config = @import("config.zig").Config;
const l = std.os.linux;

pub const Error = error{ Widening, SnapshotNotFound, NotRequester, Ungateable } || caps.Tables.IssueError;

// --- The daemon's fork entry points (called by `serve`, `main.zig`) ----------------------

/// Validates a `fork` request's own fields and takes the forked cell's command from its profile
/// (which `validProfile` has already validated). False (after answering the error) refuses it.
pub fn requestArgs(arena: std.mem.Allocator, client: l.fd_t, req: *abi.RunArgs) bool {
    if (req.source == 0)
        return reject(arena, client, req.id, .not_found, "fork: no source cell");
    if (req.snapshot.len != 2 * abi.entry_hash_len or !isHex(req.snapshot))
        return reject(arena, client, req.id, .bad_message, "fork: bad snapshot id");
    if (req.profile.len == 0)
        return reject(arena, client, req.id, .invalid_profile, "fork: a profile is required");
    const profile = parseProfileZ(arena, req.profile) orelse
        return reject(arena, client, req.id, .invalid_profile, "fork: profile");
    if (profile.command.len == 0)
        return reject(arena, client, req.id, .invalid_profile, "fork: empty command");
    req.argv = profile.command; // the forked cell runs its profile's command
    return true;
}

/// What `preflight` learns and `build` needs: the decoded snapshot id and the source
/// `snap.create` seq for the `snap.fork` entry.
pub const Ctx = struct { snapshot: [abi.entry_hash_len]u8 = undefined, source_seq: u64 = 0 };

/// Checks the caller is the source's requester (SP-10, MG-02) and gates the fork against the
/// source cell (FK-02), filling `ctx` (the snapshot id and the source seq). False (after recording
/// any `cap.widen`) refuses the fork before anything is built: `accept` wrote `cell.request`, a
/// refusal is ended by `buildFailed`.
pub fn preflight(arena: std.mem.Allocator, cfg: Config, led: *Ledger, new_cell: cap.CellId, req: abi.RunArgs, caller_uid: u32, ctx: *Ctx) bool {
    _ = std.fmt.hexToBytes(&ctx.snapshot, req.snapshot) catch return false;
    const profile = parseProfileZ(arena, req.profile) orelse return false;
    ctx.source_seq = prepare(arena, cfg.ledger_dir, new_cell, req.source, caller_uid, profile, req.profile, ctx.snapshot, led) catch |err| {
        std.debug.print("zcored: fork of cell {d} refused: {s}\n", .{ req.source, @errorName(err) });
        return false;
    };
    return true;
}

/// Materializes the snapshot into the new cell's upper directories and opens its stream with
/// `snap.fork` (FK-03), before the build. False (the restore worker failed) means the caller
/// kills the cell and ends it.
pub fn build(arena: std.mem.Allocator, cfg: Config, led: *Ledger, new_id: u64, source: u64, ctx: Ctx, mounts: []const abi.Mount, layer: rollback.Layer) bool {
    if (!rollback.materialize(arena, cfg, new_id, ctx.snapshot, mounts, layer)) return false;
    led.forked(new_id, source, ctx.source_seq, ctx.snapshot);
    return true;
}

fn reject(arena: std.mem.Allocator, client: l.fd_t, rid: u64, code: abi.wire.Code, detail: []const u8) bool {
    control.sendErr(arena, client, rid, code, detail);
    return false;
}

/// Parses an already-validated profile (CA-04); null on a parse or memory failure.
fn parseProfileZ(arena: std.mem.Allocator, source: []const u8) ?abi.Profile {
    const z = arena.allocSentinel(u8, source.len, 0) catch return null;
    @memcpy(z, source);
    return abi.parseProfile(arena, arena, z) catch null;
}

fn isHex(s: []const u8) bool {
    for (s) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

/// Prepares a fork of `source_id` to `new_cell` from `snapshot` under `profile` (FK-01 to FK-03).
/// Checks that `caller_uid` is the source cell's requester (SP-10, MG-02) before anything else, so
/// a client cannot fork a cell it did not request and inherit its file state and capabilities.
/// Replays the source cell's ledger stream to its capability table (KV-04), gates the profile's
/// capabilities against it (`gate`; a widening is refused), and returns the `seq` of the source's
/// `snap.create` that named the snapshot, for the `snap.fork` entry. Refuses a snapshot that is
/// not a `snap.create` of the source cell (`SnapshotNotFound`). On a refusal nothing is built; a
/// widening record's `cap.widen` is already recorded. Reads the ledger only; the entries borrow `arena`.
///
/// `memfd_exec` is no capability record, and of a cell's profile the ledger keeps the SHA-256
/// only (`cell.request`): a fork has it only when `text`, its profile as sent, is the source's
/// own, byte for byte, and is refused as a widening otherwise (FK-02, EX-09).
///
/// The gate is against the source's capabilities as the ledger replays them now: for a top-level
/// cell with no later grants, that is its capabilities at the snapshot; a capability granted to the
/// source after the snapshot is inheritable by a fork of an older snapshot (the sibling takes the
/// source's current rights). Defensible under the sibling model; recorded as a decision.
pub fn prepare(arena: std.mem.Allocator, ledger_root: []const u8, new_cell: cap.CellId, source_id: u64, caller_uid: u32, profile: abi.Profile, text: []const u8, snapshot: [abi.entry_hash_len]u8, led: *Ledger) Error!u64 {
    var entries: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
    recover.loadEntries(arena, ledger_root, source_id, &entries);
    // SP-10 / MG-02: the caller must be the source cell's requester. The requester's uid is the
    // `handle` of its `cell.request` entry (recorded from `SO_PEERCRED`); a source with no such
    // entry (it never existed) has no requester and cannot be forked.
    if (!requesterIs(entries.items, caller_uid)) return error.NotRequester;
    var source = try caps.replay(arena, entries.items, new_cell.host);
    const source_cell = cap.CellId{ .host = new_cell.host, .id = source_id };
    try gate(&source, source_cell, new_cell, profile, led);
    if (profile.memfd_exec) {
        var asked: [abi.entry_hash_len]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(text, &asked, .{});
        for (entries.items) |e| {
            if (e.kind == .cell_request and std.mem.eql(u8, &e.profile, &asked)) break;
        } else return error.Widening;
    }
    for (entries.items) |e| {
        if (e.kind == .snap_create and std.mem.eql(u8, &e.content, &snapshot)) return e.seq;
    }
    return error.SnapshotNotFound;
}

/// Whether the cell's `cell.request` names `caller_uid` as its requester (SP-10, MG-02). A stream
/// with no `cell.request` (an absent cell) has no requester and is refused. Shared with `merge`.
pub fn requesterIs(entries: []const abi.LedgerEntry, caller_uid: u32) bool {
    for (entries) |e| {
        if (e.kind == .cell_request) return e.handle == caller_uid;
    }
    return false;
}

/// Checks that every `path` and `exec` capability the forked profile declares is a subset of
/// some live record of the source cell (FK-02). Returns on success; on the first capability the
/// source does not cover, appends a `cap.widen` entry naming the requested record and refuses the
/// fork (AT-02), so nothing is built. The requested records are shaped exactly as
/// `profile_caps.issue` shapes the forked cell's own records, so a profile equal to the source's
/// passes unchanged and a narrower one passes narrowed.
pub fn gate(source: *caps.Tables, source_cell: cap.CellId, new_cell: cap.CellId, profile: abi.Profile, led: *Ledger) Error!void {
    for (profile.paths) |p| {
        var rights = cap.RightSet.empty;
        for (p.rights) |r| rights.insert(switch (r) {
            .read => .read,
            .write => .write,
            .exec => .exec,
        });
        try require(source, source_cell, led, .{
            .cell = new_cell,
            .handle = 0,
            .type = .path,
            .resource = .{ .path = p.tree },
            .rights = rights,
            .origin = .profile,
            .strict = p.strict,
        });
    }
    for (profile.exec) |e| {
        const hash = execrecord.pinOf(e.path, e.sha256) catch return error.Ungateable;
        try require(source, source_cell, led, .{
            .cell = new_cell,
            .handle = 0,
            .type = .exec,
            .resource = .{ .exec = .{ .path = e.path, .hash = hash, .args = e.args } },
            .rights = cap.RightSet.initOne(.run),
            .origin = .profile,
        });
    }
    // Fail closed: this gate and `profile_caps.issue` cover only `path`/`exec` today. A profile
    // that declares `net`/`secret`/`model`/`spawn` capabilities is refused, not silently granted
    // ungated once their issuance lands; whoever wires their issuance adds their gating here too.
    // A fork names its hashes: a fill here and again at issue could read two files (EX-07).
    const others = profile.net.len != 0 or profile.secrets.len != 0 or profile.models.len != 0;
    if (profile.fill_hashes or others or profile.spawn != null)
        return error.Ungateable;
}

/// Requires `requested` to be a subset of some live source record (sec. 6); otherwise records a
/// `cap.widen` and refuses (AT-02).
fn require(source: *caps.Tables, source_cell: cap.CellId, led: *Ledger, requested: cap.Record) Error!void {
    for (source.cellRecords(source_cell)) |sr| {
        if (sr.state == .live and cap.attenuates(sr, requested)) return;
    }
    led.widened(requested, .{ .cell = source_cell, .handle = 0 });
    return error.Widening;
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;
const host_n: u64 = 1;
const t_src = cap.CellId{ .host = host_n, .id = 1 };
const t_new = cap.CellId{ .host = host_n, .id = 2 };

var sink: Ledger = .{};

fn pathRec(cell: cap.CellId, tree: []const u8, rights: cap.RightSet) cap.Record {
    return .{ .cell = cell, .handle = 0, .type = .path, .resource = .{ .path = tree }, .rights = rights, .origin = .profile };
}

/// Parses a test profile with `body` capability entries (a NUL-terminated copy, as the parser
/// needs), the command fixed so it validates.
fn forkProfile(arena: std.mem.Allocator, comptime body: []const u8) !abi.Profile {
    const src = ".{\n.version=1,\n.name=\"f\",\n.command=.{\"/usr/bin/sh\"},\n" ++ body ++ "\n}";
    const z = try arena.allocSentinel(u8, src.len, 0);
    @memcpy(z, src);
    return abi.parseProfile(arena, arena, z);
}

test "gate passes a profile equal to the source (unchanged capabilities, FK-02)" {
    var arena_s = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_s.deinit();
    const arena = arena_s.allocator();
    var source = caps.Tables.init(arena);
    _ = try source.issue(pathRec(t_src, "/srv/project", cap.RightSet.initMany(&.{ .read, .write })));
    const profile = try forkProfile(arena, ".paths=.{.{.tree=\"/srv/project\",.rights=.{.read,.write}}},");
    try gate(&source, t_src, t_new, profile, &sink); // no widening
}

test "gate passes a narrower profile (attenuated capabilities)" {
    var arena_s = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_s.deinit();
    const arena = arena_s.allocator();
    var source = caps.Tables.init(arena);
    _ = try source.issue(pathRec(t_src, "/srv", cap.RightSet.initMany(&.{ .read, .write })));
    // A subtree of the source's tree, read only: a subset.
    const profile = try forkProfile(arena, ".paths=.{.{.tree=\"/srv/sub\",.rights=.{.read}}},");
    try gate(&source, t_src, t_new, profile, &sink);
}

test "gate refuses a widening the source does not cover (FK-02, AT-02)" {
    var arena_s = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_s.deinit();
    const arena = arena_s.allocator();
    var source = caps.Tables.init(arena);
    _ = try source.issue(pathRec(t_src, "/srv/project", cap.RightSet.initOne(.read)));
    // A tree outside the source's: refused.
    try testing.expectError(error.Widening, gate(&source, t_src, t_new, try forkProfile(arena, ".paths=.{.{.tree=\"/etc\",.rights=.{.read}}},"), &sink));
    // A rights widening (source is read only): refused.
    try testing.expectError(error.Widening, gate(&source, t_src, t_new, try forkProfile(arena, ".paths=.{.{.tree=\"/srv/project\",.rights=.{.read,.write}}},"), &sink));
}

test "gate refuses a profile declaring an ungated capability type (fail closed, L1)" {
    var arena_s = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_s.deinit();
    const arena = arena_s.allocator();
    var source = caps.Tables.init(arena);
    // A spawn capability is not gated yet: the fork is refused rather than granted it ungated.
    const p = try forkProfile(arena, ".spawn=.{.depth=1,.count=1},");
    try testing.expectError(error.Ungateable, gate(&source, t_src, t_new, p, &sink));
}

test "requesterIs matches only the recorded requester uid (MG-02)" {
    const mkReq = struct {
        fn f(uid: u32) abi.LedgerEntry {
            return .{ .kind = .cell_request, .seq = 0, .time = 0, .cell = 1, .handle = uid };
        }
    }.f;
    const entries = [_]abi.LedgerEntry{mkReq(1000)};
    try testing.expect(requesterIs(&entries, 1000));
    try testing.expect(!requesterIs(&entries, 1001));
    try testing.expect(!requesterIs(&.{}, 1000)); // an absent cell has no requester
}

test "a fork has memfd_exec only with the profile of a source that had it (FK-02, EX-09)" {
    const ledger_test = @import("ledger_test.zig");
    var arena_s = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_s.deinit();
    const arena = arena_s.allocator();
    var rbuf: [256]u8 = undefined;
    const root = ledger_test.tempRoot(&rbuf);
    defer for ([_][]const u8{ "/host", "/cells/1", "/cells/2", "/cells", "" }) |d|
        ledger_test.rmStreamDir(root, d);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(7)));
    const zero = ledger_test.zeroHash();
    var led = try Ledger.init(testing.allocator, root, @splat(0), keys, 1, .copy, zero);
    defer led.deinit();
    const head = ".{ .version = 1, .command = .{\"/usr/bin/sh\"}, .name = ";
    const plain = head ++ "\"a\" }";
    const holds = head ++ "\"b\", .memfd_exec = true }";
    const edited = head ++ "\"c\", .memfd_exec = true }";
    const snap: [abi.entry_hash_len]u8 = @splat(5);
    for ([_][]const u8{ plain, holds }, 1..) |source, id| {
        var hash: [abi.entry_hash_len]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(source, &hash, .{});
        led.requested(.{ .cell = id, .profile = hash, .uid = 1000 }, "/usr/bin/sh");
        led.snapCreated(id, snap, 0, 0, 0);
    }
    const cases = [_]struct { source: u64, profile: []const u8, forks: bool }{
        .{ .source = 1, .profile = plain, .forks = true },
        .{ .source = 1, .profile = holds, .forks = false }, // the source had none: a widening
        .{ .source = 2, .profile = holds, .forks = true }, // the source's own profile
        .{ .source = 2, .profile = plain, .forks = true }, // narrower: without it
        .{ .source = 2, .profile = edited, .forks = false }, // not provably the source's
    };
    const cfg = Config{ .worker_path = "/nonexistent", .ledger_dir = root };
    const hex = std.fmt.bytesToHex(snap, .lower);
    for (cases) |c| {
        var req = abi.RunArgs{ .v = 1, .id = 1, .op = "fork", .snapshot = &hex };
        req.source = c.source;
        req.profile = c.profile;
        var ctx: Ctx = .{};
        try testing.expectEqual(c.forks, preflight(arena, cfg, &led, t_new, req, 1000, &ctx));
    }
}

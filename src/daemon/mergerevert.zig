//! The daemon side of `zc merge CELL --revert HASH` (05-snapshots sec. 10). The daemon finds the
//! merge entry and its record (MV-04), refuses a revert that may not run (MV-07, MV-08, MV-15),
//! and hands `zc` each path's states, the last applied first, with a pre image's descriptor.
//! `zc`, as the requester, checks the host (MV-05) and restores it (MV-09): the daemon never
//! writes a host tree (MG-01). It records `merge.revert` naming the paths (MV-11), or
//! `merge.refuse` with the reason.

const std = @import("std");
const abi = @import("abi");
const op = @import("mergeop.zig");
const fork = @import("fork.zig");
const recover = @import("recover.zig");
const control = @import("control.zig");
const Ledger = @import("ledger.zig").Ledger;
const Config = @import("config.zig").Config;
const record = abi.merge_record;
const l = std.os.linux;

/// One revert's connection: what a refusal is recorded against (MV-15).
const Conn = struct {
    arena: std.mem.Allocator,
    cfg: Config,
    ledger: *Ledger,
    client: l.fd_t,
    req: abi.RunArgs,
    named: [abi.entry_hash_len]u8 = @splat(0),

    fn refuse(c: Conn, why: []const u8) void {
        op.refuse(c.arena, c.ledger, c.client, c.req, c.named, why);
    }

    fn fail(c: Conn, code: abi.wire.Code, why: []const u8) void {
        control.sendErr(c.arena, c.client, c.req.id, code, why);
    }
};

pub fn handle(
    base: std.mem.Allocator,
    cfg: Config,
    ledger: *Ledger,
    client: l.fd_t,
    req: abi.RunArgs,
    caller_uid: u32,
) void {
    var arena_state = std.heap.ArenaAllocator.init(base);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var c: Conn = .{ .arena = arena, .cfg = cfg, .ledger = ledger, .client = client, .req = req };
    var entries: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
    recover.loadEntries(c.arena, cfg.ledger_dir, req.cell, &entries);
    if (!fork.requesterIs(entries.items, caller_uid)) // MV-08, MG-02; recorded (MV-15)
        return c.refuse("revert: not the cell's requester");
    if (std.mem.eql(u8, req.op, "merge.list")) return list(arena, cfg, client, req, entries.items);
    const parsed = std.fmt.hexToBytes(&c.named, req.merge) catch null;
    if (req.merge.len != 2 * c.named.len or parsed == null) {
        c.named = @splat(0);
        return c.refuse("revert: the hash is not 64 hex digits"); // recorded (MV-15)
    }
    const oom = "revert: out of memory";
    const run = loadRun(arena, cfg, entries.items) catch return c.fail(.unavailable, oom);
    const self = merge(run, c.named) catch |err| return c.refuse(reason(err));
    const lines = standing(c.arena, self, req.path) catch |err| return c.refuse(reason(err));
    const trees = op.writeTrees(arena, entries.items) catch return c.fail(.unavailable, oom);
    for (lines) |ln| if (!op.underWriteTree(ln.tree, trees)) // MV-08, before MV-05
        return c.refuse("revert: no write capability on a tree the merge wrote");
    if (later(c.arena, cfg, req.cell, caller_uid, run, self, lines)) |h| { // MV-06
        // Another user's merge is not named in this run's ledger.
        const theirs = "revert: a later merge of another user's run changed a path";
        if (h.uid != caller_uid) return c.refuse(theirs);
        const fmt = "revert: the later merge {s} changed a path of this one; revert it first";
        const hex = std.fmt.bytesToHex(h.hash, .lower);
        return c.refuse(std.fmt.allocPrint(arena, fmt, .{&hex}) catch return);
    }
    restore(c, lines, caller_uid);
}

/// Hands `zc` the paths, the last applied first, and records the revert it reports (MV-11).
fn restore(c: Conn, lines: []const record.Line, caller_uid: u32) void {
    // The record is stored before the host changes, so its failure applies nothing (MV-15).
    const bytes = record.encode(c.arena, lines) catch return;
    const rec = storeBytes(c.arena, c.cfg, bytes) orelse
        return c.refuse("revert: its record could not be stored");
    var i = lines.len;
    while (i > 0) {
        i -= 1;
        if (!sendLine(c.arena, c.cfg, c.client, c.req.id, lines[i]))
            return c.refuse("revert: a pre image cannot be read");
    }
    const end = .{ .id = c.req.id, .done = true };
    const done = std.json.Stringify.valueAlloc(c.arena, end, .{}) catch return;
    control.sendFrame(c.client, done) catch return;
    const Res = struct { restored: bool = false, refuse: []const u8 = "" };
    const res = op.recvObj(c.arena, c.client, Res) orelse return;
    const why = if (res.refuse.len != 0) res.refuse else "revert: not restored";
    if (!res.restored) return c.refuse(why);
    const hex = std.fmt.bytesToHex(rec, .lower);
    const fmt = "requester={d} record={s}";
    const detail = std.fmt.allocPrint(c.arena, fmt, .{ caller_uid, &hex }) catch return;
    c.ledger.last_cell_hash = @splat(0);
    c.ledger.appendCell(c.req.cell, .merge_revert, .allowed, c.named, detail);
    // Not written: the next revert finds the paths restored and skips them.
    if (std.mem.allEqual(u8, &c.ledger.last_cell_hash, 0))
        return c.fail(.unavailable, "revert: restored, but its entry could not be written");
    _ = op.ackEntry(c.arena, c.client, c.req.id, c.ledger.last_cell_hash);
}

const Refusal = error{ NoEntry, IsRevert, NoRecord, NoPath, Reverted, DirInUse };

fn reason(err: Refusal) []const u8 {
    return switch (err) {
        error.NoEntry => "revert: no merge entry of the run has that hash",
        error.IsRevert => "revert: the hash names a revert, which is not a merge",
        error.NoRecord => "revert: the merge was recorded without its pre images",
        error.NoPath => "revert: the merge did not change that path",
        error.Reverted => "revert: the merge, or that path of it, is already reverted",
        error.DirInUse => "revert: paths of the merge beneath that directory stand",
    };
}

/// A merge of a stream: its entry and hash, its record (null for one written before pre images
/// were kept, LB-05), and which of its paths a revert restored (MV-10).
const Merge = struct {
    e: abi.LedgerEntry,
    hash: [abi.entry_hash_len]u8,
    lines: ?[]record.Line,
    reverted: []bool,
};
const Run = struct { merges: []Merge, reverts: []const [abi.entry_hash_len]u8 };

/// The merges of a stream in its order, each path a revert restored marked, and the reverts.
fn loadRun(
    arena: std.mem.Allocator,
    cfg: Config,
    entries: []const abi.LedgerEntry,
) !Run {
    var merges: std.ArrayListUnmanaged(Merge) = .empty;
    var reverts: std.ArrayListUnmanaged([abi.entry_hash_len]u8) = .empty;
    var buf: [abi.entry_max]u8 = undefined;
    for (entries) |e| {
        const h = abi.hashEntry(abi.encodeEntry(&buf, e) catch continue);
        if (e.kind == .merge_approve) {
            const lines = readRecord(arena, cfg, e.detail);
            try merges.append(arena, .{
                .e = e,
                .hash = h,
                .lines = lines,
                .reverted = try arena.alloc(bool, if (lines) |x| x.len else 0),
            });
            @memset(merges.items[merges.items.len - 1].reverted, false);
        } else if (e.kind == .merge_revert) {
            try reverts.append(arena, h);
            for (merges.items) |m| if (std.mem.eql(u8, &m.hash, &e.content))
                mark(m, readRecord(arena, cfg, e.detail) orelse &.{});
        }
    }
    return .{ .merges = merges.items, .reverts = reverts.items };
}

fn readRecord(arena: std.mem.Allocator, cfg: Config, detail: []const u8) ?[]record.Line {
    const rh = record.detailRecord(detail) orelse return null;
    return record.parse(arena, op.readBlob(arena, cfg.state_dir, rh) orelse return null) catch null;
}

fn mark(m: Merge, restored: []const record.Line) void {
    const lines = m.lines orelse return;
    for (lines, m.reverted) |ln, *r| for (restored) |x| if (samePath(ln, x)) {
        r.* = true;
    };
}

fn sameState(a: record.State, b: record.State) bool {
    return a.kind == b.kind and a.mode == b.mode and std.mem.eql(u8, a.hash, b.hash) and
        std.mem.eql(u8, a.link, b.link);
}

/// Whether the line's path lies beneath the directory `dir`, as `--list` prints paths.
fn beneath(ln: record.Line, dir: []const u8) bool {
    var buf: [2 * std.fs.max_path_bytes]u8 = undefined;
    const p = std.fmt.bufPrint(&buf, "{s}/{s}", .{ ln.tree, ln.rel }) catch return false;
    return p.len > dir.len + 1 and std.mem.startsWith(u8, p, dir) and p[dir.len] == '/';
}

/// The uid of the requester of a run, from its `cell.request` (LC-03); none for a run without.
fn requester(entries: []const abi.LedgerEntry) u32 {
    for (entries) |e| if (e.kind == .cell_request) return e.handle;
    return std.math.maxInt(u32);
}

/// Whether two lines name one host path, whichever write tree each is under (nested trees).
fn samePath(a: record.Line, b: record.Line) bool {
    return a.tree.len + a.rel.len == b.tree.len + b.rel.len and isPathOf(a, b.tree, b.rel);
}

fn isPathOf(ln: record.Line, tree: []const u8, rel: []const u8) bool {
    var buf: [2 * std.fs.max_path_bytes]u8 = undefined;
    const p = std.fmt.bufPrint(&buf, "{s}/{s}", .{ tree, rel }) catch return false;
    return isPath(ln, p);
}

/// Whether `path` is the line's tree and path joined, as `--list` prints it (CM-15).
fn isPath(ln: record.Line, path: []const u8) bool {
    return path.len == ln.tree.len + 1 + ln.rel.len and std.mem.startsWith(u8, path, ln.tree) and
        path[ln.tree.len] == '/' and std.mem.endsWith(u8, path, ln.rel);
}

/// The merge `named` (MV-04), refused when it is a revert or none (MV-07, MV-15).
fn merge(run: Run, named: [abi.entry_hash_len]u8) Refusal!Merge {
    for (run.reverts) |h| if (std.mem.eql(u8, &h, &named)) return error.IsRevert;
    for (run.merges) |m| if (std.mem.eql(u8, &m.hash, &named)) return m;
    return error.NoEntry;
}

/// The paths of merge `m` a revert restores (MV-07, MV-10): those no revert has, or only
/// `path` when one is named.
fn standing(arena: std.mem.Allocator, m: Merge, path: []const u8) Refusal![]record.Line {
    const lines = m.lines orelse return error.NoRecord;
    var out: std.ArrayListUnmanaged(record.Line) = .empty;
    var named_path = path.len == 0;
    for (lines, m.reverted) |ln, r| {
        if (path.len != 0 and !isPath(ln, path)) continue;
        named_path = true;
        if (!r) out.append(arena, ln) catch return error.NoEntry;
    }
    if (!named_path) return error.NoPath;
    if (out.items.len == 0) return error.Reverted;
    // A directory the merge made is removed only once nothing of the merge stands in it (MV-09).
    if (path.len == 0) return out.items;
    for (lines, m.reverted) |ln, r| if (!r and beneath(ln, path)) return error.DirInUse;
    return out.items;
}

/// A merge after `self`, of this run or another, that changed one of `lines` and stands
/// unreverted there (MV-06), with the uid of its run's requester; null when none does. A line
/// whose state it left as it was is no change (MG-09 sends it again). A merge of the same run
/// is later by its place in the stream, one of another run by its time.
fn later(
    arena: std.mem.Allocator,
    cfg: Config,
    cell: u64,
    owner: u32,
    run: Run,
    self: Merge,
    lines: []const record.Line,
) ?struct { hash: [abi.entry_hash_len]u8, uid: u32 } {
    var id: u64 = 1;
    const top = recover.highestCellId(cfg.ledger_dir);
    while (id <= top) : (id += 1) {
        if (!recover.hasStream(
            cfg.ledger_dir,
            id,
        )) continue;
        var entries: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
        if (id != cell) recover.loadEntries(arena, cfg.ledger_dir, id, &entries);
        const other = if (id == cell) run else loadRun(arena, cfg, entries.items) catch continue;
        for (other.merges) |m| {
            const after = if (id == cell) m.e.seq > self.e.seq else m.e.time > self.e.time;
            if (!after) continue;
            for (m.lines orelse &.{}, m.reverted) |ln, r| for (lines) |x| {
                if (r or sameState(ln.before, ln.after) or !samePath(ln, x)) continue;
                const uid = if (id == cell) owner else requester(entries.items);
                return .{ .hash = m.hash, .uid = uid };
            };
        }
    }
    return null;
}

/// MV-13: the run's merges, newest first, each with its hash, its number of paths, its state,
/// and for one partly reverted the paths still standing.
fn list(
    arena: std.mem.Allocator,
    cfg: Config,
    client: l.fd_t,
    req: abi.RunArgs,
    entries: []const abi.LedgerEntry,
) void {
    const run = loadRun(arena, cfg, entries) catch return control.sendErr(
        arena,
        client,
        req.id,
        .unavailable,
        "list: out of memory",
    );
    const Item = struct {
        hash: []const u8,
        paths: usize,
        state: []const u8,
        standing: []const []const u8,
    };
    const items = arena.alloc(Item, run.merges.len) catch return;
    for (run.merges, 0..) |m, i| {
        const lines = m.lines orelse &.{};
        var left: std.ArrayListUnmanaged([]const u8) = .empty;
        for (lines, m.reverted) |ln, r| if (!r) left.append(
            arena,
            std.fmt.allocPrint(arena, "{s}/{s}", .{ ln.tree, ln.rel }) catch return,
        ) catch return;
        const state = if (m.lines == null)
            "no record"
        else if (left.items.len == lines.len)
            "whole"
        else if (left.items.len == 0)
            "reverted"
        else
            "partly reverted";
        const hex = arena.dupe(u8, &std.fmt.bytesToHex(m.hash, .lower)) catch return;
        items[run.merges.len - 1 - i] = .{
            .hash = hex,
            .paths = lines.len,
            .state = state,
            .standing = if (left.items.len == lines.len) &.{} else left.items,
        };
    }
    const body = abi.wire.encodeOk(arena, req.id, .{ .merges = items }) catch return;
    control.sendFrame(client, body) catch {};
}

/// Sends one path's states, then for a file before the merge a frame with its pre image's
/// read-only descriptor (SP-05), which `zc` copies back (MV-09).
fn sendLine(
    arena: std.mem.Allocator,
    cfg: Config,
    client: l.fd_t,
    rid: u64,
    ln: record.Line,
) bool {
    const body = std.json.Stringify.valueAlloc(arena, .{ .id = rid, .line = ln }, .{}) catch
        return false;
    control.sendFrame(client, body) catch return false;
    if (ln.before.kind != .regular) return true;
    var h: [abi.entry_hash_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&h, ln.before.hash) catch return false;
    const fd = op.openBlob(arena, cfg.state_dir, h) orelse return false;
    defer _ = l.close(fd);
    return control.sendFrameFd(client, "{\"pre\":true}", fd);
}

/// Stores `bytes` as a blob through a sealed memory file (LB-02, OV-06).
fn storeBytes(arena: std.mem.Allocator, cfg: Config, bytes: []const u8) ?[abi.entry_hash_len]u8 {
    const rc = l.memfd_create("zc-revert", l.MFD.ALLOW_SEALING | l.MFD.CLOEXEC);
    if (l.errno(rc) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(rc);
    defer _ = l.close(fd);
    control.writeAll(fd, bytes) catch return null;
    const F_ADD_SEALS = 1033;
    if (l.errno(l.fcntl(fd, F_ADD_SEALS, 0xf)) != .SUCCESS)
        return null; // seal, shrink, grow, write
    return @import("mergestore.zig").store(arena, cfg, fd);
}

//! The daemon side of `zc merge` (05-snapshots sec. 9). A merge copies a cell's overlay changes
//! into the requester's host tree, only under paths where the cell holds a `path` capability with
//! `write` (MG-04), after the owner has approved the diff. The daemon never writes a host tree
//! (MG-01): it hands `zc` the change set and read-only blob descriptors, `zc` (as the requester)
//! writes, and the daemon records the three steps -- `merge.show`, `merge.approve`, `merge.result`
//! -- on the cell's stream (MG-08).
//!
//! This increment merges an ended cell's state: a named snapshot, or the cell's latest capture
//! (its state at cell end). Merging a running cell's live state needs the freeze-capture of a
//! `snap` first (`zc snap` then `zc merge <cell> <id>`); that is the carried variant. The daemon
//! reads the manifest and opens blob descriptors from its own blob store (it owns it, SC-06
//! unbroken -- a cell file is read only by the capture worker, never here).

const std = @import("std");
const abi = @import("abi");
const cap = abi.cap;
const caps = @import("caps.zig");
const fork = @import("fork.zig");
const recover = @import("recover.zig");
const control = @import("control.zig");
const Ledger = @import("ledger.zig").Ledger;
const Config = @import("config.zig").Config;
const mstore = @import("mergestore.zig");
const record = abi.merge_record;
const l = std.os.linux;

const host_num: u64 = 1;

/// Serves a `merge.show` and the approval and result that follow it, on one connection (sec. 9).
/// `caller_uid` is the connection's `SO_PEERCRED` uid. The merge is refused (an error to the
/// client) if the caller is not the cell's requester (SP-10, MG-02), the cell or point is not
/// found, or the blob store cannot be read. All refusals are fail-closed; nothing is written.
pub fn handle(base: std.mem.Allocator, cfg: Config, ledger: *Ledger, client: l.fd_t, req: abi.RunArgs, caller_uid: u32) void {
    var arena_state = std.heap.ArenaAllocator.init(base);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var entries: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
    recover.loadEntries(arena, cfg.ledger_dir, req.cell, &entries);
    // SP-10 / MG-02: only the cell's requester may merge it.
    if (!fork.requesterIs(entries.items, caller_uid))
        return control.sendErr(arena, client, req.id, .denied, "merge: not the cell's requester");
    const trees = writeTrees(arena, entries.items) catch
        return control.sendErr(arena, client, req.id, .unavailable, "merge: out of memory");
    const manifest_hash = resolvePoint(entries.items, req.snapshot) orelse
        return control.sendErr(arena, client, req.id, .not_found, "merge: no such snapshot or capture");

    const sent = streamChanges(arena, cfg, client, req.id, manifest_hash, trees) orelse
        return control.sendErr(arena, client, req.id, .unavailable, "merge: cannot read the change set");
    const pt: Point = .{ .manifest = manifest_hash, .trees = trees, .sent = sent };
    conversation(arena, cfg, ledger, client, req, pt);
}

/// The host trees the cell holds a `write` `path` capability for (MG-04): replays the cell's
/// capability records and collects the trees whose record is a live `path` with the `write`
/// right. The scratch overlays (the temp and agent-home trees) are not `path` capabilities, so
/// they are never in this set and never merged.
pub fn writeTrees(arena: std.mem.Allocator, entries: []const abi.LedgerEntry) ![]const []const u8 {
    var tables = try caps.replay(arena, entries, host_num);
    var out: std.ArrayListUnmanaged([]const u8) = .empty;
    for (tables.cellRecords(.{ .host = host_num, .id = cellIdOf(entries) })) |r| {
        if (r.state == .live and r.type == .path and r.rights.contains(.write))
            try out.append(arena, r.resource.path);
    }
    return out.items;
}

fn cellIdOf(entries: []const abi.LedgerEntry) u64 {
    for (entries) |e| if (e.kind == .cell_request) return e.cell;
    return 0;
}

/// The manifest hash to merge: the named snapshot's (a `snap.create` of this cell), or -- when no
/// snapshot is named -- the cell's latest `file.capture` (its state at the last capture, i.e. at
/// cell end, the "current state" of an ended cell). Null if neither is found.
fn resolvePoint(entries: []const abi.LedgerEntry, snapshot_hex: []const u8) ?[abi.entry_hash_len]u8 {
    if (snapshot_hex.len == 2 * abi.entry_hash_len) {
        var want: [abi.entry_hash_len]u8 = undefined;
        _ = std.fmt.hexToBytes(&want, snapshot_hex) catch return null;
        for (entries) |e| {
            if (e.kind == .snap_create and std.mem.eql(u8, &e.content, &want)) return want;
        }
        return null;
    }
    var latest: ?[abi.entry_hash_len]u8 = null;
    for (entries) |e| {
        const point = e.kind == .file_capture or e.kind == .snap_create;
        if (point and e.outcome == .allowed) latest = e.content; // a failed one has none (SN-11)
    }
    return latest;
}

/// Whether a path's section tree is one of the cell's `write` trees (MG-04).
pub fn underWriteTree(tree: []const u8, trees: []const []const u8) bool {
    for (trees) |t| if (std.mem.eql(u8, t, tree)) return true;
    return false;
}

// --- Streaming the change set (step 2, SP-05/BD-12) --------------------------------------

/// Reads the manifest and streams the changes under the cell's `write` trees to `zc`: one JSON
/// frame per entry (its host path, kind, content hash, mode and symlink target), carrying a
/// read-only blob descriptor for a regular file (`sendFrameFd`), then a `done` frame. The number
/// of changes sent, null on a failure. The daemon opens the blobs it owns; the bytes travel by
/// descriptor, not through it.
fn streamChanges(
    arena: std.mem.Allocator,
    cfg: Config,
    client: l.fd_t,
    rid: u64,
    manifest_hash: [abi.entry_hash_len]u8,
    trees: []const []const u8,
) ?usize {
    const mbytes = readBlob(arena, cfg.state_dir, manifest_hash) orelse return null;
    var reader = abi.manifest.Reader.init(mbytes) catch return null;
    var sent: usize = 0;
    while (reader.next() catch return null) |item| {
        if (!underWriteTree(item.tree, trees)) continue;
        if (!sendChange(arena, cfg, client, rid, item)) return null;
        sent += 1;
    }
    const end = .{ .id = rid, .done = true };
    const done = std.json.Stringify.valueAlloc(arena, end, .{}) catch return null;
    control.sendFrame(client, done) catch return null;
    return sent;
}

/// Sends one change frame (and, for a regular file, its blob descriptor). The host path is the
/// section's tree joined with the entry path (the overlay is mounted at the tree, which is the
/// host tree). A blob that cannot be opened fails the merge rather than merging a partial set.
fn sendChange(arena: std.mem.Allocator, cfg: Config, client: l.fd_t, rid: u64, item: abi.manifest.Reader.Item) bool {
    const e = item.entry;
    var hexbuf: [2 * abi.entry_hash_len]u8 = undefined;
    abi.blob.hexLower(e.hash, &hexbuf);
    // `tree` is the write-capability root (`zc` opens entries beneath it with RESOLVE_BENEATH,
    // MG-04); `rel` is the entry's path within it; `opaque` marks a directory that hides its lower.
    const msg = .{ .id = rid, .tree = item.tree, .rel = e.path, .kind = @tagName(e.kind), .hash = &hexbuf, .mode = e.mode, .link = e.link, .@"opaque" = e.opaque_dir };
    const body = std.json.Stringify.valueAlloc(arena, msg, .{}) catch return false;
    if (e.kind == .regular) {
        const fd = openBlob(arena, cfg.state_dir, e.hash) orelse return false;
        defer _ = l.close(fd);
        return control.sendFrameFd(client, body, fd);
    }
    control.sendFrame(client, body) catch return false;
    return true;
}

fn blobPath(arena: std.mem.Allocator, state_dir: []const u8, hash: [abi.entry_hash_len]u8) ?[:0]const u8 {
    var rel: [2 * abi.entry_hash_len + 8]u8 = undefined; // `<2 hex>/<64 hex>` plus slack
    const r = abi.blob.relPath(hash, &rel);
    return std.fmt.allocPrintSentinel(arena, "{s}/blobs/{s}", .{ state_dir, r }, 0) catch null;
}

pub fn openBlob(
    arena: std.mem.Allocator,
    state_dir: []const u8,
    hash: [abi.entry_hash_len]u8,
) ?l.fd_t {
    const path = blobPath(arena, state_dir, hash) orelse return null;
    const fd = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
    if (l.errno(fd) != .SUCCESS) return null;
    return @intCast(fd);
}

pub fn readBlob(
    arena: std.mem.Allocator,
    state_dir: []const u8,
    hash: [abi.entry_hash_len]u8,
) ?[]u8 {
    const fd = openBlob(arena, state_dir, hash) orelse return null;
    defer _ = l.close(fd);
    const size: usize = @intCast(l.lseek(fd, 0, l.SEEK.END));
    const buf = arena.alloc(u8, size) catch return null;
    var off: usize = 0;
    while (off < size) {
        const n = l.pread(fd, buf[off..].ptr, size - off, @intCast(off));
        if (l.errno(n) != .SUCCESS or n == 0) return null;
        off += n;
    }
    return buf;
}

// --- The approval and result conversation (steps 4, 6, 8) --------------------------------

const Point = struct { manifest: [abi.entry_hash_len]u8, trees: []const []const u8, sent: usize };

/// After the change set: reads the diff hash `zc` computed and records `merge.show`; reads the
/// owner's approval, refused and recorded unless it is the diff shown (MV-15); stores the pre
/// images and the record and appends `merge.approve` naming them (MV-01 to MV-03), whose hash
/// `zc` prints; reads the per-path result and records `merge.result` (MG-08). Each step is
/// acknowledged, so `zc` writes no host file before `merge.approve` is on stable storage.
fn conversation(
    arena: std.mem.Allocator,
    cfg: Config,
    ledger: *Ledger,
    client: l.fd_t,
    req: abi.RunArgs,
    pt: Point,
) void {
    const show = recvObj(arena, client, struct { hash: []const u8 }) orelse return;
    var diff_hash: [abi.entry_hash_len]u8 = undefined;
    if (show.hash.len != 2 * abi.entry_hash_len or (std.fmt.hexToBytes(&diff_hash, show.hash) catch null) == null)
        return control.sendErr(arena, client, req.id, .bad_message, "merge: bad diff hash");
    ledger.appendCell(req.cell, .merge_show, .allowed, diff_hash, &pt.manifest);
    if (!ack(arena, client, req.id)) return;

    const appr = recvObj(arena, client, struct { hash: []const u8, approved: bool }) orelse return;
    if (!appr.approved) return; // the owner did not approve; nothing is applied (CM-03)
    const given = appr.hash; // CM-03: at least the first 12 hex digits of the diff shown
    if (given.len < 12 or given.len > show.hash.len or !std.mem.eql(
        u8,
        given,
        show.hash[0..given.len],
    ))
        return refuse(
            arena,
            ledger,
            client,
            req,
            diff_hash,
            "merge: the approved hash is not the diff shown",
        );
    if (!ack(arena, client, req.id)) return;
    const entry = recordMerge(arena, cfg, ledger, client, req, diff_hash, pt) orelse return;
    if (!ackEntry(arena, client, req.id, entry)) return;

    const res = recvObj(arena, client, struct { summary: []const u8 }) orelse return;
    const summary = res.summary[0..@min(res.summary.len, abi.max_detail)];
    ledger.appendCell(req.cell, .merge_result, .allowed, diff_hash, summary);
    _ = ack(arena, client, req.id);
}

/// Takes the pre images and the record (MV-01) and appends `merge.approve` naming it (MV-02).
/// Null, a refusal recorded and answered, when any of it fails: nothing is applied (MV-03).
fn recordMerge(
    arena: std.mem.Allocator,
    cfg: Config,
    ledger: *Ledger,
    client: l.fd_t,
    req: abi.RunArgs,
    diff_hash: [abi.entry_hash_len]u8,
    pt: Point,
) ?[abi.entry_hash_len]u8 {
    var why: []const u8 = "";
    const rec = mstore.takeRecord(arena, cfg, client, pt.trees, pt.sent, &why) orelse {
        if (why.len != 0) refuse(arena, ledger, client, req, diff_hash, why);
        return null;
    };
    var db: [record.detail_len]u8 = undefined;
    ledger.last_cell_hash = @splat(0);
    const detail = record.approveDetail(rec, &db);
    ledger.appendCell(req.cell, .merge_approve, .allowed, diff_hash, detail);
    if (!std.mem.allEqual(u8, &ledger.last_cell_hash, 0)) return ledger.last_cell_hash;
    const why_not = "merge: its entry could not be written; nothing applied";
    control.sendErr(arena, client, req.id, .unavailable, why_not);
    return null;
}

/// Records a refusal as `merge.refuse` with its reason and answers it (MV-15): nothing applied.
pub fn refuse(
    arena: std.mem.Allocator,
    ledger: *Ledger,
    client: l.fd_t,
    req: abi.RunArgs,
    named: [abi.entry_hash_len]u8,
    reason: []const u8,
) void {
    const why = reason[0..@min(reason.len, abi.max_detail)];
    ledger.appendCell(
        req.cell,
        .merge_refuse,
        .refused,
        named,
        why,
    );
    control.sendErr(arena, client, req.id, .conflict, why);
}

/// Answers a step done with the hash of the entry it wrote, in hex.
pub fn ackEntry(
    arena: std.mem.Allocator,
    client: l.fd_t,
    rid: u64,
    entry: [abi.entry_hash_len]u8,
) bool {
    const body = abi.wire.encodeOk(
        arena,
        rid,
        .{ .ok = true, .entry = &std.fmt.bytesToHex(entry, .lower) },
    ) catch return false;
    control.sendFrame(client, body) catch return false;
    return true;
}

pub fn ack(arena: std.mem.Allocator, client: l.fd_t, rid: u64) bool {
    const body = abi.wire.encodeOk(arena, rid, .{ .ok = true }) catch return false;
    control.sendFrame(client, body) catch return false;
    return true;
}

/// Reads one JSON frame and parses it into `T` (unknown fields rejected, SP-02). Null on a closed
/// peer or a malformed frame.
pub fn recvObj(arena: std.mem.Allocator, client: l.fd_t, comptime T: type) ?T {
    const held = @import("runs.zig").release(); // the runs go on while the client answers (OV-15)
    const got = control.recvFrame(arena, client);
    @import("runs.zig").relock(held);
    const body = (got catch return null) orelse return null;
    const p = std.json.parseFromSlice(T, arena, body, .{}) catch return null; // reject unknown fields (SP-02)
    return p.value;
}

test "a merge takes the last capture that gave a manifest, not a failed one (SN-11)" {
    const good = abi.LedgerEntry{ .kind = .file_capture, .seq = 0, .time = 1, .cell = 1, .content = @splat(7) };
    const failed = abi.LedgerEntry{ .kind = .file_capture, .seq = 1, .time = 2, .cell = 1, .outcome = .failed };
    const got = resolvePoint(&.{ good, failed }, "").?;
    try std.testing.expectEqualSlices(u8, &good.content, &got);
    try std.testing.expect(resolvePoint(&.{failed}, "") == null);
}

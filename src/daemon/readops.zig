//! The reads of a cell's subtree (02-cells DL-27 to DL-33): a stream's entries as stored, paged
//! from the segment that holds `from`; a stream's facts (its parent, requester, command, end);
//! a snapshot manifest named by the stream; and the requester's cells for `ls`.

const std = @import("std");
const abi = @import("abi");
const recover = @import("recover.zig");
const l = std.os.linux;

/// A page of entries (DL-29): each entry's stored bytes in lower-case hex, and the next `seq`.
pub const Page = struct { entries: []const []const u8, next: u64 };

/// One segment file, opened without following a link (`<root>/cells/<id>/<seg>.seg`).
const Seg = struct {
    fd: l.fd_t,
    size: u64,

    fn open(root: []const u8, id: u64, seg: u32) ?Seg {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/cells/{d}/{d}.seg", .{ root, id, seg }, 0) catch return null;
        const of = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (l.errno(of) != .SUCCESS) return null;
        const fd: l.fd_t = @intCast(of);
        var st: l.Statx = undefined;
        if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, .{ .SIZE = true }, &st)) != .SUCCESS) {
            _ = l.close(fd);
            return null;
        }
        return .{ .fd = fd, .size = st.size };
    }

    fn close(self: Seg) void {
        _ = l.close(self.fd);
    }

    /// The fixed header of the entry at `off` (its kind, length, `seq`, `content`), or null at
    /// the end, a torn tail or a length out of range: a segment is walked by headers alone.
    fn header(self: Seg, off: u64) ?[abi.entry_header_len]u8 {
        var h: [abi.entry_header_len]u8 = undefined;
        if (off + h.len > self.size or l.pread(self.fd, &h, h.len, @intCast(off)) != h.len) return null;
        const len = std.mem.readInt(u32, h[4..8], .little);
        if (len < h.len or len > abi.entry_max or off + len > self.size) return null;
        return h;
    }

    /// The whole entry at `off`, validated (LE-03), into `buf`.
    fn entry(self: Seg, off: u64, len: u32, buf: *[abi.entry_max]u8) ?[]const u8 {
        if (l.pread(self.fd, buf, len, @intCast(off)) != len) return null;
        _ = abi.decodeEntry(buf[0..len]) catch return null;
        return buf[0..len];
    }
};

fn lenOf(h: [abi.entry_header_len]u8) u32 {
    return std.mem.readInt(u32, h[4..8], .little);
}

fn seqOf(h: [abi.entry_header_len]u8) u64 {
    return std.mem.readInt(u64, h[8..16], .little);
}

/// Up to `max` entries of cell `id`'s stream from `from`, from the segment that holds it; only
/// the entries returned are read whole.
pub fn entries(gpa: std.mem.Allocator, root: []const u8, id: u64, from: u64, max: u32) !Page {
    var seg: u32 = 0;
    while (Seg.open(root, id, seg + 1)) |nx| { // the segment that holds `from`, by first entries
        defer nx.close();
        const h = nx.header(0) orelse break;
        if (seqOf(h) > from) break;
        seg += 1;
    }
    var out: std.ArrayListUnmanaged([]const u8) = .empty;
    var next = from;
    var buf: [abi.entry_max]u8 = undefined;
    while (out.items.len < max) : (seg += 1) {
        const sg = Seg.open(root, id, seg) orelse break;
        defer sg.close();
        var off: u64 = 0;
        while (out.items.len < max) {
            const h = sg.header(off) orelse break;
            defer off += lenOf(h);
            if (seqOf(h) < from) continue;
            const raw = sg.entry(off, lenOf(h), &buf) orelse break;
            try out.append(gpa, try std.fmt.allocPrint(gpa, "{x}", .{raw}));
            next = seqOf(h) + 1;
        }
    }
    return .{ .entries = out.items, .next = next };
}

/// What a stream says of its cell (DL-30, DL-31): from its `cell.request`, the parent, the
/// requester's uid and the command (a sub-cell's detail after its 8-byte `seq`); from its last
/// segment back, whether it ended and the cause.
pub const Facts = struct { parent: u64, uid: u32, command: []const u8, ended: bool, cause: []const u8 };

pub fn facts(gpa: std.mem.Allocator, root: []const u8, id: u64) ?Facts {
    var buf: [abi.entry_max]u8 = undefined;
    const first = Seg.open(root, id, 0) orelse return null;
    defer first.close();
    const h = first.header(0) orelse return null;
    const req = abi.decodeEntry(first.entry(0, lenOf(h), &buf) orelse return null) catch return null;
    if (req.kind != .cell_request) return null;
    // A sub-cell's and a server cell's detail begins with the 8-byte `seq` (04-ledger LC-03).
    const cmd = if (req.parent != 0 and req.detail.len >= 8) req.detail[8..] else req.detail;
    var f = Facts{ .parent = req.parent, .uid = req.handle, .command = gpa.dupe(u8, cmd) catch return null, .ended = false, .cause = "" };
    var last: u32 = 0;
    while (Seg.open(root, id, last + 1)) |nx| : (last += 1) nx.close();
    // Only merge segments follow `cell.end` (04-ledger LS-06): the walk back stops at any other,
    // so a running cell costs one segment.
    var seg = last + 1;
    var merges_only = true;
    while (seg > 0 and merges_only and !f.ended) {
        seg -= 1;
        const sg = Seg.open(root, id, seg) orelse return f;
        defer sg.close();
        var off: u64 = 0;
        while (sg.header(off)) |eh| : (off += lenOf(eh)) {
            const kind = std.mem.readInt(u16, eh[2..4], .little);
            if (kind != @backingInt(abi.LedgerKind.cell_end)) {
                merges_only = merges_only and isMergeKind(kind);
                continue;
            }
            const e = abi.decodeEntry(sg.entry(off, lenOf(eh), &buf) orelse break) catch break;
            f.ended = true;
            f.cause = gpa.dupe(u8, e.detail) catch "";
        }
    }
    return f;
}

fn isMergeKind(kind: u16) bool {
    return kind == @backingInt(abi.LedgerKind.merge_show) or
        kind == @backingInt(abi.LedgerKind.merge_approve) or
        kind == @backingInt(abi.LedgerKind.merge_result) or
        kind == @backingInt(abi.LedgerKind.merge_revert) or
        kind == @backingInt(abi.LedgerKind.merge_refuse);
}

/// The bytes of the manifest `snapshot` from `from`, at most `max`, when cell `id`'s stream names
/// it in a `snap.create` or `file.capture` entry (DL-33); null otherwise.
pub fn manifest(gpa: std.mem.Allocator, root: []const u8, blobs_root: []const u8, id: u64, snapshot: [abi.entry_hash_len]u8, from: u64, max: u32) ?[]const u8 {
    if (!names(root, id, snapshot)) return null;
    return blobBytes(gpa, blobs_root, snapshot, from, max);
}

/// At most `max` bytes of blob `h` from `from`, opened without following a link; the buffer is
/// the size of what is there, not of `max`. Empty past the end; null when absent.
pub fn blobBytes(gpa: std.mem.Allocator, blobs_root: []const u8, h: [abi.entry_hash_len]u8, from: u64, max: u32) ?[]const u8 {
    var rel: [abi.blob.rel_path_len]u8 = undefined;
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/{s}", .{ blobs_root, abi.blob.relPath(h, &rel) }, 0) catch return null;
    const of = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    var st: l.Statx = undefined;
    if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, .{ .SIZE = true }, &st)) != .SUCCESS) return null;
    if (from >= st.size) return gpa.alloc(u8, 0) catch null; // past any end
    const buf = gpa.alloc(u8, @min(max, st.size - from)) catch return null;
    const n = l.pread(fd, buf.ptr, buf.len, @intCast(from));
    if (l.errno(n) != .SUCCESS) return null;
    return buf[0..n];
}

/// Whether a `snap.create` or `file.capture` header of the stream names `snapshot` (SN-08).
pub fn names(root: []const u8, id: u64, snapshot: [abi.entry_hash_len]u8) bool {
    var seg: u32 = 0;
    while (Seg.open(root, id, seg)) |sg| : (seg += 1) {
        defer sg.close();
        var off: u64 = 0;
        while (sg.header(off)) |h| : (off += lenOf(h)) {
            const kind = std.mem.readInt(u16, h[2..4], .little);
            if (kind != @backingInt(abi.LedgerKind.snap_create) and kind != @backingInt(abi.LedgerKind.file_capture)) continue;
            if (std.mem.eql(u8, h[96..128], &snapshot)) return true;
        }
    }
    return false;
}

const subwire = @import("subwire.zig");
const subcells = @import("subcells.zig");
const control = @import("control.zig");
const caps = @import("caps.zig");
const cap = abi.cap;
const Ledger = @import("ledger.zig").Ledger;

/// A per-cell read (DL-29, DL-30, DL-33), answered whole on `conn`: the relation from memory
/// first, then the caller's `ledger` record, then any file.
/// False when the answer could not be made or written whole: the caller closes the connection.
pub fn perCell(tree: *subcells.Tree, caller: u64, conn: l.fd_t, rd: subwire.ReadOp) bool {
    var arena_state = std.heap.ArenaAllocator.init(tree.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const ccell = cap.CellId{ .host = 1, .id = caller };
    const body = switch (rd) {
        .ledger => |r| ledgerRead(arena, tree, ccell, r),
        .tree => |r| treeRead(arena, tree, ccell, r),
        .snap => |r| snapRead(arena, tree, ccell, r),
    } orelse return false;
    return control.sendWhole(conn, body, -1);
}

pub fn err(arena: std.mem.Allocator, id: u64, code: abi.wire.Code, detail: []const u8) ?[]const u8 {
    return abi.wire.encodeErr(arena, id, code, detail) catch null;
}

/// The caller's `ledger` record `handle` with `sel` (OV-10): null when it fits, else the answer's
/// code -- `revoked` for its own revoked record (HD-04), `not_found` for any other miss.
fn checkLedger(tables: *caps.Tables, caller: cap.CellId, handle: u32, sel: cap.LedgerStream) ?abi.wire.Code {
    const r = tables.get(caller, handle) orelse return .not_found;
    if (r.type != .ledger or r.resource.ledger != sel or !r.rights.contains(.read)) return .not_found;
    if (r.state == .revoked) return .revoked;
    return null;
}

fn ledgerRead(arena: std.mem.Allocator, tree: *subcells.Tree, ccell: cap.CellId, r: subwire.LedgerRead) ?[]const u8 {
    if (!inSubtree(tree.known.items, tree.root_id, ccell.id, r.cell)) return err(arena, r.id, .not_found, "cell");
    if (checkLedger(tree.tables, ccell, r.handle, if (r.cell == ccell.id) .own else .descendants)) |c| return err(arena, r.id, c, "ledger");
    if (r.max < 1 or r.max > 16) return err(arena, r.id, .bad_message, "max");
    const page = entries(arena, tree.ledger.root, r.cell, r.from, r.max) catch return err(arena, r.id, .unavailable, "read");
    return abi.wire.encodeOk(arena, r.id, .{ .entries = page.entries, .next = page.next }) catch null;
}

const TreeCell = struct { id: u64, parent: u64, state: []const u8, cause: []const u8 };

fn treeRead(arena: std.mem.Allocator, tree: *subcells.Tree, ccell: cap.CellId, r: subwire.TreeRead) ?[]const u8 {
    if (r.max < 1 or r.max > 64) return err(arena, r.id, .bad_message, "max");
    const all = checkLedger(tree.tables, ccell, r.handle, .descendants) == null;
    var out: std.ArrayListUnmanaged(TreeCell) = .empty;
    if (ccell.id >= r.from) out.append(arena, .{ .id = ccell.id, .parent = 0, .state = "running", .cause = "" }) catch {};
    var next: u64 = 0;
    // One pass: `known` is in id order and a parent precedes its children, so a cell is in the
    // subtree when its parent is the caller or already in it (DL-27).
    var in: std.AutoHashMapUnmanaged(u64, void) = .empty;
    in.put(arena, ccell.id, {}) catch return null;
    if (all) for (tree.known.items) |k| {
        if (k.id == ccell.id or !in.contains(k.parent)) continue;
        in.put(arena, k.id, {}) catch return null;
        if (k.id < r.from) continue;
        if (out.items.len == r.max) {
            next = k.id;
            break;
        }
        out.append(arena, .{ .id = k.id, .parent = k.parent, .state = if (k.ended) "ended" else "running", .cause = k.cause[0..k.cause_len] }) catch break;
    };
    return abi.wire.encodeOk(arena, r.id, .{ .cells = out.items, .next = next }) catch null;
}

fn snapRead(arena: std.mem.Allocator, tree: *subcells.Tree, ccell: cap.CellId, r: subwire.SnapRead) ?[]const u8 {
    if (r.cell == ccell.id or !inSubtree(tree.known.items, tree.root_id, ccell.id, r.cell)) return err(arena, r.id, .not_found, "cell");
    if (checkLedger(tree.tables, ccell, r.handle, .descendants)) |c| return err(arena, r.id, c, "ledger");
    if (r.max < 1 or r.max > 65536) return err(arena, r.id, .bad_message, "max");
    var h: [abi.entry_hash_len]u8 = undefined;
    if (r.snapshot.len != 2 * h.len) return err(arena, r.id, .bad_message, "snapshot");
    _ = std.fmt.hexToBytes(&h, r.snapshot) catch return err(arena, r.id, .bad_message, "snapshot");
    const blobs = std.fmt.allocPrint(arena, "{s}/blobs", .{tree.cfg.state_dir}) catch "";
    const bytes = manifest(arena, tree.ledger.root, blobs, r.cell, h, r.from, r.max) orelse return err(arena, r.id, .not_found, "snapshot");
    return abi.wire.encodeOk(arena, r.id, .{ .bytes = std.fmt.allocPrint(arena, "{x}", .{bytes}) catch return null, .next = r.from + bytes.len }) catch null;
}

/// The daemon socket's reads (DL-31, CM-12): `ls` of the caller's cells, newest first, and the
/// reads of a cell whose top-level ancestor the caller requested; `not_found` otherwise.
pub const DaemonRead = struct { v: u32, id: u64, op: []const u8, cell: u64 = 0, from: u64 = 0, max: u32 = 0, snapshot: []const u8 = "", blob: []const u8 = "", head: []const u8 = "" };

const cell_reads = [_][]const u8{ "ledger.read", "ledger.verify", "snap.read", "blob.read" };

pub fn isDaemonRead(op: []const u8) bool {
    for (cell_reads) |c| if (std.mem.eql(u8, op, c)) return true;
    return std.mem.eql(u8, op, "ls");
}

pub fn daemonRead(arena: std.mem.Allocator, led: *const Ledger, state_dir: []const u8, uid: u32, r: DaemonRead) ?[]const u8 {
    const root = led.root;
    var owners: std.AutoHashMapUnmanaged(u64, ?u32) = .empty;
    if (!std.mem.eql(u8, r.op, "ls") and (owner(arena, root, r.cell, &owners) orelse return err(arena, r.id, .not_found, "cell")) != uid)
        return err(arena, r.id, .not_found, "cell");
    if (std.mem.eql(u8, r.op, "ledger.read")) {
        const max = if (r.max == 0) 16 else r.max;
        if (max > 16) return err(arena, r.id, .bad_message, "max");
        const page = entries(arena, root, r.cell, r.from, max) catch return err(arena, r.id, .unavailable, "read");
        return abi.wire.encodeOk(arena, r.id, .{ .entries = page.entries, .next = page.next }) catch null;
    }
    if (!std.mem.eql(u8, r.op, "ls")) {
        const blobs = std.fmt.allocPrint(arena, "{s}/blobs", .{state_dir}) catch return null;
        return @import("ledgerops.zig").answer(arena, led, blobs, r);
    }
    const max = if (r.max == 0) 64 else r.max;
    if (max > 64) return err(arena, r.id, .bad_message, "max");
    const Cell = struct { id: u64, parent: u64, state: []const u8, cause: []const u8, command: []const u8 };
    var out: std.ArrayListUnmanaged(Cell) = .empty;
    var id = if (r.from == 0) recover.highestCellId(root) else r.from;
    const floor = id -| 8192; // the identifiers one request reads (DL-31)
    while (id > floor and out.items.len < max) : (id -= 1) {
        if ((owner(arena, root, id, &owners) orelse continue) != uid) continue;
        const f = facts(arena, root, id) orelse continue;
        out.append(arena, .{ .id = id, .parent = f.parent, .state = if (f.ended) "ended" else "running", .cause = f.cause, .command = std.fmt.allocPrint(arena, "{x}", .{f.command}) catch break }) catch break;
    }
    return abi.wire.encodeOk(arena, r.id, .{ .cells = out.items, .next = id }) catch null;
}

/// The requester's uid of `id`'s top-level ancestor, by the streams' `cell.request`s (LC-03),
/// every hop cached; null when the chain is broken, too deep or a cycle.
fn owner(arena: std.mem.Allocator, root: []const u8, id: u64, cache: *std.AutoHashMapUnmanaged(u64, ?u32)) ?u32 {
    if (cache.get(id)) |u| return u;
    var chain: [64]u64 = undefined;
    var n: usize = 0;
    var p = id;
    const uid: ?u32 = while (n < chain.len) {
        if (cache.get(p)) |u| break u;
        chain[n] = p;
        n += 1;
        const f = facts(arena, root, p) orelse break null;
        if (f.parent == 0) break f.uid;
        p = f.parent;
    } else null;
    for (chain[0..n]) |c| cache.put(arena, c, uid) catch {};
    return uid;
}

/// Every sub-cell the run created, ended ones included (02-cells DL-27): the relation the
/// per-cell reads are decided by, from memory, before any file is read (DL-29).
pub const Known = struct { id: u64, parent: u64, ended: bool = false, cause: [48]u8 = undefined, cause_len: u8 = 0, last_seq: u64 = 0 };

/// Whether `target` is `caller` or one of its descendants by `known` (DL-27); `root` is the
/// run's top-level cell, the parent of the first sub-cells.
pub fn inSubtree(known: []const Known, root: u64, caller: u64, target: u64) bool {
    var p = target;
    var hops: usize = 0;
    while (hops <= known.len) : (hops += 1) {
        if (p == caller) return true;
        if (p == root) return false;
        p = for (known) |k| {
            if (k.id == p) break k.parent;
        } else return false;
    }
    return false;
}

test "the subtree is the cell and its descendants, never a parent or a sibling (DL-27)" {
    // 1 is the root; 2 and 3 its children; 4 a child of 2.
    const k = [_]Known{ .{ .id = 2, .parent = 1 }, .{ .id = 3, .parent = 1 }, .{ .id = 4, .parent = 2, .ended = true } };
    try std.testing.expect(inSubtree(&k, 1, 1, 4));
    try std.testing.expect(inSubtree(&k, 1, 2, 4));
    try std.testing.expect(inSubtree(&k, 1, 2, 2));
    try std.testing.expect(!inSubtree(&k, 1, 2, 1)); // the parent
    try std.testing.expect(!inSubtree(&k, 1, 2, 3)); // a sibling
    try std.testing.expect(!inSubtree(&k, 1, 4, 2)); // an ancestor
    try std.testing.expect(!inSubtree(&k, 1, 3, 99)); // unknown
}

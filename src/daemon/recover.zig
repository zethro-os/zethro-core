//! Reading the ledger on start for restart reconciliation (OV-13). These are pure of the ledger's
//! write state: they scan `<root>/cells` for the highest cell id (so an id is never reused, OV-11)
//! and tell whether a cell stream already holds a `cell.end` entry (a cleanly ended cell has one;
//! an in-flight cell of a crashed daemon has none). `Ledger.reconcile` drives them.

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;

const DT_DIR: u8 = 4;

/// The cells a restart found without an end, deepest first (OV-13, 02-cells DL-26): at most the
/// daemon's live cells, its cap of 512 across every run, and 8 server cells of each run.
pub const Inflight = struct {
    ids: [9 * @import("runs.zig").max_runs]u64 = undefined,
    n: usize = 0,

    pub fn slice(f: *const Inflight) []const u64 {
        return f.ids[0..f.n];
    }
};

/// Collects into `f` the cells without an end of every run the last daemon served: runs overlap
/// (01-overview OV-15), so every identifier up to `highest` is read, its first entry; a
/// top-level cell without an end is an in-flight run's root, and a cell of such a root's run, or
/// of a stream that does not begin with a request, is in flight without an end (02-cells DL-26).
pub fn inflightRuns(gpa: std.mem.Allocator, root: []const u8, highest: u64, f: *Inflight) void {
    // Each identifier's top-level cell, 0 when its stream or a parent's begins with no request.
    var tops: std.AutoHashMapUnmanaged(u64, u64) = .empty;
    defer tops.deinit(gpa);
    var live: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer live.deinit(gpa);
    var id: u64 = 1;
    while (id <= highest) : (id += 1) { // a parent's identifier is below its sub-cell's
        if (!hasStream(root, id)) continue;
        const parent = parentOf(root, id);
        const top = if (parent) |p| (if (p == 0) id else tops.get(p) orelse 0) else 0;
        tops.put(gpa, id, top) catch return std.debug.print("zcored: out of memory reading the runs\n", .{});
        if (top == id and !ended(gpa, root, id)) live.put(gpa, id, {}) catch return;
    }
    id = highest;
    while (id > 0) : (id -= 1) {
        const top = tops.get(id) orelse continue;
        const in_flight = if (top == id) live.contains(id) else (top == 0 or live.contains(top)) and !ended(gpa, root, id);
        if (!in_flight) continue;
        if (f.n == f.ids.len) return std.debug.print("zcored: too many cells without an end\n", .{});
        f.ids[f.n] = id;
        f.n += 1;
    }
}

/// Whether the stream holds a `cell.end`, read from its last segment back (04-ledger LS-06).
fn ended(gpa: std.mem.Allocator, root: []const u8, id: u64) bool {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const fx = @import("readops.zig").facts(arena.allocator(), root, id) orelse return cellHasEnd(gpa, root, id);
    return fx.ended;
}

/// The `parent` its `cell.request` names (LC-03); null when its stream does not begin with one: a
/// torn request, whose `cell.end` a restart wrote at `seq` 0, says nothing of its parent. Only
/// the first entry is read.
fn parentOf(root: []const u8, id: u64) ?u64 {
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/cells/{d}/0.seg", .{ root, id }, 0) catch return null;
    const of = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return null;
    defer _ = l.close(@intCast(of));
    var buf: [abi.entry_max]u8 = undefined;
    const n = l.pread(@intCast(of), &buf, buf.len, 0);
    if (l.errno(n) != .SUCCESS) return null;
    const e = entryAt(buf[0..n], 0) orelse return null;
    return if (e.kind == .cell_request) e.parent else null;
}

/// The highest cell id under `<root>/cells` (0 if the directory is absent or holds no cell), by
/// reading its entries with `getdents64` and parsing each numeric name. Ids are serial (OV-11),
/// so this plus one is the next id, never a reused one.
pub fn highestCellId(root: []const u8) u64 {
    var cbuf: [std.fs.max_path_bytes]u8 = undefined;
    const cells = std.fmt.bufPrintSentinel(&cbuf, "{s}/cells", .{root}, 0) catch return 0;
    const of = l.open(cells.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(of) != .SUCCESS) return 0;
    const cfd: l.fd_t = @intCast(of);
    defer _ = l.close(cfd);
    var max_id: u64 = 0;
    var dbuf: [8192]u8 = undefined;
    while (true) {
        const n = l.getdents64(cfd, &dbuf, dbuf.len);
        if (l.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) l.dirent64 = @ptrCast(&dbuf[off]);
            if (d.reclen == 0) break;
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&dbuf[off + 19])), 0);
            off += d.reclen;
            if (d.type != DT_DIR) continue;
            const id = std.fmt.parseInt(u64, name, 10) catch continue;
            if (id > max_id) max_id = id;
        }
    }
    return max_id;
}

/// Whether cell `id`'s stream holds a `cell.end` entry in any of its segments: a cleanly ended
/// cell has one (and its last segment is sealed), an in-flight cell has none (OV-13).
/// Whether cell `id` has a stream: an id taken by a connection that never became a cell has none,
/// and is never ended on restart (LC-03: a stream begins with `cell.request`).
pub fn hasStream(root: []const u8, id: u64) bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const p = std.fmt.bufPrintSentinel(&buf, "{s}/cells/{d}", .{ root, id }, 0) catch return false;
    return l.errno(l.faccessat(l.AT.FDCWD, p.ptr, l.F_OK, 0)) == .SUCCESS;
}

pub fn cellHasEnd(gpa: std.mem.Allocator, root: []const u8, id: u64) bool {
    var seg: u32 = 0;
    while (readCellSeg(gpa, root, id, seg)) |bytes| : (seg += 1) {
        defer gpa.free(bytes);
        if (scanForEnd(bytes)) return true;
    }
    return false;
}

/// Appends every decoded entry of cell `id`'s stream (all its segments, in order) to `out`. Used
/// by `fork` to replay the source cell's capability records (`caps.replay`, FK-02). Each entry's
/// `detail` borrows the segment buffer, which is allocated in `gpa` and kept alive by the caller
/// (a per-request arena): the entries are read within one request. A segment walk stops at its
/// first short, over-long or undecodable record, which is the seal or a torn tail (LC-01). On an
/// allocation failure the load stops where it is; the caller sizes nothing by the count.
pub fn loadEntries(gpa: std.mem.Allocator, root: []const u8, id: u64, out: *std.ArrayListUnmanaged(abi.LedgerEntry)) void {
    var seg: u32 = 0;
    while (readCellSeg(gpa, root, id, seg)) |bytes| : (seg += 1) {
        var off: usize = 0;
        while (entryAt(bytes, off)) |e| {
            out.append(gpa, e) catch return;
            off += abi.encodedEntryLen(e);
        }
    }
}

/// The entry at `off` of a segment, or null at its end: a short, over-long or undecodable record,
/// which is the seal or a torn tail. Its `detail` borrows `bytes`.
fn entryAt(bytes: []const u8, off: usize) ?abi.LedgerEntry {
    if (off + abi.entry_header_len > bytes.len) return null;
    const length = std.mem.readInt(u32, bytes[off + 4 ..][0..4], .little);
    if (length < abi.entry_header_len or length > abi.entry_max) return null;
    if (off + length > bytes.len) return null;
    return abi.decodeEntry(bytes[off .. off + length]) catch null;
}

/// Reads `<root>/cells/<id>/<seg>.seg` into `gpa`, or null if it is absent (past the last one).
pub fn readCellSeg(gpa: std.mem.Allocator, root: []const u8, id: u64, seg: u32) ?[]u8 {
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/cells/{d}/{d}.seg", .{ root, id, seg }, 0) catch return null;
    const of = l.open(path.ptr, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(of) != .SUCCESS) return null;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    const size: usize = @intCast(l.lseek(fd, 0, l.SEEK.END));
    const buf = gpa.alloc(u8, size) catch return null;
    var done: usize = 0;
    while (done < size) {
        const r = l.pread(fd, buf[done..].ptr, size - done, @intCast(done));
        if (l.errno(r) != .SUCCESS or r == 0) {
            gpa.free(buf);
            return null;
        }
        done += r;
    }
    return buf;
}

/// Whether `bytes` holds a `cell.end` entry, walking the entry framing (length at offset 4, kind
/// at offset 2); stops at the first short or over-long record, which is a seal or a torn tail.
fn scanForEnd(bytes: []const u8) bool {
    var off: usize = 0;
    while (off + abi.entry_header_len <= bytes.len) {
        const length = std.mem.readInt(u32, bytes[off + 4 ..][0..4], .little);
        if (length < abi.entry_header_len or length > abi.entry_max or off + length > bytes.len) break;
        const kind = std.mem.readInt(u16, bytes[off + 2 ..][0..2], .little);
        if (kind == @backingInt(abi.LedgerKind.cell_end)) return true;
        off += length;
    }
    return false;
}

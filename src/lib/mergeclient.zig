//! The requester side of `zc merge` (05-snapshots sec. 9). The daemon hands `zc` the cell's
//! change set and read-only blob descriptors (MG-01: the daemon never writes a host tree); `zc`,
//! running as the requester, opens each `write` tree with `openat2` `RESOLVE_BENEATH` and
//! `RESOLVE_NO_SYMLINKS` (MG-04), compares every change with the host file as it is now, shows the
//! diff and its hash (`merge.diffHash`, MG-03), and -- only after the owner approves -- applies
//! exactly the set it hashed: a regular file to a temporary name, synced and renamed after a
//! re-check that the host file still has the content shown (a changed file is a skipped conflict,
//! MG-05); no set-user/group/sticky bit (MG-06). A symbolic link is created only if its target,
//! resolved from its directory, stays beneath the tree (MG-06); otherwise it is refused and
//! reported. Deletions (whiteouts, opaque directories, MG-07) are refused and reported in this
//! increment, not applied -- fail closed -- and carried. The daemon records
//! `merge.show`/`approve`/`result`. The host reads and writes are `mergeapply.zig`.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const lib = @import("lib.zig");
const merge = @import("merge.zig");
const apply = @import("mergeapply.zig");
const host = @import("mergehost.zig");
const record = abi.merge_record;

pub const Error = error{ Protocol, Refused } || lib.RunError || std.mem.Allocator.Error;

pub const Outcome = apply.Outcome;
const Refusal = @import("client.zig").Refusal;

const Item = apply.Item;

/// Runs a merge of `cell` (optionally a named `snapshot`, 64 hex, or empty for the latest
/// capture). `approve_hex` is the owner's `--approve` value (null for none); `interactive` reads
/// the first 12 hex digits of the diff hash from `tty_fd` when there is no `--approve` (CM-03).
/// Writes the diff and progress to `tty_fd` (standard error). Returns the outcome.
pub fn run(gpa: std.mem.Allocator, sock: []const u8, cell: u64, snapshot: []const u8, approve_hex: ?[]const u8, interactive: bool, tty_fd: l.fd_t, refusal: *Refusal) Error!Outcome {
    const fd = lib.connect(sock) catch return error.Connect;
    defer _ = l.close(fd);
    try lib.hello(gpa, fd);
    try sendShow(gpa, fd, cell, snapshot);

    var items: std.ArrayListUnmanaged(Item) = .empty;
    try collect(gpa, fd, &items, refusal);

    // `changes[i]` stays aligned with `items[i]` for the apply; a sorted copy gives the hash
    // (MG-03's canonical order), which the apply order does not affect.
    const changes = try gpa.alloc(merge.Change, items.items.len);
    for (items.items, 0..) |it, i| changes[i] = try toChange(gpa, it);
    const sorted = try gpa.dupe(merge.Change, changes);
    merge.sort(sorted);
    const dh = merge.diffHash(sorted);
    var hexbuf: [2 * abi.entry_hash_len]u8 = undefined;
    const dhex = try gpa.dupe(u8, merge.hashHex(dh, &hexbuf));
    showDiff(tty_fd, sorted, dhex);

    // Report the diff hash; the daemon records `merge.show`.
    try sendObj(gpa, fd, .{ .hash = dhex });
    try recvAck(gpa, fd, refusal);

    const given = try approval(gpa, approve_hex, interactive, tty_fd);
    try sendObj(gpa, fd, .{ .hash = given orelse "", .approved = given != null });
    if (given == null) {
        writeLine(tty_fd, "merge: not approved; nothing applied\n");
        return .{ .gpa = gpa, .hash = dhex, .shown = changes.len };
    }
    try recvAck(gpa, fd, refusal); // a hash not of this diff is refused and recorded (MV-15)
    const unrecorded = try gpa.alloc(bool, items.items.len);
    @memset(unrecorded, false);
    const entry = try sendRecord(gpa, fd, items.items, changes, unrecorded, refusal);
    var eb: [96]u8 = undefined;
    writeLine(tty_fd, std.fmt.bufPrint(&eb, "merge: {s}\n", .{entry}) catch "\n");

    var out = Outcome{ .gpa = gpa, .hash = dhex, .shown = changes.len, .approved = true };
    apply.applyAll(items.items, changes, unrecorded, &out, tty_fd);
    var sbuf: [256]u8 = undefined;
    const summary = std.fmt.bufPrint(&sbuf, "applied={d} conflicts={d} refused={d}", .{ out.applied.items.len, out.conflicts.items.len, out.refused.items.len }) catch "applied";
    try sendObj(gpa, fd, .{ .summary = summary });
    try recvAck(gpa, fd, refusal);
    return out;
}

fn sendShow(gpa: std.mem.Allocator, fd: l.fd_t, cell: u64, snapshot: []const u8) Error!void {
    const req = std.json.Stringify.valueAlloc(gpa, .{ .v = abi.wire.version, .id = @as(u64, 2), .op = "merge.show", .cell = cell, .snapshot = snapshot }, .{}) catch return error.Send;
    defer gpa.free(req);
    try lib.sendFrame(fd, req);
}

/// Collects the change-set frames until the `done` frame, keeping each regular file's blob
/// descriptor (SP-05). An error frame or a closed peer ends collection.
fn collect(gpa: std.mem.Allocator, fd: l.fd_t, out: *std.ArrayListUnmanaged(Item), refusal: *Refusal) Error!void {
    const Frame = struct {
        id: u64 = 0,
        done: bool = false,
        tree: []const u8 = "",
        rel: []const u8 = "",
        kind: []const u8 = "",
        hash: []const u8 = "",
        mode: u16 = 0,
        link: []const u8 = "",
        @"opaque": bool = false,
        err: ?Refusal = null,
    };
    while (true) {
        var blob_fd: l.fd_t = -1;
        const body = lib.recvFrameFd(gpa, fd, &blob_fd) catch return error.Protocol;
        const f = std.json.parseFromSliceLeaky(Frame, gpa, body, .{ .allocate = .alloc_always }) catch return error.Protocol;
        if (f.err) |e| {
            if (blob_fd >= 0) _ = l.close(blob_fd);
            refusal.* = e;
            return error.Refused;
        }
        if (f.done) return;
        var hash = std.mem.zeroes([abi.entry_hash_len]u8);
        if (f.hash.len == 2 * abi.entry_hash_len) _ = std.fmt.hexToBytes(&hash, f.hash) catch {};
        try out.append(gpa, .{ .tree = f.tree, .rel = f.rel, .kind = f.kind, .hash = hash, .mode = sanitizeMode(f.mode), .link = f.link, .opaque_dir = f.@"opaque", .blob_fd = blob_fd });
    }
}

/// The permission bits to apply, with the set-user/group and sticky bits cleared (MG-06).
fn sanitizeMode(mode: u16) u16 {
    return mode & 0o777;
}

/// Builds the canonical change for one item: its host-before hash (the current host file's
/// content, or null if absent), and the cell-after hash (null for a deletion). Reads the host
/// file beneath its tree with `RESOLVE_BENEATH`, so a path cannot escape the tree (MG-04).
fn toChange(gpa: std.mem.Allocator, it: Item) Error!merge.Change {
    const is_delete = std.mem.eql(u8, it.kind, "whiteout") or it.opaque_dir;
    const is_dir = std.mem.eql(u8, it.kind, "dir") and !it.opaque_dir;
    const before = host.hostHash(it.tree, it.rel);
    const display = std.fmt.allocPrint(gpa, "{s}/{s}", .{ it.tree, it.rel }) catch return error.Protocol;
    return .{
        .path = display,
        .before = before,
        .after = if (is_delete) null else it.hash,
        .mode = it.mode,
        .dir = is_dir,
        .symlink = if (std.mem.eql(u8, it.kind, "symlink")) it.link else "",
    };
}

fn writeLine(fd: l.fd_t, s: []const u8) void {
    _ = l.write(fd, s.ptr, s.len);
}

fn sendObj(gpa: std.mem.Allocator, fd: l.fd_t, value: anytype) Error!void {
    const body = std.json.Stringify.valueAlloc(gpa, value, .{}) catch return error.Send;
    defer gpa.free(body);
    try lib.sendFrame(fd, body);
}

fn recvAck(gpa: std.mem.Allocator, fd: l.fd_t, refusal: *Refusal) Error!void {
    _ = try recvEntry(gpa, fd, refusal);
}

/// Reads an answer: the entry hash it names, empty for none, or the refusal it carries.
pub fn recvEntry(gpa: std.mem.Allocator, fd: l.fd_t, refusal: *Refusal) Error![]const u8 {
    const body = lib.recvFrame(gpa, fd) catch return error.Protocol;
    const R = struct {
        id: u64 = 0,
        ok: ?struct { ok: bool = false, entry: []const u8 = "" } = null,
        err: ?Refusal = null,
    };
    const p = std.json.parseFromSliceLeaky(
        R,
        gpa,
        body,
        .{ .allocate = .alloc_always },
    ) catch return error.Protocol;
    if (p.err) |e| {
        refusal.* = e;
        return error.Refused;
    }
    return if (p.ok) |o| o.entry else error.Protocol;
}

/// Hands the daemon a sealed copy of each host file the merge replaces (MV-01) and the record of
/// the paths it applies (MV-02); returns the hash of the `merge.approve` that names them. A host
/// object no merge records, or a file changed since the diff, is refused: nothing applied (MV-03).
/// A path whose parent cannot be opened is marked in `unrecorded`, and the apply refuses it.
fn sendRecord(
    gpa: std.mem.Allocator,
    fd: l.fd_t,
    items: []const Item,
    changes: []const merge.Change,
    unrecorded: []bool,
    refusal: *Refusal,
) Error![]const u8 {
    var lines: std.ArrayListUnmanaged(record.Line) = .empty;
    for (items, changes, unrecorded) |it, c, *skip| {
        const after = try afterState(gpa, it) orelse continue; // refused: a deletion, FIFO, socket
        const s = host.state(it.tree, it.rel);
        skip.* = s.kind == .blocked;
        if (skip.*) continue;
        const before = try beforeState(gpa, s) orelse
            return refuseMerge(gpa, fd, "merge: not a file, link or directory: ", c.path, refusal);
        if (s.kind == .regular) {
            const stale = "merge: changed on the host since the diff, or above 32 MiB: ";
            const want = c.before orelse return refuseMerge(gpa, fd, stale, c.path, refusal);
            const m = host.preimage(it.tree, it.rel, want) catch
                return refuseMerge(gpa, fd, stale, c.path, refusal);
            defer _ = l.close(m);
            try sendObjFd(gpa, fd, .{ .pre = before.hash }, m);
        }
        const ln: record.Line = .{
            .tree = it.tree,
            .rel = it.rel,
            .before = before,
            .after = after,
        };
        try lines.append(gpa, ln);
    }
    const bytes = record.encode(gpa, lines.items) catch return error.OutOfMemory;
    const m = host.sealed(bytes) catch return error.Send;
    defer _ = l.close(m);
    try sendObjFd(gpa, fd, .{ .record = true }, m);
    return recvEntry(gpa, fd, refusal);
}

/// The record's form of a host object, null for one no merge records (`other`, `blocked`).
fn beforeState(gpa: std.mem.Allocator, s: host.State) Error!?record.State {
    return switch (s.kind) {
        .absent => .{},
        .dir => .{ .kind = .dir, .mode = s.mode },
        .symlink => .{ .kind = .symlink, .mode = s.mode, .link = try gpa.dupe(u8, s.link()) },
        .regular => .{ .kind = .regular, .mode = s.mode, .hash = try hexOf(gpa, s.hash) },
        .other, .blocked => null,
    };
}

fn hexOf(gpa: std.mem.Allocator, h: [abi.entry_hash_len]u8) Error![]const u8 {
    return gpa.dupe(u8, &std.fmt.bytesToHex(h, .lower));
}

/// The state the apply gives a path, null for one it refuses (MG-06, MG-07).
fn afterState(gpa: std.mem.Allocator, it: Item) Error!?record.State {
    if (it.opaque_dir) return null;
    if (std.mem.eql(u8, it.kind, "dir")) return .{ .kind = .dir, .mode = it.mode };
    if (std.mem.eql(u8, it.kind, "symlink"))
        return .{ .kind = .symlink, .mode = 0o777, .link = it.link };
    if (!std.mem.eql(u8, it.kind, "regular")) return null;
    return .{ .kind = .regular, .mode = it.mode, .hash = try hexOf(gpa, it.hash) };
}

/// Tells the daemon why the merge or revert stops, which it records and answers as a refusal
/// (MV-15).
pub fn refuseMerge(
    gpa: std.mem.Allocator,
    fd: l.fd_t,
    why: []const u8,
    path: []const u8,
    refusal: *Refusal,
) Error {
    const msg = std.fmt.allocPrint(gpa, "{s}{s}", .{ why, path }) catch return error.OutOfMemory;
    try sendObj(gpa, fd, .{ .refuse = msg });
    _ = try recvEntry(gpa, fd, refusal);
    return error.Protocol; // the daemon answers a refusal with one
}

fn sendObjFd(gpa: std.mem.Allocator, fd: l.fd_t, value: anytype, pass_fd: l.fd_t) Error!void {
    const body = std.json.Stringify.valueAlloc(gpa, value, .{}) catch return error.Send;
    defer gpa.free(body);
    try lib.sendFrameFd(fd, body, pass_fd);
}

// --- Showing the diff and deciding approval ---------------------------------------------

/// Prints the changes (one marked line each) and the diff hash to `tty_fd` (DF-01 marks).
fn showDiff(tty_fd: l.fd_t, sorted: []const merge.Change, dhex: []const u8) void {
    var buf: [std.fs.max_path_bytes + 8]u8 = undefined;
    for (sorted) |c| {
        const mark: u8 = if (c.after == null) '-' else if (c.before == null) '+' else 'M';
        const line = std.fmt.bufPrint(&buf, "  {c} {s}\n", .{ mark, c.path }) catch continue;
        writeLine(tty_fd, line);
    }
    var hb: [96]u8 = undefined;
    writeLine(tty_fd, std.fmt.bufPrint(&hb, "diff hash: {s}\n", .{dhex}) catch "\n");
}

/// The owner's approval (CM-03): `--approve <hash>`, else with a terminal the digits typed on
/// it, else none, and the merge only shows. The daemon checks it is the diff shown (MV-15).
fn approval(
    gpa: std.mem.Allocator,
    approve_hex: ?[]const u8,
    interactive: bool,
    tty_fd: l.fd_t,
) Error!?[]const u8 {
    if (approve_hex) |a| return a;
    if (!interactive) return null;
    writeLine(tty_fd, "approve? type the first 12 hex digits of the diff hash: ");
    var buf: [64]u8 = undefined;
    const n = l.read(tty_fd, &buf, buf.len);
    if (l.errno(n) != .SUCCESS or n == 0) return null;
    return try gpa.dupe(u8, std.mem.trim(u8, buf[0..n], " \t\r\n"));
}

//! Recovering and replaying a cell's files (04-ledger LB-03, R-LED-04; 05-snapshots sec. 7,
//! R-SNP-04): a point of the cell's stream resolves to a manifest (SN-08), whose paths are
//! materialized into a destination directory -- regular files from their content blobs, checked
//! against the recorded hash, and the directories and symbolic links of the manifest. The stream
//! and the blobs come from the daemon as the caller or from a copied ledger (`source.zig`,
//! 10-interfaces CM-12); the files are written by `zc` as the caller, never by the daemon (RP-04).

const std = @import("std");
const abi = @import("abi");
const source = @import("source.zig");
const Refusal = @import("client.zig").Refusal;
const l = std.os.linux;
const Source = source.Source;

pub const Error = source.Error;

/// What a recovery materialized, for the caller to report.
pub const Stats = struct { dirs: u64 = 0, files: u64 = 0, symlinks: u64 = 0, bytes: u64 = 0 };

/// Where the files go and where they come from: the source, the cell, the manifest that lists
/// them (the snapshot `blob.read` names), and the refusal of a daemon read.
const Ctx = struct { src: Source, gpa: std.mem.Allocator, id: u64, manifest: [abi.entry_hash_len]u8, refusal: *Refusal };

/// Materializes manifest `manifest_hash` of cell `id` into the empty directory `dest`.
pub fn materializeManifest(src: Source, gpa: std.mem.Allocator, id: u64, manifest_hash: [abi.entry_hash_len]u8, dest: []const u8, refusal: *Refusal) Error!Stats {
    const ctx = Ctx{ .src = src, .gpa = gpa, .id = id, .manifest = manifest_hash, .refusal = refusal };
    const mbytes = try source.blob(src, gpa, id, manifest_hash, manifest_hash, refusal);
    var reader = abi.manifest.Reader.init(mbytes) catch return error.BadManifest;
    var dbuf: [std.fs.max_path_bytes]u8 = undefined;
    const dz = std.fmt.bufPrintSentinel(&dbuf, "{s}", .{dest}, 0) catch return error.Io;
    const dof = l.open(dz.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
    if (l.errno(dof) != .SUCCESS) return error.Io;
    const dest_fd: l.fd_t = @intCast(dof);
    defer _ = l.close(dest_fd);
    var stats: Stats = .{};
    while (reader.next() catch return error.BadManifest) |item| try materialize(ctx, dest_fd, item, &stats);
    return stats;
}

/// A point of cell `id`'s history as a manifest hash: 64 hex digits are a snapshot identifier
/// (SN-08), a decimal the `seq` of a `file.capture` or `snap.create`, and null the last capture.
pub fn resolvePoint(src: Source, gpa: std.mem.Allocator, id: u64, spec: ?[]const u8, refusal: *Refusal) anyerror![abi.entry_hash_len]u8 {
    if (spec) |s| if (s.len == 2 * abi.entry_hash_len) return parseHash(s);
    const want: ?u64 = if (spec) |s| std.fmt.parseInt(u64, s, 10) catch return error.BadManifest else null;
    const Find = struct {
        want: ?u64,
        found: ?[abi.entry_hash_len]u8 = null,
        fn each(f: *@This(), e: abi.LedgerEntry) anyerror!void {
            if (f.want) |w| {
                if (e.seq == w and holdsManifest(e)) f.found = e.content;
            } else if (e.kind == .file_capture and holdsManifest(e)) f.found = e.content;
        }
    };
    var f = Find{ .want = want };
    try source.entries(src, gpa, id, refusal, &f, Find.each);
    return f.found orelse error.NoCapture;
}

/// The manifest replay reproduces at snapshot `to` from snapshot `from` (RP-01): after `from`'s
/// `snap.create`, each capture, snapshot and rollback sets the current manifest (RP-03), and the
/// reproduced state is `to`'s once a `snap.create` names it (RP-02).
pub fn replayManifest(src: Source, gpa: std.mem.Allocator, id: u64, from: [abi.entry_hash_len]u8, to: [abi.entry_hash_len]u8, refusal: *Refusal) anyerror![abi.entry_hash_len]u8 {
    const Walk = struct {
        from: [abi.entry_hash_len]u8,
        to: [abi.entry_hash_len]u8,
        current: [abi.entry_hash_len]u8,
        started: bool = false,
        reached: bool = false,
        fn each(w: *@This(), e: abi.LedgerEntry) anyerror!void {
            if (w.reached) return;
            if (!w.started) { // everything up to and including the `from` snapshot is skipped
                w.started = e.kind == .snap_create and std.mem.eql(u8, &e.content, &w.from);
                return;
            }
            if (holdsManifest(e) or e.kind == .cell_rollback) w.current = e.content;
            w.reached = e.kind == .snap_create and std.mem.eql(u8, &w.current, &w.to);
        }
    };
    var w = Walk{ .from = from, .to = to, .current = from };
    try source.entries(src, gpa, id, refusal, &w, Walk.each);
    return if (w.reached) w.current else error.NoCapture;
}

/// Whether `e` is a point with a manifest: a capture or a snapshot that did not fail (SN-11).
fn holdsManifest(e: abi.LedgerEntry) bool {
    return (e.kind == .file_capture or e.kind == .snap_create) and e.outcome == .allowed;
}

/// Parses a 64-character hex identifier into a 32-byte hash (SN-08).
pub fn parseHash(id_hex: []const u8) Error![abi.entry_hash_len]u8 {
    var h: [abi.entry_hash_len]u8 = undefined;
    if (id_hex.len != 2 * h.len) return error.BadManifest;
    _ = std.fmt.hexToBytes(&h, id_hex) catch return error.BadManifest;
    return h;
}

/// Materializes one manifest entry safely under `dest_fd`. The entry's tree and path are
/// untrusted (a manifest can be tampered or come from another host, LV-03), so each component
/// is validated -- non-empty, not "." or ".." -- and opened relative to `dest_fd` without
/// following a symbolic link, so a crafted path (`..`, an absolute path, or a symlink ancestor)
/// can never write outside `dest` (SC-01, SC-11). The leaf is created relative to its parent
/// descriptor, never by a path resolved from the root again.
fn materialize(ctx: Ctx, dest_fd: l.fd_t, item: abi.manifest.Reader.Item, stats: *Stats) Error!void {
    // No bound on depth, as the capture has none (SN-12): the manifest's own lengths bound it.
    const slashes = std.mem.count(u8, item.tree, "/") + std.mem.count(u8, item.entry.path, "/");
    const comps = ctx.gpa.alloc([]const u8, slashes + 2) catch return error.Io;
    defer ctx.gpa.free(comps);
    const n = split(comps, item.tree, item.entry.path) catch return error.BadManifest;
    if (n == 0) return; // nothing to place
    // Descend into every component but the last, creating directories as needed, on NOFOLLOW
    // descriptors rooted at `dest_fd`. The last component is the leaf, handled by kind.
    var dir = dest_fd;
    for (comps[0 .. n - 1]) |c| {
        const next = descend(dir, c) catch |e| {
            if (dir != dest_fd) _ = l.close(dir);
            return e;
        };
        if (dir != dest_fd) _ = l.close(dir);
        dir = next;
    }
    defer if (dir != dest_fd) {
        _ = l.close(dir);
    };
    try leaf(ctx, dir, comps[n - 1], item.entry, stats);
}

/// Creates (if needed) and opens the directory `name` under `parent`, without following a
/// symbolic link; `EEXIST` on an existing directory is fine, but a symbolic link in its place
/// is refused by `NOFOLLOW` (SC-11).
fn descend(parent: l.fd_t, name: []const u8) Error!l.fd_t {
    var nb: [256]u8 = undefined;
    const nz = std.fmt.bufPrintSentinel(&nb, "{s}", .{name}, 0) catch return error.Io;
    const rc = l.mkdirat(parent, nz.ptr, 0o755);
    const me = l.errno(rc);
    if (me != .SUCCESS and me != .EXIST) return error.Io;
    const of = l.openat(parent, nz.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
    if (l.errno(of) != .SUCCESS) return error.Io;
    return @intCast(of);
}

/// Materializes the leaf `name` of an entry under its parent directory descriptor.
fn leaf(ctx: Ctx, parent: l.fd_t, name: []const u8, e: abi.manifest.Entry, stats: *Stats) Error!void {
    var nb: [256]u8 = undefined;
    const nz = std.fmt.bufPrintSentinel(&nb, "{s}", .{name}, 0) catch return error.Io;
    switch (e.kind) {
        .dir => {
            const rc = l.mkdirat(parent, nz.ptr, e.mode);
            const me = l.errno(rc);
            if (me != .SUCCESS and me != .EXIST) return error.Io;
            stats.dirs += 1;
        },
        .regular => {
            const bytes = try source.blob(ctx.src, ctx.gpa, ctx.id, ctx.manifest, e.hash, ctx.refusal);
            defer ctx.gpa.free(bytes);
            try writeAt(parent, nz, bytes, e.mode);
            stats.files += 1;
            stats.bytes += bytes.len;
        },
        .symlink => {
            var tb: [std.fs.max_path_bytes]u8 = undefined;
            const target = std.fmt.bufPrintSentinel(&tb, "{s}", .{e.link}, 0) catch return error.Io;
            if (l.errno(l.symlinkat(target.ptr, parent, nz.ptr)) != .SUCCESS) return error.Io;
            stats.symlinks += 1;
        },
        // A FIFO, socket or whiteout carries no content to recover byte for byte; the directory
        // structure around them is recovered. Faithful replay of these forms arrives with the
        // snapshot materialize of a later increment (05-snapshots sec. 7).
        .fifo, .socket, .whiteout, _ => {},
    }
}

/// Splits `tree` (absolute) and the relative `path` into their components into `buf`, rejecting
/// any empty, "." or ".." component (so the walk stays beneath `dest`). Empty components from a
/// leading or doubled slash are dropped; a "." or ".." is an error (BadManifest). Returns the
/// count; `buf` is to hold one more than the slashes of the two.
fn split(buf: [][]const u8, tree: []const u8, path: []const u8) Error!usize {
    var n: usize = 0;
    for ([_][]const u8{ tree, path }) |s| {
        var it = std.mem.tokenizeScalar(u8, s, '/');
        while (it.next()) |c| {
            if (std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return error.BadManifest;
            if (n >= buf.len) return error.Walk;
            buf[n] = c;
            n += 1;
        }
    }
    return n;
}

fn writeAt(parent: l.fd_t, name: [:0]const u8, bytes: []const u8, mode: u16) Error!void {
    const of = l.openat(parent, name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true }, mode);
    if (l.errno(of) != .SUCCESS) return error.Io;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    var off: usize = 0;
    while (off < bytes.len) {
        const nw = l.write(fd, bytes[off..].ptr, bytes.len - off);
        const we = l.errno(nw);
        if (we == .INTR) continue;
        if (we != .SUCCESS or nw == 0) return error.Io;
        off += nw;
    }
}

// --- Tests ------------------------------------------------------------------------------

test "the last capture of an absent stream is no capture" {
    var refusal: Refusal = .{};
    const src = Source{ .files = .{ .ledger_dir = "/nonexistent/ledger", .blobs_dir = "/nonexistent/blobs" } };
    try std.testing.expectError(error.NoCapture, resolvePoint(src, std.testing.allocator, 999, null, &refusal));
}

test "parseHash accepts 64 hex and refuses the wrong length or non-hex" {
    const h = try parseHash("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    try std.testing.expectEqual(@as(u8, 0x00), h[0]);
    try std.testing.expectEqual(@as(u8, 0xff), h[31]);
    try std.testing.expectError(error.BadManifest, parseHash("abcd")); // too short
    try std.testing.expectError(error.BadManifest, parseHash("zz112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"));
}
test "split drops empty components and refuses . and .." {
    var buf: [8][]const u8 = undefined;
    const n = try split(&buf, "/srv/project", "a/b");
    try std.testing.expectEqual(@as(usize, 4), n);
    try std.testing.expectEqualStrings("srv", buf[0]);
    try std.testing.expectEqualStrings("project", buf[1]);
    try std.testing.expectEqualStrings("a", buf[2]);
    try std.testing.expectEqualStrings("b", buf[3]);
    // A leading or doubled slash contributes no component, so an "absolute" path is contained.
    const m = try split(&buf, "/tmp", "/etc//x");
    try std.testing.expectEqual(@as(usize, 3), m);
    try std.testing.expectEqualStrings("tmp", buf[0]);
    try std.testing.expectEqualStrings("etc", buf[1]);
    // A traversal component is refused.
    try std.testing.expectError(error.BadManifest, split(&buf, "/tmp", "../escape"));
    try std.testing.expectError(error.BadManifest, split(&buf, "/..", "x"));
}

test "an entry 300 directories deep is recovered (05-snapshots SN-12, LB-03)" {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    var buf: [96]u8 = undefined;
    const stamp = .{ l.getpid(), ts.nsec };
    const root = try std.fmt.bufPrintSentinel(&buf, "/tmp/zc-recover-{d}-{d}", stamp, 0);
    try std.testing.expect(l.errno(l.mkdir(root.ptr, 0o700)) == .SUCCESS);
    defer {
        const argv = [_:null]?[*:0]const u8{ "/usr/bin/rm", "-rf", root.ptr };
        const envp = [_:null]?[*:0]const u8{};
        const pid = l.fork();
        if (pid == 0) {
            _ = l.execve("/usr/bin/rm", &argv, &envp);
            l.exit(127);
        }
        var st: i32 = 0;
        _ = l.waitpid(@intCast(pid), &st, 0);
    }
    const top: l.fd_t = @intCast(l.open(root.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0));
    defer _ = l.close(top);
    var stats: Stats = .{};
    const deep = comptime blk: {
        var parts: []const u8 = "";
        for (0..300) |_| parts = parts ++ "d/";
        break :blk parts ++ "leaf";
    };
    const item = abi.manifest.Reader.Item{ .section_index = 0, .tree = "/w", .entry = .{ .path = deep, .kind = .dir, .mode = 0o755 } };
    var refusal: Refusal = .{};
    const ctx = Ctx{ .src = .{ .files = .{ .ledger_dir = "", .blobs_dir = "" } }, .gpa = std.testing.allocator, .id = 1, .manifest = @splat(0), .refusal = &refusal };
    try materialize(ctx, top, item, &stats);
    try std.testing.expectEqual(@as(u64, 1), stats.dirs);
}

test "the last capture is the last that gave a manifest (SN-11)" {
    const failed = abi.LedgerEntry{ .kind = .file_capture, .seq = 1, .time = 1, .cell = 1, .outcome = .failed };
    var good = failed;
    good.outcome = .allowed;
    try std.testing.expect(holdsManifest(good));
    try std.testing.expect(!holdsManifest(failed));
    good.kind = .snap_create;
    try std.testing.expect(holdsManifest(good));
    good.kind = .cell_start;
    try std.testing.expect(!holdsManifest(good));
}

//! Restoring a snapshot into a cell's overlay upper directories (05-snapshots sec. 5, step 4):
//! the inverse of the capture walk. Given a snapshot identifier (its manifest's hash, SN-08), it
//! empties each upper directory and its work directory and materializes the manifest's entries
//! into the upper directory, so that when the cell is built again the overlay presents exactly
//! the snapshot's file state. It runs in the capture worker's user namespace (the cell's
//! identities mapped), so every file it writes is owned by the cell user, as the cell's own
//! writes were; the daemon holds no capability and writes no cell file (SC-06).
//!
//! Regular files come from their content blobs (verified against the recorded hash), with their
//! recorded permission bits; directories and symbolic links are recreated. Whiteouts and opaque
//! marks -- the forms that record deletions against an overlay's lower tree -- are not restored in
//! this increment; a scratch overlay has an empty lower, so clearing the upper is a faithful
//! rollback of everything written there (the host-lower case is carried, 05-snapshots sec. 5).

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux");
const blobs = @import("blobs.zig");
const abi = @import("abi");
const manifest = abi.manifest;

pub const Store = blobs.Store;
pub const hash_len = blobs.hash_len;

pub const Error = error{ Io, Walk, Blob, BadManifest } || blobs.Error || std.mem.Allocator.Error;

/// One upper directory to reset: its index `n` under `<cell_dir>/upper` and `<cell_dir>/work`.
pub const Dir = struct { index: u32, tree: []const u8 };

/// What a restore materialized, for the caller to report.
pub const Result = struct { dirs: u64 = 0, files: u64 = 0, symlinks: u64 = 0, bytes: u64 = 0 };

/// Restores the snapshot named by `snapshot_hash` into the cell's upper directories under
/// `cell_dir`. Every directory in `dirs` is emptied first (its upper and work trees), so an upper
/// directory the snapshot does not mention is reset too; then the manifest's entries are
/// materialized into `upper/<section index>`. The manifest blob and every content blob are read
/// from `store` and verified against their hashes.
pub fn run(gpa: std.mem.Allocator, store: *Store, cell_dir: []const u8, snapshot_hash: [hash_len]u8, dirs: []const Dir) Error!Result {
    try makeSkeleton(gpa, cell_dir);
    for (dirs) |d| try resetDir(gpa, cell_dir, d.index);
    const mbytes = store.read(gpa, snapshot_hash) catch return error.Blob;
    defer gpa.free(mbytes);
    var reader = manifest.Reader.init(mbytes) catch return error.BadManifest;
    var res: Result = .{};
    var last: Last = .{};
    defer last.drop();
    while (reader.next() catch return error.BadManifest) |item| {
        try place(gpa, store, cell_dir, item, &last, &res);
    }
    return res;
}

/// Creates the cell directory and its `upper/`, `work/` and `empty/` parents, so a snapshot can
/// be materialized into a cell that does not exist yet (a fork of a snapshot, FK-03). Idempotent
/// (`mkdir` tolerates an existing directory), so a rollback -- whose cell directory already
/// exists -- is unaffected. The worker is user-namespace root (the cell user mapped), so the
/// directories are owned by `zcore`, as the cell build (`view.makeTree`) makes them.
fn makeSkeleton(gpa: std.mem.Allocator, cell_dir: []const u8) Error!void {
    try mk(gpa, cell_dir, "");
    inline for (.{ "upper", "work", "empty" }) |sub| try mk(gpa, cell_dir, sub);
}

fn mk(gpa: std.mem.Allocator, cell_dir: []const u8, sub: []const u8) Error!void {
    const path = if (sub.len == 0)
        std.fmt.allocPrintSentinel(gpa, "{s}", .{cell_dir}, 0) catch return error.Io
    else
        std.fmt.allocPrintSentinel(gpa, "{s}/{s}", .{ cell_dir, sub }, 0) catch return error.Io;
    defer gpa.free(path);
    linux.mkdir(path.ptr, 0o700) catch return error.Io;
}

/// Empties `<cell_dir>/upper/<n>` and `<cell_dir>/work/<n>` and recreates them empty (0755), so
/// the restore starts from a clean upper directory (step 4, "empty the work directories").
fn resetDir(gpa: std.mem.Allocator, cell_dir: []const u8, n: u32) Error!void {
    try clearAndMake(gpa, cell_dir, "upper", n);
    try clearAndMake(gpa, cell_dir, "work", n);
}

fn clearAndMake(gpa: std.mem.Allocator, cell_dir: []const u8, which: []const u8, n: u32) Error!void {
    const path = std.fmt.allocPrintSentinel(gpa, "{s}/{s}/{d}", .{ cell_dir, which, n }, 0) catch return error.Io;
    defer gpa.free(path);
    linux.removeTree(path.ptr) catch return error.Io; // nothing is restored over what is left
    linux.mkdir(path.ptr, 0o755) catch return error.Io;
    // The directory is owned by the cell user, as the cell build makes it (the worker is
    // namespace-root, mapping to `zcore`, so a fresh node is `zcore`-owned until chowned).
    if (l.errno(l.chown(path.ptr, abi.cell_uid, abi.cell_gid)) != .SUCCESS) return error.Io;
}

/// Materializes one manifest entry into `upper/<section index>` under `cell_dir`, creating any
/// parent directories. The path is the cell's own (its snapshot), but each component is still
/// validated and opened without following a symbolic link, so a damaged manifest cannot escape
/// the upper directory (SC-01, SC-11).
fn place(gpa: std.mem.Allocator, store: *Store, cell_dir: []const u8, item: manifest.Reader.Item, last: *Last, res: *Result) Error!void {
    const path = item.entry.path;
    const slash = std.mem.lastIndexOfScalar(u8, path, '/');
    const name = path[if (slash) |at| at + 1 else 0..];
    if (name.len == 0) return;
    try last.enter(gpa, cell_dir, item.section_index, if (slash) |at| path[0..at] else "");
    try leaf(gpa, store, last.fd, try component(name), item.entry, res);
}

/// The directory the last entry was placed in. Entries come in path order, so the next is mostly
/// in it or beneath it, and a long path is then walked once and not from the top for each entry.
const Last = struct {
    fd: l.fd_t = -1,
    section: u32 = 0,
    /// Its path in the section, borrowed from the manifest.
    dir: []const u8 = "",

    fn drop(s: *Last) void {
        if (s.fd >= 0) _ = l.close(s.fd);
        s.fd = -1;
    }

    /// Opens `dir` of section `section`, one directory open at a time, from where it already is
    /// when `dir` is there or beneath, else from the section's top.
    fn enter(s: *Last, gpa: std.mem.Allocator, cell_dir: []const u8, section: u32, dir: []const u8) Error!void {
        const beneath = s.fd >= 0 and s.section == section and std.mem.startsWith(u8, dir, s.dir) and
            (s.dir.len == 0 or dir.len == s.dir.len or dir[s.dir.len] == '/');
        if (!beneath) {
            s.drop();
            const top = std.fmt.allocPrintSentinel(gpa, "{s}/upper/{d}", .{ cell_dir, section }, 0) catch return error.Io;
            defer gpa.free(top);
            const of = l.open(top.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
            if (l.errno(of) != .SUCCESS) return error.Io;
            s.* = .{ .fd = @intCast(of), .section = section };
        }
        var parts = std.mem.tokenizeScalar(u8, dir[s.dir.len..], '/');
        while (parts.next()) |part| {
            const next = try descend(s.fd, try component(part));
            _ = l.close(s.fd);
            s.fd = next;
        }
        s.dir = dir;
    }
};

fn descend(parent: l.fd_t, name: []const u8) Error!l.fd_t {
    var nb: [256]u8 = undefined;
    const nz = std.fmt.bufPrintSentinel(&nb, "{s}", .{name}, 0) catch return error.Io;
    const rc = l.mkdirat(parent, nz.ptr, 0o755);
    const me = l.errno(rc);
    if (me != .SUCCESS and me != .EXIST) return error.Io;
    if (me == .SUCCESS) chownCell(parent, nz, 0); // a dir we created is owned by the cell
    const of = l.openat(parent, nz.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
    if (l.errno(of) != .SUCCESS) return error.Io;
    return @intCast(of);
}

/// Chowns a node just created under `parent` to the cell's uid/gid, so the restored upper is owned
/// by the cell user (the worker is namespace-root). `flags` carries `AT.SYMLINK_NOFOLLOW` for a
/// symbolic link so its target is not followed.
fn chownCell(parent: l.fd_t, name: [:0]const u8, flags: u32) void {
    _ = l.fchownat(parent, name.ptr, abi.cell_uid, abi.cell_gid, flags);
}

fn leaf(gpa: std.mem.Allocator, store: *Store, parent: l.fd_t, name: []const u8, e: manifest.Entry, res: *Result) Error!void {
    var nb: [256]u8 = undefined;
    const nz = std.fmt.bufPrintSentinel(&nb, "{s}", .{name}, 0) catch return error.Io;
    switch (e.kind) {
        .dir => {
            const rc = l.mkdirat(parent, nz.ptr, e.mode);
            const me = l.errno(rc);
            if (me != .SUCCESS and me != .EXIST) return error.Io;
            chownCell(parent, nz, 0);
            res.dirs += 1;
        },
        .regular => {
            const bytes = store.read(gpa, e.hash) catch return error.Blob;
            defer gpa.free(bytes);
            try writeAt(parent, nz, bytes, e.mode);
            chownCell(parent, nz, 0);
            res.files += 1;
            res.bytes += bytes.len;
        },
        .symlink => {
            var tb: [std.fs.max_path_bytes]u8 = undefined;
            const target = std.fmt.bufPrintSentinel(&tb, "{s}", .{e.link}, 0) catch return error.Io;
            if (l.errno(l.symlinkat(target.ptr, parent, nz.ptr)) != .SUCCESS) return error.Io;
            chownCell(parent, nz, l.AT.SYMLINK_NOFOLLOW);
            res.symlinks += 1;
        },
        // Whiteouts and opaque marks (deletions against a lower tree) are carried; a scratch
        // overlay has no lower, so clearing the upper already removed everything (sec. 5).
        .fifo, .socket, .whiteout, _ => {},
    }
}

/// A component of a manifest's path: never `.` or `..` (SC-11).
fn component(c: []const u8) Error![]const u8 {
    if (std.mem.eql(u8, c, ".") or std.mem.eql(u8, c, "..")) return error.BadManifest;
    return c;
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

test "a manifest path's component is never . or .. (SC-11)" {
    try std.testing.expectEqualStrings("a", try component("a"));
    for ([_][]const u8{ ".", ".." }) |bad|
        try std.testing.expectError(error.BadManifest, component(bad));
}

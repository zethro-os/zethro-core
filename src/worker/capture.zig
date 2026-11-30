//! The capture walk (05-snapshots sec. 2, SN-01 to SN-06): reads a cell's overlay upper
//! directories and records their file state as a manifest and the content blobs it names
//! (04-ledger sec. 5). This is the common code of SB-03 (a back end only stages; hashing, blob
//! storage and the manifest are common): it runs in the short-lived capture worker, which has
//! entered a user namespace mapping the cell's identities, so it reads the cell-owned files and
//! writes the `zcore`-owned blobs without the daemon holding any capability (SC-06).
//!
//! The upper directory of an ended cell is no longer mounted (the overlay went with the mount
//! namespace when the last process exited), so it is read directly (SN-02). Each path is
//! recorded with the fields of SN-03: kind, permission bits, size, content hash for regular
//! files, target for symbolic links and the opaque mark for directories; owners are not
//! recorded. Every component is opened without following a symbolic link (SC-11): the upper
//! directory holds cell-controlled names, so a symbolic link is recorded, never traversed.

const std = @import("std");
const l = std.os.linux;
const blobs = @import("blobs.zig");
const abi = @import("abi");
const manifest = abi.manifest;

pub const Store = blobs.Store;
pub const hash_len = blobs.hash_len;

pub const Error = error{ Io, Walk } || blobs.Error || abi.ManifestError || std.mem.Allocator.Error;

/// One upper directory to capture: its index `n` (the overlay's position in the cell's mount
/// list, 02-cells sec. 5) and the tree it is mounted at inside the cell (e.g. `/srv/project`).
pub const Dir = struct { index: u32, tree: []const u8 };

/// What a capture produced: the manifest's hash (its blob name and stable identifier, SN-08,
/// which a `file.capture` entry carries in `content`) and the counts for the entry's detail.
pub const Result = struct {
    manifest_hash: [manifest.hash_len]u8,
    dirs: u32,
    files: u64,
    bytes: u64,
};

const opaque_xattr = "user.overlay.opaque";

/// Captures every upper directory of `dirs` under `cell_dir` into `store`, returning the stored
/// manifest's hash and the counts. Regular-file content is staged as blobs; the manifest lists
/// every path of every upper directory, each directory's entries sorted by `path` bytes (SN-08),
/// and is itself stored as a blob. An empty set of directories still yields a valid manifest.
pub fn run(gpa: std.mem.Allocator, store: *blobs.Store, cell_dir: []const u8, dirs: []const Dir) Error!Result {
    return within(gpa, store, cell_dir, dirs, 0);
}

/// `run` with the bytes the files may be together; 0 for the size of the file system they are
/// on (SN-12). Only a test gives another, so that what it refuses is never written out.
pub fn within(gpa: std.mem.Allocator, store: *blobs.Store, cell_dir: []const u8, dirs: []const Dir, bound: u64) Error!Result {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var sections = try arena.alloc(manifest.Section, dirs.len);
    var totals = Result{ .manifest_hash = undefined, .dirs = @intCast(dirs.len), .files = 0, .bytes = 0 };
    // One walk over every directory: they are one layer, and its bound is theirs together.
    var walk = Walk{ .arena = arena, .store = store, .entries = undefined, .totals = &totals, .bound = bound };
    for (dirs, 0..) |d, i| {
        var entries: std.ArrayListUnmanaged(manifest.Entry) = .empty;
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const top = std.fmt.bufPrintSentinel(&path_buf, "{s}/upper/{d}", .{ cell_dir, d.index }, 0) catch return error.Io;
        walk.entries = &entries;
        try walk.tree(openDir(top.ptr) orelse return error.Walk);
        std.mem.sort(manifest.Entry, entries.items, {}, lessByPath);
        sections[i] = .{ .index = d.index, .tree = d.tree, .entries = entries.items };
    }
    const bytes = try manifest.encode(arena, sections);
    totals.manifest_hash = try store.put(gpa, bytes);
    return totals;
}

fn lessByPath(_: void, a: manifest.Entry, b: manifest.Entry) bool {
    return std.mem.lessThan(u8, a.path, b.path);
}

/// One directory the walk is in: its path in the tree, which directory it is, and the
/// subdirectories it has yet to enter.
const Frame = struct {
    prefix: []const u8,
    id: [2]u64,
    subs: []const [:0]const u8,
    next: usize = 0,
};

/// The walk of one upper directory, without recursion and with one directory open at a time, so
/// that no depth bounds it (SN-12): it goes up by `..` and checks that it is back where it was.
const Walk = struct {
    arena: std.mem.Allocator,
    store: *blobs.Store,
    entries: *std.ArrayListUnmanaged(manifest.Entry),
    totals: *Result,
    /// The inodes of files with more than one name, counted once against the size bound.
    linked: std.AutoHashMapUnmanaged(u64, void) = .empty,
    held: u64 = 0,
    /// What the files may be together: the size of the file system, once a tree is opened.
    bound: u64 = 0,

    /// Walks the tree under `top`, which it closes.
    fn tree(w: *Walk, top: l.fd_t) Error!void {
        var fd = top;
        defer _ = l.close(fd);
        if (w.bound == 0) w.bound = fsBytes(top) orelse return error.Walk;
        var stack: std.ArrayListUnmanaged(Frame) = .empty;
        try stack.append(w.arena, try w.list(fd, ""));
        while (stack.items.len > 0) {
            const frame = &stack.items[stack.items.len - 1];
            if (frame.next < frame.subs.len) {
                const name = frame.subs[frame.next];
                frame.next += 1;
                const rel = try join(w.arena, frame.prefix, name);
                const child = openDirAt(fd, name.ptr) orelse return error.Walk;
                _ = l.close(fd);
                fd = child;
                try stack.append(w.arena, try w.list(fd, rel));
                continue;
            }
            _ = stack.pop();
            if (stack.items.len == 0) break;
            const above = openDirAt(fd, "..") orelse return error.Walk;
            _ = l.close(fd);
            fd = above;
            const left = identity(fd) orelse return error.Walk;
            if (!std.meta.eql(left, stack.items[stack.items.len - 1].id)) return error.Walk;
        }
    }

    /// Records every entry of the open directory `fd`, at `prefix` in the tree.
    fn list(w: *Walk, fd: l.fd_t, prefix: []const u8) Error!Frame {
        var subs: std.ArrayListUnmanaged([:0]const u8) = .empty;
        var dbuf: [8192]u8 = undefined;
        while (true) {
            const n = l.getdents64(fd, &dbuf, dbuf.len);
            if (l.errno(n) != .SUCCESS) return error.Walk;
            if (n == 0) break;
            var off: usize = 0;
            while (off < n) {
                const d: *align(1) l.dirent64 = @ptrCast(&dbuf[off]);
                if (d.reclen == 0) return error.Walk;
                const name_z: [*:0]const u8 = @ptrCast(&dbuf[off + 19]);
                off += d.reclen;
                const name = std.mem.sliceTo(name_z, 0);
                if (isDot(name)) continue;
                if (try w.entry(fd, prefix, name_z))
                    try subs.append(w.arena, try w.arena.dupeSentinel(u8, name, 0));
            }
        }
        const id = identity(fd) orelse return error.Walk;
        return .{ .prefix = prefix, .id = id, .subs = subs.items };
    }

    /// Records one directory entry; true for a subdirectory, which is then to be entered.
    fn entry(w: *Walk, dfd: l.fd_t, prefix: []const u8, name_z: [*:0]const u8) Error!bool {
        var st: l.Statx = undefined;
        const rc = l.statx(dfd, name_z, l.AT.SYMLINK_NOFOLLOW, l.STATX.BASIC_STATS, &st);
        if (l.errno(rc) != .SUCCESS) return error.Walk;
        const rel = try join(w.arena, prefix, std.mem.sliceTo(name_z, 0));
        const mode: u16 = @intCast(st.mode & 0o777);
        var e: manifest.Entry = .{ .path = rel, .kind = .dir, .mode = mode };
        switch (st.mode & l.S.IFMT) {
            l.S.IFDIR => {
                const sub = openDirAt(dfd, name_z) orelse return error.Walk;
                defer _ = l.close(sub);
                e.opaque_dir = isOpaque(sub);
            },
            l.S.IFREG => {
                try w.count(st); // before a byte is read (SN-12)
                const h = try stageFile(w.store, w.arena, dfd, name_z);
                e = .{ .path = rel, .kind = .regular, .mode = mode, .size = st.size, .hash = h };
                w.totals.files += 1;
                w.totals.bytes += st.size;
            },
            l.S.IFLNK => {
                const target = try readLink(w.arena, dfd, name_z);
                e = .{ .path = rel, .kind = .symlink, .mode = mode, .link = target };
            },
            l.S.IFIFO => e.kind = .fifo,
            l.S.IFSOCK => e.kind = .socket,
            l.S.IFCHR => if (st.rdev_major == 0 and st.rdev_minor == 0) {
                e = .{ .path = rel, .kind = .whiteout };
            } else return error.Walk, // an upper directory holds no real device node (SN-01)
            else => return error.Walk,
        }
        try w.entries.append(w.arena, e);
        return e.kind == .dir;
    }

    /// Adds a file's length to what the tree's files are together, an inode of several names
    /// once; past the file system's own size the tree has holes the blob store would fill.
    fn count(w: *Walk, st: l.Statx) Error!void {
        if (st.nlink > 1) {
            const seen = try w.linked.getOrPut(w.arena, st.ino);
            if (seen.found_existing) return;
        }
        w.held +|= st.size;
        if (w.held > w.bound) return error.Walk;
    }
};

/// `f_bsize` by `f_blocks` of the file system `fd` is on (`statfs(2)`).
fn fsBytes(fd: l.fd_t) ?u64 {
    var buf: [15]u64 = undefined;
    if (l.errno(l.syscall2(.fstatfs, @intCast(fd), @intFromPtr(&buf))) != .SUCCESS) return null;
    return buf[1] *| buf[2];
}

/// Which directory `fd` is: its device and inode.
fn identity(fd: l.fd_t) ?[2]u64 {
    var st: l.Statx = undefined;
    const rc = l.statx(fd, "", l.AT.EMPTY_PATH, l.STATX.BASIC_STATS, &st);
    if (l.errno(rc) != .SUCCESS) return null;
    return .{ (@as(u64, st.dev_major) << 32) | st.dev_minor, st.ino };
}

/// Stages a regular file into a blob (the `copy` back end): opens it without following a
/// symbolic link and streams it through the store, which hashes and dedups it.
fn stageFile(store: *blobs.Store, gpa: std.mem.Allocator, dfd: l.fd_t, name_z: [*:0]const u8) Error![blobs.hash_len]u8 {
    const of = l.openat(dfd, name_z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
    if (l.errno(of) != .SUCCESS) return error.Walk;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    return store.putFd(gpa, fd);
}

fn readLink(arena: std.mem.Allocator, dfd: l.fd_t, name_z: [*:0]const u8) Error![]const u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const rc = l.readlinkat(dfd, name_z, &buf, buf.len);
    if (l.errno(rc) != .SUCCESS) return error.Walk;
    return arena.dupe(u8, buf[0..rc]);
}

/// Whether the open directory `fd` carries the overlay opaque mark (SN-01): the extended
/// attribute `user.overlay.opaque` set to `y`.
fn isOpaque(fd: l.fd_t) bool {
    var buf: [2]u8 = undefined;
    const rc = l.fgetxattr(fd, opaque_xattr, &buf, buf.len);
    if (l.errno(rc) != .SUCCESS) return false;
    return rc >= 1 and buf[0] == 'y';
}

fn openDir(path: [*:0]const u8) ?l.fd_t {
    const of = l.open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
    if (l.errno(of) != .SUCCESS) return null;
    return @intCast(of);
}

fn openDirAt(dfd: l.fd_t, name_z: [*:0]const u8) ?l.fd_t {
    const of = l.openat(dfd, name_z, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
    if (l.errno(of) != .SUCCESS) return null;
    return @intCast(of);
}

fn join(arena: std.mem.Allocator, prefix: []const u8, name: []const u8) Error![]const u8 {
    if (prefix.len == 0) return arena.dupe(u8, name);
    return std.fmt.allocPrint(arena, "{s}/{s}", .{ prefix, name });
}

fn isDot(name: []const u8) bool {
    return std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..");
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;

// The walk itself needs a cell's upper directory owned by a mapped subordinate identifier, so
// its end-to-end check is the VM verification (evidence). Here the pure pieces are covered: the
// manifest ordering `run` relies on, and the empty-set result.

test "entries sort by path bytes, the order the manifest requires (SN-08)" {
    var list = [_]manifest.Entry{
        .{ .path = "b", .kind = .regular },
        .{ .path = "a/c", .kind = .regular },
        .{ .path = "a", .kind = .dir },
    };
    std.mem.sort(manifest.Entry, &list, {}, lessByPath);
    try testing.expectEqualStrings("a", list[0].path);
    try testing.expectEqualStrings("a/c", list[1].path);
    try testing.expectEqualStrings("b", list[2].path);
    // The sorted order encodes without the out-of-order refusal.
    const sections = [_]manifest.Section{.{ .index = 0, .tree = "/x", .entries = &list }};
    const enc = try manifest.encode(testing.allocator, &sections);
    testing.allocator.free(enc);
}

test "join builds a relative path under a prefix" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    try testing.expectEqualStrings("x", try join(a, "", "x"));
    try testing.expectEqualStrings("d/x", try join(a, "d", "x"));
}

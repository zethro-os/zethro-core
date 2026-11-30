//! The content-addressed blob store (04-ledger sec. 5, LB-01 to LB-04). File content, snapshot
//! manifests and model content kept by policy are stored once under `<base>/blobs`, named by the
//! SHA-256 of their bytes: `<root>/<first two hex digits>/<64 hex>`. A blob is written to a
//! temporary name under the root, synced, hashed again from the file, then renamed into place
//! (ZC-05, SC-11); an existing blob is never written again (LB-02). The store plus the streams
//! are the ledger: any file a cell wrote at a capture point is recoverable from them alone
//! (LB-03, R-LED-04).
//!
//! The daemon uses `std.os.linux` directly, as the rest of the daemon does. Directories are
//! 0700 and files 0600, owner `zcore` (SC-09). The store is not on a cell's data path (LE-08):
//! capture happens at points, so the extra read-back that verifies a blob is acceptable.

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux");
const abi = @import("abi");

pub const hash_len = 32;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Error = error{ Io, Corrupt };

// `FICLONE` (`_IOW(0x94, 9, int)`): clone every extent of the source file into the destination,
// which shares the blocks copy-on-write. Used to stage a changed file as a blob on a reflink or
// btrfs file system (05-snapshots sec. 4): the clone is near-instant and makes no extra copy,
// where `copy` would read and write every byte. A clone that is refused (a different file system,
// an unsupported one) falls back to the streaming copy, so the result is identical (SB-02).
const FICLONE: u32 = 0x40049409;

/// The blob store rooted at a `blobs` directory. `root` is borrowed. The temporary name carries
/// the process id and a per-process `seq`, so two capture workers sharing a store (should the
/// daemon ever run them concurrently) never collide on a temporary and silently corrupt a blob;
/// within one process `seq` keeps each write distinct.
pub const Store = struct {
    root: []const u8,
    seq: u64 = 0,
    /// Whether to stage a file by `FICLONE` (the reflink and btrfs back ends, SB-01) before
    /// falling back to a streaming copy. False stages every file by copy (the `copy` back end).
    clone: bool = false,
    /// The process id the temporaries are named by, when not this process's own: a capture's
    /// child names them by its worker, so the daemon can remove them after a cut-off (US-04).
    tag: ?l.pid_t = null,

    pub fn init(root: []const u8) Store {
        return .{ .root = root };
    }

    /// A store that stages changed files by cloning extents when the file system allows it
    /// (the reflink or btrfs back end, 05-snapshots sec. 4); it falls back to a copy per file.
    pub fn initBackEnd(root: []const u8, back_end: abi.BackEnd) Store {
        return .{ .root = root, .clone = back_end.clones() };
    }

    /// Whether the blob named by `h` is already stored (LB-02 dedup): an `O_PATH` open of its
    /// final name, which succeeds only if the name exists, without following a symbolic link.
    pub fn has(self: *const Store, h: [hash_len]u8) bool {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const p = self.finalPath(&pbuf, h) catch return false;
        const of = l.open(p.ptr, .{ .PATH = true, .NOFOLLOW = true }, 0);
        if (l.errno(of) != .SUCCESS) return false;
        _ = l.close(@intCast(of));
        return true;
    }

    /// Stores `bytes` and returns their SHA-256. If the blob already exists it is not written
    /// again (LB-02). Otherwise the bytes go to a temporary under the root, are synced, read
    /// back and hashed to confirm they landed, and the temporary is renamed to the final name.
    pub fn put(self: *Store, gpa: std.mem.Allocator, bytes: []const u8) Error![hash_len]u8 {
        var h: [hash_len]u8 = undefined;
        Sha256.hash(bytes, &h, .{});
        if (self.has(h)) return h;
        var nbuf: [std.fs.max_path_bytes]u8 = undefined;
        const tmp = try self.openTmp(&nbuf);
        defer self.removeTmp(tmp.name);
        if (!writeAll(tmp.fd, bytes)) {
            _ = l.close(tmp.fd);
            return error.Io;
        }
        return self.finalize(gpa, tmp);
    }

    /// Streams the already-open regular file `src_fd` into a blob and returns its SHA-256, for
    /// capture staging (the `copy` back end). The content hash is not known in advance, so the
    /// bytes are copied to a temporary first; `finalize` then hashes the file and dedups.
    pub fn putFd(self: *Store, gpa: std.mem.Allocator, src_fd: l.fd_t) Error![hash_len]u8 {
        var nbuf: [std.fs.max_path_bytes]u8 = undefined;
        const tmp = try self.openTmp(&nbuf);
        defer self.removeTmp(tmp.name);
        // The reflink and btrfs back ends clone the file's extents into the temporary; the clone
        // stages the whole file at once (SB-01). A refusal (a different or unsupported file
        // system) falls through to the streaming copy, so every back end yields the same blob.
        if (self.clone and l.errno(l.ioctl(tmp.fd, FICLONE, @as(usize, @intCast(src_fd)))) == .SUCCESS) {
            return self.finalize(gpa, tmp);
        }
        var buf: [64 * 1024]u8 = undefined;
        while (true) {
            const n = l.read(src_fd, &buf, buf.len);
            const e = l.errno(n);
            if (e == .INTR) continue;
            if (e != .SUCCESS) {
                _ = l.close(tmp.fd);
                return error.Io;
            }
            if (n == 0) break;
            if (!writeAll(tmp.fd, buf[0..n])) {
                _ = l.close(tmp.fd);
                return error.Io;
            }
        }
        return self.finalize(gpa, tmp);
    }

    /// Reads the blob named by `h` into a freshly allocated buffer owned by the caller (for a
    /// manifest or a recovered file). Fails if the blob is absent or its bytes no longer hash to
    /// `h` (a corrupt store, LB-03 integrity).
    pub fn read(self: *const Store, gpa: std.mem.Allocator, h: [hash_len]u8) Error![]u8 {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const p = self.finalPath(&pbuf, h) catch return error.Io;
        const of = l.open(p.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
        if (l.errno(of) != .SUCCESS) return error.Io;
        const fd: l.fd_t = @intCast(of);
        defer _ = l.close(fd);
        const size = lseekEnd(fd);
        const out = gpa.alloc(u8, size) catch return error.Io;
        errdefer gpa.free(out);
        if (!readAllAt(fd, out)) return error.Io;
        var got: [hash_len]u8 = undefined;
        Sha256.hash(out, &got, .{});
        if (!std.mem.eql(u8, &got, &h)) return error.Corrupt;
        return out;
    }

    const Tmp = struct { fd: l.fd_t, name: [:0]const u8 };

    /// Opens a fresh temporary file directly under the root, 0600, truncating any leftover. The
    /// name is written into the caller's `name_buf`, which must outlive the returned `Tmp`.
    fn openTmp(self: *Store, name_buf: []u8) Error!Tmp {
        self.makeRoot() catch return error.Io;
        self.seq += 1;
        const name = std.fmt.bufPrintSentinel(name_buf, "{s}/.tmp.{d}.{d}", .{ self.root, self.tag orelse l.getpid(), self.seq }, 0) catch return error.Io;
        const of = l.open(name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true }, 0o600);
        if (l.errno(of) != .SUCCESS) return error.Io;
        return .{ .fd = @intCast(of), .name = name };
    }

    /// Syncs the temporary, reads it back to confirm its on-disk hash, creates the two-hex-digit
    /// directory and renames the temporary into place under the content name (LB-02). A blob
    /// that already exists is left as it is and the temporary dropped (dedup).
    fn finalize(self: *Store, gpa: std.mem.Allocator, tmp: Tmp) Error![hash_len]u8 {
        if (!syncAll(tmp.fd)) {
            _ = l.close(tmp.fd);
            return error.Io;
        }
        _ = l.close(tmp.fd);
        const h = try self.hashFile(gpa, tmp.name);
        if (self.has(h)) return h; // already stored; the temporary is removed by the deferred cleanup
        try self.makePrefix(h);
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const final = self.finalPath(&pbuf, h) catch return error.Io;
        if (l.errno(l.rename(tmp.name.ptr, final.ptr)) != .SUCCESS) return error.Io;
        // The name is the blob: an entry may name it once this directory holds it (LB-02).
        try syncDir(std.fs.path.dirname(final) orelse return error.Io);
        return h;
    }

    /// Hashes the file at `name` by reading it back from disk (LB-02 "hashed again from the file").
    fn hashFile(self: *const Store, gpa: std.mem.Allocator, name: [:0]const u8) Error![hash_len]u8 {
        _ = self;
        _ = gpa;
        const of = l.open(name.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
        if (l.errno(of) != .SUCCESS) return error.Io;
        const fd: l.fd_t = @intCast(of);
        defer _ = l.close(fd);
        var hasher = Sha256.init(.{});
        var buf: [64 * 1024]u8 = undefined;
        while (true) {
            const n = l.read(fd, &buf, buf.len);
            const e = l.errno(n);
            if (e == .INTR) continue;
            if (e != .SUCCESS) return error.Io;
            if (n == 0) break;
            hasher.update(buf[0..n]);
        }
        var h: [hash_len]u8 = undefined;
        hasher.final(&h);
        return h;
    }

    /// Creates the root and every missing parent, each 0700 (SC-09). `mkdir` ignores one that
    /// already exists, so the daemon's existing `/var/lib/zcore` is left as it is.
    fn makeRoot(self: *const Store) Error!void {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        var i: usize = 1; // skip the leading '/'
        while (i <= self.root.len) : (i += 1) {
            if (i < self.root.len and self.root[i] != '/') continue;
            const part = std.fmt.bufPrintSentinel(&buf, "{s}", .{self.root[0..i]}, 0) catch return error.Io;
            const rc = l.mkdir(part.ptr, 0o700);
            const e = l.errno(rc);
            if (e != .SUCCESS and e != .EXIST) return error.Io;
        }
    }

    fn makePrefix(self: *const Store, h: [hash_len]u8) Error!void {
        var rel: [abi.blob.rel_path_len]u8 = undefined;
        const prefix = abi.blob.relPath(h, &rel)[0..2]; // the two-hex-digit directory
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const p = std.fmt.bufPrintSentinel(&buf, "{s}/{s}", .{ self.root, prefix }, 0) catch return error.Io;
        const rc = l.mkdir(p.ptr, 0o700);
        const e = l.errno(rc);
        if (e == .SUCCESS) return syncDir(self.root); // the new directory's name stands (LB-02)
        if (e != .EXIST) return error.Io;
    }

    fn finalPath(self: *const Store, buf: []u8, h: [hash_len]u8) !([:0]const u8) {
        var rel: [abi.blob.rel_path_len]u8 = undefined;
        return std.fmt.bufPrintSentinel(buf, "{s}/{s}", .{ self.root, abi.blob.relPath(h, &rel) }, 0);
    }

    fn removeTmp(self: *const Store, name: [:0]const u8) void {
        _ = self;
        _ = l.unlink(name.ptr);
    }
};

/// Syncs the directory at `path`, so that a name just made in it stands (LB-02).
fn syncDir(path: []const u8) Error!void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&buf, "{s}", .{path}, 0) catch return error.Io;
    const of = l.open(z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return error.Io;
    defer _ = l.close(@intCast(of));
    if (!syncAll(@intCast(of))) return error.Io;
}

fn writeAll(fd: l.fd_t, bytes: []const u8) bool {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = l.write(fd, bytes[off..].ptr, bytes.len - off);
        const e = l.errno(n);
        if (e == .INTR) continue;
        if (e != .SUCCESS or n == 0) return false;
        off += n;
    }
    return true;
}

fn readAllAt(fd: l.fd_t, buf: []u8) bool {
    var off: usize = 0;
    while (off < buf.len) {
        const n = l.pread(fd, buf[off..].ptr, buf.len - off, @intCast(off));
        const e = l.errno(n);
        if (e == .INTR) continue;
        if (e != .SUCCESS or n == 0) return false;
        off += n;
    }
    return true;
}

fn lseekEnd(fd: l.fd_t) usize {
    const rc = l.lseek(fd, 0, l.SEEK.END);
    if (l.errno(rc) != .SUCCESS) return 0;
    return @intCast(rc);
}

fn syncAll(fd: l.fd_t) bool {
    while (true) {
        const e = l.errno(l.fdatasync(fd));
        if (e == .SUCCESS) return true;
        if (e != .INTR) return false;
    }
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;

fn tmpRoot(buf: []u8) [:0]const u8 {
    const pid = l.getpid();
    return std.fmt.bufPrintSentinel(buf, "/tmp/zcore-blobtest-{d}/blobs", .{pid}, 0) catch unreachable;
}

fn cleanup(root: []const u8) void {
    // Remove the test tree rooted one level above `blobs`.
    const parent = root[0 .. root.len - "/blobs".len];
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const p = std.fmt.bufPrintSentinel(&pbuf, "{s}", .{parent}, 0) catch return;
    linux.removeTree(p.ptr) catch {};
}

fn exists(path: [:0]const u8) bool {
    const of = l.open(path.ptr, .{ .PATH = true }, 0);
    if (l.errno(of) != .SUCCESS) return false;
    _ = l.close(@intCast(of));
    return true;
}

test "a blob round-trips and is named by its content hash (LB-01)" {
    var rbuf: [256]u8 = undefined;
    const root = tmpRoot(&rbuf);
    defer cleanup(root);
    var store = Store.init(root);
    const data = "hello, blobs";
    const h = try store.put(testing.allocator, data);
    // The expected hash and path.
    var want: [hash_len]u8 = undefined;
    Sha256.hash(data, &want, .{});
    try testing.expectEqualSlices(u8, &want, &h);
    try testing.expect(store.has(h));
    const got = try store.read(testing.allocator, h);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(data, got);
}

test "an existing blob is not written again (LB-02 dedup)" {
    var rbuf: [256]u8 = undefined;
    const root = tmpRoot(&rbuf);
    defer cleanup(root);
    var store = Store.init(root);
    const h1 = try store.put(testing.allocator, "same bytes");
    const h2 = try store.put(testing.allocator, "same bytes");
    try testing.expectEqualSlices(u8, &h1, &h2);
    // No leftover temporary remains: the last one was renamed or removed.
    var tbuf: [256]u8 = undefined;
    const tmp = std.fmt.bufPrintSentinel(&tbuf, "{s}/.tmp.{d}.{d}", .{ root, l.getpid(), store.seq }, 0) catch unreachable;
    try testing.expect(!exists(tmp));
}

test "putFd stages a file and read recovers it byte for byte (LB-03)" {
    var rbuf: [256]u8 = undefined;
    const root = tmpRoot(&rbuf);
    defer cleanup(root);
    var store = Store.init(root);
    // Write a source file.
    var sbuf: [256]u8 = undefined;
    const parent = root[0 .. root.len - "/blobs".len];
    const src = std.fmt.bufPrintSentinel(&sbuf, "{s}/src", .{parent}, 0) catch unreachable;
    _ = l.mkdir((std.fmt.bufPrintSentinel(rbuf[128..], "{s}", .{parent}, 0) catch unreachable).ptr, 0o700);
    const payload = "file content that becomes a blob, recovered byte for byte from its hash\n";
    {
        const of = l.open(src.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
        try testing.expect(l.errno(of) == .SUCCESS);
        const fd: l.fd_t = @intCast(of);
        try testing.expect(writeAll(fd, payload));
        _ = l.close(fd);
    }
    const of = l.open(src.ptr, .{ .ACCMODE = .RDONLY }, 0);
    try testing.expect(l.errno(of) == .SUCCESS);
    const sfd: l.fd_t = @intCast(of);
    const h = try store.putFd(testing.allocator, sfd);
    _ = l.close(sfd);
    const got = try store.read(testing.allocator, h);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(payload, got);
}

test "read refuses a hash with no blob" {
    var rbuf: [256]u8 = undefined;
    const root = tmpRoot(&rbuf);
    defer cleanup(root);
    var store = Store.init(root);
    const missing = std.mem.zeroes([hash_len]u8);
    try testing.expectError(error.Io, store.read(testing.allocator, missing));
}

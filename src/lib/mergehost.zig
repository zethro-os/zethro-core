//! The host reads of `zc merge` and its revert (05-snapshots sec. 9, 10): every open beneath a
//! `write` tree's root with `openat2` `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS` (MG-04), a host
//! object's state (MV-02, MV-05) and its pre image (MV-01). Reads only; the writes are
//! `mergeapply.zig`.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");

const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const open_how = extern struct { flags: u64, mode: u64 = 0, resolve: u64 };

pub const O_RDONLY: u64 = 0;
pub const O_WRONLY: u64 = 1;
pub const O_CREAT: u64 = 0o100;
pub const O_EXCL: u64 = 0o200;
pub const O_DIRECTORY: u64 = 0o200000;
pub const O_PATH: u64 = 0o10000000;
const O_NONBLOCK: u64 = 0o4000; // a FIFO swapped in after the check does not block the read

/// A pre image is held in memory and stored by `blobput`, whose bound it takes.
const max_preimage = 32 * 1024 * 1024;

pub const Kind = enum { absent, regular, symlink, dir, other, blocked };

/// A host object as a merge records it: the permission bits, a file's content hash, a link's
/// target. `other` is a FIFO, socket or device, which no merge replaces; `blocked` a path whose
/// parent cannot be opened beneath the tree, which a merge neither records nor applies.
pub const State = struct {
    kind: Kind = .absent,
    mode: u16 = 0,
    hash: [abi.entry_hash_len]u8 = @splat(0),
    link_buf: [std.fs.max_path_bytes]u8 = undefined,
    link_len: usize = 0,

    pub fn link(self: *const State) []const u8 {
        return self.link_buf[0..self.link_len];
    }
};

/// The content hash of the regular file at `tree`/`rel` as it is now, or null if there is none
/// (absent, a directory, a link: no link is followed).
pub fn hostHash(tree: []const u8, rel: []const u8) ?[abi.entry_hash_len]u8 {
    const s = state(tree, rel);
    return if (s.kind == .regular) s.hash else null;
}

/// The host object at `tree`/`rel`, its leaf not followed; `other` when it cannot be read;
/// `absent` when its parent is not there, `blocked` when it cannot be opened otherwise.
pub fn state(tree: []const u8, rel: []const u8) State {
    var s: State = .{};
    const root = openTree(tree) orelse return .{ .kind = .other };
    defer _ = l.close(root);
    const p = Parent.open(root, rel) catch |err|
        return .{ .kind = if (err == error.Missing) .absent else .blocked };
    defer p.close(root);
    var stx: l.Statx = undefined;
    switch (l.errno(l.statx(
        p.fd,
        p.leaf().ptr,
        l.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true, .MODE = true },
        &stx,
    ))) {
        .SUCCESS => {},
        .NOENT => return s,
        else => return .{ .kind = .other },
    }
    s.mode = @intCast(stx.mode & 0o777);
    switch (stx.mode & 0o170000) {
        0o100000 => {
            s.kind = .regular;
            const fd = openBeneath(root, rel, O_RDONLY | O_NONBLOCK, 0) orelse
                return .{ .kind = .other };
            defer _ = l.close(fd);
            s.hash = hashFd(fd) orelse return .{ .kind = .other };
        },
        0o120000 => {
            s.kind = .symlink;
            const n = l.readlinkat(p.fd, p.leaf().ptr, &s.link_buf, s.link_buf.len);
            if (l.errno(n) != .SUCCESS or n == s.link_buf.len) return .{ .kind = .other };
            s.link_len = n;
        },
        0o040000 => s.kind = .dir,
        else => s.kind = .other,
    }
    return s;
}

pub const PreimageError = error{ Unreadable, TooLarge, Changed };

/// A sealed memory copy of the regular file at `tree`/`rel` (MV-01), refused when its bytes no
/// longer hash to `want`, the content the diff showed (MG-05), or exceed `blobput`'s bound.
pub fn preimage(
    tree: []const u8,
    rel: []const u8,
    want: [abi.entry_hash_len]u8,
) PreimageError!l.fd_t {
    const root = openTree(tree) orelse return error.Unreadable;
    defer _ = l.close(root);
    const src = openBeneath(root, rel, O_RDONLY | O_NONBLOCK, 0) orelse return error.Unreadable;
    defer _ = l.close(src);
    const m = try memfd();
    errdefer _ = l.close(m);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [64 * 1024]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = l.read(src, &buf, buf.len);
        if (l.errno(n) != .SUCCESS) return error.Unreadable;
        if (n == 0) break;
        total += n;
        if (total > max_preimage) return error.TooLarge;
        h.update(buf[0..n]);
        if (!writeAll(m, buf[0..n])) return error.Unreadable;
    }
    var got: [abi.entry_hash_len]u8 = undefined;
    h.final(&got);
    if (!std.mem.eql(u8, &got, &want)) return error.Changed;
    try seal(m);
    return m;
}

/// A memory file holding `bytes`, sealed against every change, for `blobput` (MV-02).
pub fn sealed(bytes: []const u8) PreimageError!l.fd_t {
    const m = try memfd();
    errdefer _ = l.close(m);
    if (!writeAll(m, bytes)) return error.Unreadable;
    try seal(m);
    return m;
}

fn memfd() PreimageError!l.fd_t {
    const rc = l.memfd_create("zc-merge", l.MFD.ALLOW_SEALING | l.MFD.CLOEXEC);
    if (l.errno(rc) != .SUCCESS) return error.Unreadable;
    return @intCast(rc);
}

fn seal(m: l.fd_t) PreimageError!void {
    if (l.errno(l.fcntl(m, 1033, 0xf)) != .SUCCESS)
        return error.Unreadable; // F_ADD_SEALS, all four
}

fn writeAll(fd: l.fd_t, bytes: []const u8) bool {
    var off: usize = 0;
    while (off < bytes.len) {
        const w = l.write(
            fd,
            bytes[off..].ptr,
            bytes.len - off,
        );
        if (l.errno(w) != .SUCCESS or w == 0) return false;
        off += w;
    }
    return true;
}

/// A path's parent directory, opened beneath the tree without following a link (MG-04), and
/// its last name; the root itself for a path of one name.
pub const Parent = struct {
    fd: l.fd_t,
    buf: [256]u8 = undefined,
    len: usize = 0,

    pub fn open(root: l.fd_t, rel: []const u8) error{ Missing, Blocked }!Parent {
        const slash = std.mem.lastIndexOfScalar(u8, rel, '/');
        const name = if (slash) |s| rel[s + 1 ..] else rel;
        if (name.len == 0 or name.len >= 256 or std.mem.eql(u8, name, ".") or
            std.mem.eql(u8, name, ".."))
            return error.Blocked;
        var p: Parent = .{ .fd = root, .len = name.len };
        @memcpy(p.buf[0..name.len], name);
        p.buf[name.len] = 0;
        const s = slash orelse return p;
        const rc = openat2(root, rel[0..s], O_RDONLY | O_DIRECTORY, 0);
        switch (l.errno(rc)) {
            .SUCCESS => p.fd = @intCast(rc),
            .NOENT => return error.Missing,
            else => return error.Blocked,
        }
        return p;
    }

    /// The last name, in this value's own buffer.
    pub fn leaf(self: *const Parent) [:0]const u8 {
        return self.buf[0..self.len :0];
    }

    pub fn close(self: *const Parent, root: l.fd_t) void {
        if (self.fd != root) _ = l.close(self.fd);
    }
};

/// Opens a `write` tree's root, the base for every `RESOLVE_BENEATH` open under it.
pub fn openTree(tree: []const u8) ?l.fd_t {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&buf, "{s}", .{tree}, 0) catch return null;
    const rc = l.open(z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

/// Opens `rel` beneath `dirfd` with `openat2` `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS` (MG-04): the
/// resolution cannot leave the tree and cannot follow a symbolic link. Null on any failure.
pub fn openBeneath(dirfd: l.fd_t, rel: []const u8, flags: u64, mode: u64) ?l.fd_t {
    const rc = openat2(dirfd, rel, flags, mode);
    if (l.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

fn openat2(dirfd: l.fd_t, rel: []const u8, flags: u64, mode: u64) usize {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&buf, "{s}", .{rel}, 0) catch
        return @bitCast(-@as(isize, @backingInt(l.E.NAMETOOLONG)));
    var how = open_how{
        .flags = flags,
        .mode = mode,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    const dfd: usize = @bitCast(@as(isize, dirfd));
    return l.syscall4(.openat2, dfd, @intFromPtr(z.ptr), @intFromPtr(&how), @sizeOf(open_how));
}

pub fn hashFd(fd: l.fd_t) ?[abi.entry_hash_len]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const n = l.read(fd, &buf, buf.len);
        if (l.errno(n) != .SUCCESS) return null;
        if (n == 0) break;
        h.update(buf[0..n]);
    }
    var out: [abi.entry_hash_len]u8 = undefined;
    h.final(&out);
    return out;
}

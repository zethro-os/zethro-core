//! Mount and directory wrappers the worker uses when building a cell's view (02-cells sec. 3
//! steps 1a and 4), kept apart from `linux.zig` so each file stays within its line budget
//! (CS-04). Re-exported from `linux.zig`; nothing else imports this file. Each wrapper is
//! thin and returns the same typed error as the rest of the module.

const std = @import("std");
const l = std.os.linux;
const linux = @import("linux.zig");
const Error = linux.Error;
const fd_t = linux.fd_t;
const check = linux.check;
const checkFd = linux.checkFd;

const OPEN_TREE_CLONE: u32 = 1;
const AT_EMPTY_PATH: u32 = 0x1000;

/// A detached copy of a tree's mount, and the owner of the tree's root.
pub const Tree = struct { fd: fd_t, owner: u32 };

/// Clones the mount at `path`, without its submounts, walked and opened for reading as `uid` and
/// `gid` and following no symbolic link (step 1a, CA-06, FV-04), so a tree they cannot read fails
/// with `error.Access`. The caller holds `CAP_SETUID`, `CAP_SETGID` and `CAP_SYS_ADMIN` and has
/// cleared its supplementary groups. The descriptor is inherited across a clone; the caller owns
/// it. Changing the filesystem identity clears the process's dumpable flag.
pub fn openTreeAs(path: [*:0]const u8, uid: u32, gid: u32) Error!Tree {
    const old_uid = l.syscall1(.setfsuid, uid);
    const old_gid = l.syscall1(.setfsgid, gid);
    defer {
        _ = l.syscall1(.setfsuid, old_uid);
        _ = l.syscall1(.setfsgid, old_gid);
    }
    // Neither call reports a failure: the previous value read back says whether it took.
    if (l.syscall1(.setfsuid, std.math.maxInt(u32)) != uid) return error.Perm;
    if (l.syscall1(.setfsgid, std.math.maxInt(u32)) != gid) return error.Perm;
    const dir = try linux.openDirNoSymlinks(path);
    defer _ = l.close(dir);
    var st: l.Statx = undefined;
    try check(l.statx(dir, "", l.AT.EMPTY_PATH, .{ .UID = true }, &st));
    const flags = OPEN_TREE_CLONE | AT_EMPTY_PATH;
    const from: usize = @bitCast(@as(isize, dir));
    const fd = try checkFd(l.syscall3(.open_tree, from, @intFromPtr(""), flags));
    return .{ .fd = fd, .owner = st.uid };
}

const mount_attr = extern struct {
    attr_set: u64 = 0,
    attr_clr: u64 = 0,
    propagation: u64 = 0,
    userns_fd: u64 = 0,
};
const MOUNT_ATTR_RDONLY: u64 = 1;
const MOUNT_ATTR_NOSUID: u64 = 2;
const MOUNT_ATTR_NODEV: u64 = 4;
const MOUNT_ATTR_IDMAP: u64 = 0x00100000;

/// Makes a detached mount idmapped to `userns_fd`, read-only, `nosuid` and `nodev` (step 1a,
/// `mount_setattr`, PA-13). An overlay above it writes only its own upper layer.
pub fn idmapMount(tree_fd: fd_t, userns_fd: fd_t) Error!void {
    var attr: mount_attr = .{
        .attr_set = MOUNT_ATTR_IDMAP | MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        .userns_fd = @intCast(userns_fd),
    };
    const fd: usize = @bitCast(@as(isize, tree_fd));
    const len = @sizeOf(mount_attr);
    try check(l.syscall5(.mount_setattr, fd, @intFromPtr(""), AT_EMPTY_PATH, @intFromPtr(&attr), len));
}

const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x00000004;

/// Attaches a detached mount (a descriptor from `openTreeAs`) at `target` (step 4).
pub fn moveMount(tree_fd: fd_t, target: [*:0]const u8) Error!void {
    try check(l.syscall5(.move_mount, @bitCast(@as(isize, tree_fd)), @intFromPtr(""), @bitCast(@as(isize, l.AT.FDCWD)), @intFromPtr(target), MOVE_MOUNT_F_EMPTY_PATH));
}

const AT_REMOVEDIR: u32 = 0x200;
const DT_DIR: u8 = 4;

const dirent64 = extern struct {
    ino: u64,
    off: i64,
    reclen: u16,
    kind: u8,
    name: u8, // first byte of the null-terminated name
};

/// Removes `path` and everything under it (step 4): a cell that was killed can leave a stale
/// writable overlay layer, and the next cell to take the same directory must start clean.
/// Run by the cell's user-namespace root (cell 0), which maps the subordinate identifiers the
/// layer's files carry, so it may remove them. A `path` that is absent is not an error.
pub fn removeTree(path: [*:0]const u8) Error!void {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
    switch (l.errno(fd)) {
        .SUCCESS => {},
        .NOENT => return,
        else => |e| {
            linux.last_errno = e;
            return linux.toErr(e);
        },
    }
    try removeContents(@intCast(fd));
    _ = l.close(@intCast(fd));
    check(l.unlinkat(l.AT.FDCWD, path, AT_REMOVEDIR)) catch |err| switch (err) {
        error.NoEnt => {},
        else => return err,
    };
}

/// Detaches the mount on `path`, following no link there (`UMOUNT_NOFOLLOW`).
pub fn detachMount(path: [*:0]const u8) Error!void {
    try check(l.umount2(path, linux.MNT_DETACH | 8));
}

/// Removes every entry under the open directory `top`, without recursion and with one
/// descriptor beside it open at a time, so that no depth stops it (05-snapshots SN-12): it
/// empties the directory it is in until an entry is a directory that is not empty, goes down
/// into that one, and comes back up by `..`.
fn removeContents(top: fd_t) Error!void {
    var fd = top;
    var depth: usize = 0;
    defer if (depth > 0) {
        _ = l.close(fd);
    };
    while (true) {
        if (try emptyUntilBelow(fd)) |child| {
            if (depth > 0) _ = l.close(fd);
            fd = child;
            depth += 1;
            continue;
        }
        if (depth == 0) return;
        const how: l.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true };
        const above = if (depth == 1) top else try checkFd(l.openat(fd, "..", how, 0));
        _ = l.close(fd);
        fd = above;
        depth -= 1;
    }
}

/// Removes entries of `dirfd` until it is empty (null) or one is a directory that is not, which
/// is returned open. It reads from the start after each batch, so unlinking cannot skip an entry.
fn emptyUntilBelow(dirfd: fd_t) Error!?fd_t {
    var buf: [4096]u8 align(8) = undefined;
    while (true) {
        try check(l.lseek(dirfd, 0, l.SEEK.SET));
        const n = l.syscall3(.getdents64, @intCast(dirfd), @intFromPtr(&buf), buf.len);
        try check(n);
        if (n == 0) return null;
        var removed_any = false;
        var off: usize = 0;
        while (off < n) {
            const d: *align(1) dirent64 = @ptrCast(&buf[off]);
            off += d.reclen;
            const name: [*:0]const u8 = @ptrCast(&d.name);
            const slice = std.mem.sliceTo(name, 0);
            if (std.mem.eql(u8, slice, ".") or std.mem.eql(u8, slice, "..")) continue;
            if (try removeOrOpen(dirfd, name, d.kind)) |child| return child;
            removed_any = true;
        }
        if (!removed_any) return null;
    }
}

/// Removes one entry of `dirfd`; a directory that is not empty is returned open instead. It is
/// first made accessible: overlayfs leaves its internal `work` directory mode 0, which the
/// caller (owning it as the mounter) can `chmod` but otherwise could not open to empty it.
fn removeOrOpen(dirfd: fd_t, name: [*:0]const u8, kind: u8) Error!?fd_t {
    if (kind != DT_DIR) {
        try check(l.unlinkat(dirfd, name, 0));
        return null;
    }
    switch (l.errno(l.unlinkat(dirfd, name, AT_REMOVEDIR))) {
        .SUCCESS => return null,
        .NOTEMPTY, .EXIST => {},
        else => |e| {
            linux.last_errno = e;
            return linux.toErr(e);
        },
    }
    _ = l.fchmodat(dirfd, name, 0o700);
    const how: l.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true };
    return try checkFd(l.openat(dirfd, name, how, 0));
}

test "a tree thousands of directories deep is removed (05-snapshots SN-12)" {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    var buf: [96]u8 = undefined;
    const stamp = .{ l.getpid(), ts.nsec };
    const root = try std.fmt.bufPrintSentinel(&buf, "/tmp/zc-remove-{d}-{d}", stamp, 0);
    try std.testing.expect(l.errno(l.mkdir(root.ptr, 0o700)) == .SUCCESS);
    var dir: fd_t = @intCast(l.open(root.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0));
    // Deep enough that a removal recursing a frame a level overruns its stack; 6,000 did not.
    for (0..20_000) |i| {
        try std.testing.expect(l.errno(l.mkdirat(dir, "d", 0o700)) == .SUCCESS);
        if (i % 1000 == 0) try std.testing.expect(l.errno(l.mkdirat(dir, "e", 0o700)) == .SUCCESS);
        const next = l.openat(dir, "d", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        _ = l.close(dir);
        dir = @intCast(next);
    }
    _ = l.close(dir);
    try removeTree(root.ptr);
    try std.testing.expect(l.errno(l.access(root.ptr, 0)) == .NOENT);
}

test "a process that holds secrets is not dumpable (07-security SR-04)" {
    try linux.setUndumpable();
    defer linux.setDumpable() catch {};
    const PR_GET_DUMPABLE: i32 = 3;
    try std.testing.expectEqual(@as(usize, 0), l.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0));
}

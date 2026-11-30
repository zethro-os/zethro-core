//! The host side of `zc merge` (05-snapshots sec. 9): every read and write of a `write` tree,
//! beneath a descriptor of its root with `openat2` `RESOLVE_BENEATH` (MG-04). The host file's
//! content as it is now (the diff's host-before), and the apply of an approved change set: a
//! regular file to a temporary name, synced and renamed after the conflict re-check (MG-05); a
//! directory; a symbolic link only if its target stays beneath the tree (MG-06). The conversation
//! with the daemon and the owner is `mergeclient.zig`.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const merge = @import("merge.zig");
const host = @import("mergehost.zig");
const record = abi.merge_record;

const RENAME_NOREPLACE: usize = 1;
const open_how = host.open_how;
const openTree = host.openTree;
const openBeneath = host.openBeneath;
const O_RDONLY = host.O_RDONLY;
const O_WRONLY = host.O_WRONLY;
const O_CREAT = host.O_CREAT;
const O_EXCL = host.O_EXCL;
const O_DIRECTORY = host.O_DIRECTORY;
const O_PATH = host.O_PATH;

/// How a merge ran, for `zc` to report and exit by.
/// What a merge did, path by path (10-interfaces CM-06); `gpa` holds the lists.
pub const Outcome = struct {
    gpa: std.mem.Allocator,
    hash: []const u8 = "",
    shown: usize = 0,
    approved: bool = false,
    applied: std.ArrayListUnmanaged([]const u8) = .empty,
    conflicts: std.ArrayListUnmanaged([]const u8) = .empty,
    refused: std.ArrayListUnmanaged([]const u8) = .empty,

    fn add(self: *Outcome, comptime list: enum { applied, conflicts, refused }, path: []const u8) void {
        @field(self, @tagName(list)).append(self.gpa, path) catch {};
    }
};

/// What the daemon said about one changed path (a change-set frame), with its blob descriptor.
pub const Item = struct {
    tree: []const u8,
    rel: []const u8,
    kind: []const u8,
    hash: [abi.entry_hash_len]u8,
    mode: u16,
    link: []const u8,
    opaque_dir: bool,
    blob_fd: l.fd_t,
};

// --- Applying the approved changes (MG-04, MG-05, MG-06) --------------------------------

/// Applies each change beneath its tree (regular files, directories and symbolic links that stay
/// beneath it). A deletion, a FIFO or a socket is refused and reported, not applied (MG-06,
/// MG-07 carried). `changes[i]` carries the host-before hash the conflict check uses.
pub fn applyAll(
    items: []const Item,
    changes: []const merge.Change,
    unrecorded: []const bool,
    out: *Outcome,
    tty_fd: l.fd_t,
) void {
    for (items, 0..) |it, i| {
        if (unrecorded[i]) { // not in the record, so no revert could restore it (MV-02)
            out.add(.refused, changes[i].path);
            report(
                tty_fd,
                "refused (its directory cannot be opened beneath the tree)",
                changes[i].path,
            );
        } else if (std.mem.eql(u8, it.kind, "dir") and !it.opaque_dir) {
            applyDir(it, out, tty_fd);
        } else if (std.mem.eql(u8, it.kind, "regular")) {
            applyRegular(it, changes[i].before, out, tty_fd);
        } else if (std.mem.eql(u8, it.kind, "symlink")) {
            applySymlink(it, changes[i].before, out, tty_fd);
        } else {
            out.add(.refused, changes[i].path);
            report(tty_fd, "refused (not merged in this increment)", changes[i].path);
        }
    }
}

fn applyDir(it: Item, out: *Outcome, tty_fd: l.fd_t) void {
    const root = openTree(it.tree) orelse return refuse(out, it.rel);
    defer _ = l.close(root);
    // The create must be confined (MG-04): `mkdirat` honours no resolve flag and would follow a
    // symlinked intermediate component of `rel` out of the tree. So open the parent directory
    // beneath the tree with RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS (which refuses a symlinked or
    // escaping component) and `mkdirat` only the single leaf on that parent descriptor.
    const slash = std.mem.lastIndexOfScalar(u8, it.rel, '/');
    const parent = if (slash) |s| (openBeneath(root, it.rel[0..s], O_PATH | O_DIRECTORY, 0) orelse {
        out.add(.refused, it.rel);
        return report(tty_fd, "refused (directory escaped the tree)", it.rel);
    }) else root;
    defer {
        if (slash != null) _ = l.close(parent);
    }
    const leaf = if (slash) |s| it.rel[s + 1 ..] else it.rel;
    var nb: [256]u8 = undefined;
    const lz = std.fmt.bufPrintSentinel(&nb, "{s}", .{leaf}, 0) catch return refuse(out, it.rel);
    const e = l.errno(l.mkdirat(parent, lz.ptr, it.mode)); // the leaf: `mkdirat` does not follow it
    if (e == .SUCCESS or e == .EXIST) {
        out.add(.applied, it.rel);
    } else {
        out.add(.refused, it.rel);
        report(tty_fd, "refused (directory not created)", it.rel);
    }
}

/// Writes a regular file to a temporary name beneath the tree, syncs it, re-checks the host still
/// has the content shown (a changed file is a conflict, MG-05), and renames it into place.
fn applyRegular(it: Item, before: ?[abi.entry_hash_len]u8, out: *Outcome, tty_fd: l.fd_t) void {
    const root = openTree(it.tree) orelse return refuse(out, it.rel);
    defer _ = l.close(root);
    // Conflict (MG-05): the host file must still have the content the diff was computed against.
    if (!hashEqOpt(hostHashAt(root, it.rel), before)) {
        out.add(.conflicts, it.rel);
        return report(tty_fd, "conflict (host changed since the diff)", it.rel);
    }
    var tbuf: [std.fs.max_path_bytes]u8 = undefined;
    const temp_rel = std.fmt.bufPrint(&tbuf, "{s}.zcmerge", .{it.rel}) catch return refuse(out, it.rel);
    const tfd = openBeneath(root, temp_rel, O_WRONLY | O_CREAT | O_EXCL, it.mode) orelse return refuse(out, it.rel);
    var written: [abi.entry_hash_len]u8 = undefined;
    const ok = copyFd(it.blob_fd, tfd, &written) and l.errno(l.fchmod(tfd, it.mode)) == .SUCCESS;
    _ = l.fsync(tfd);
    _ = l.close(tfd);
    // Defence in depth (MG-03): what is written must be the cell-after content the diff hashed; a
    // blob whose bytes do not hash to the shown hash is refused rather than applied.
    if (!ok or !std.mem.eql(u8, &written, &it.hash)) {
        unlinkBeneath(root, temp_rel);
        out.add(.refused, it.rel);
        return report(tty_fd, "refused (blob content did not match the shown hash)", it.rel);
    }
    if (renameBeneath(root, temp_rel, it.rel)) {
        out.add(.applied, it.rel);
    } else {
        unlinkBeneath(root, temp_rel);
        out.add(.refused, it.rel);
        report(tty_fd, "refused (rename failed)", it.rel);
    }
}

/// Creates a symbolic link only if its target, resolved from its directory, stays beneath the
/// tree (MG-06): lexically (`merge.linkStaysBeneath`, for a target that does not exist yet) and on
/// the host with `openat2` `RESOLVE_BENEATH` from the root (a host link on the way out is EXDEV).
/// The link is made under a temporary name in its parent, opened beneath the tree without
/// following a link (MG-04), and renamed into place after the conflict check (MG-05).
fn applySymlink(it: Item, before: ?[abi.entry_hash_len]u8, out: *Outcome, tty_fd: l.fd_t) void {
    if (!merge.linkStaysBeneath(it.rel, it.link)) {
        out.add(.refused, it.rel);
        return report(tty_fd, "refused (symbolic link leaves the tree)", it.rel);
    }
    const root = openTree(it.tree) orelse return refuse(out, it.rel);
    defer _ = l.close(root);
    const slash = std.mem.lastIndexOfScalar(u8, it.rel, '/');
    var jb: [std.fs.max_path_bytes]u8 = undefined;
    const joined = (if (slash) |s| std.fmt.bufPrint(&jb, "{s}/{s}", .{ it.rel[0..s], it.link }) else std.fmt.bufPrint(&jb, "{s}", .{it.link})) catch return refuse(out, it.rel);
    switch (resolveBeneath(root, joined)) {
        .SUCCESS, .NOENT => {},
        else => {
            out.add(.refused, it.rel);
            return report(tty_fd, "refused (symbolic link leaves the tree)", it.rel);
        },
    }
    const parent = if (slash) |s| (openBeneath(root, it.rel[0..s], O_PATH | O_DIRECTORY, 0) orelse {
        out.add(.refused, it.rel);
        return report(tty_fd, "refused (directory escaped the tree)", it.rel);
    }) else root;
    defer {
        if (slash != null) _ = l.close(parent);
    }
    const leaf = if (slash) |s| it.rel[s + 1 ..] else it.rel;
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..")) {
        out.add(.refused, it.rel);
        return report(tty_fd, "refused (not a name)", it.rel);
    }
    // A host link at the path hashes as absent (it is not followed), so the diff showed `absent`:
    // anything there now that is not the regular file shown is a conflict, never replaced (MG-05).
    if (!hashEqOpt(
        hostHashAt(root, it.rel),
        before,
    ) or (before == null and leafExists(parent, leaf))) {
        out.add(.conflicts, it.rel);
        return report(tty_fd, "conflict (host changed since the diff)", it.rel);
    }
    var lb: [256]u8 = undefined;
    var tb: [264]u8 = undefined;
    var xb: [std.fs.max_path_bytes]u8 = undefined;
    const lz = std.fmt.bufPrintSentinel(&lb, "{s}", .{leaf}, 0) catch return refuse(out, it.rel);
    const tz = std.fmt.bufPrintSentinel(&tb, "{s}.zcmerge", .{leaf}, 0) catch return refuse(out, it.rel);
    const xz = std.fmt.bufPrintSentinel(&xb, "{s}", .{it.link}, 0) catch return refuse(out, it.rel);
    if (l.errno(l.symlinkat(xz.ptr, parent, tz.ptr)) != .SUCCESS) {
        out.add(.refused, it.rel);
        return report(tty_fd, "refused (symbolic link not created)", it.rel);
    }
    // Absent in the diff: `RENAME_NOREPLACE`, so an object the host makes after the check above
    // is not replaced either (MG-05).
    const du: usize = @bitCast(@as(isize, parent));
    const flags: usize = if (before == null) RENAME_NOREPLACE else 0;
    if (l.errno(l.syscall5(.renameat2, du, @intFromPtr(tz.ptr), du, @intFromPtr(lz.ptr), flags)) == .SUCCESS) {
        out.add(.applied, it.rel);
    } else {
        _ = l.unlinkat(parent, tz.ptr, 0);
        out.add(.refused, it.rel);
        report(tty_fd, "refused (rename failed)", it.rel);
    }
}

// --- Restoring a path's state before a merge (05-snapshots MV-09) -----------------------

/// Restores `tree`/`rel` to `before` through its parent opened beneath the tree (MG-04): a file
/// from its pre image `blob_fd` and a link by a temporary name and rename, a path absent before
/// by unlink, a directory only when empty (MV-16: the record says the merge created it). The
/// parent is synced after, so the restore is on disk before the revert's entry (MV-11).
pub fn restore(
    tree: []const u8,
    rel: []const u8,
    before: record.State,
    after: record.Kind,
    blob_fd: l.fd_t,
) bool {
    const root = openTree(tree) orelse return false;
    defer _ = l.close(root);
    const p = host.Parent.open(root, rel) catch return false;
    defer p.close(root);
    var tb: [264]u8 = undefined;
    const tz = std.fmt.bufPrintSentinel(&tb, "{s}.zcrevert", .{p.leaf()}, 0) catch return false;
    const ok = switch (before.kind) {
        .absent => removeCreated(p, after),
        .regular => restoreFile(p, tz, before, blob_fd),
        .symlink => restoreLink(p, tz, before.link),
        .dir => true, // a directory before stays as it is (MV-09)
    };
    return ok and l.errno(l.fsync(p.fd)) == .SUCCESS;
}

fn removeCreated(p: host.Parent, after: record.Kind) bool {
    const e = l.errno(l.unlinkat(p.fd, p.leaf().ptr, if (after == .dir) l.AT.REMOVEDIR else 0));
    return e == .SUCCESS or (after == .dir and e == .NOTEMPTY); // a directory still holding files
}

/// The file is written unnamed (`O_TMPFILE`), so a revert stopped while writing leaves nothing
/// (MV-12), then named `tz`, never over an existing name, and renamed over the leaf.
fn restoreFile(p: host.Parent, tz: [:0]const u8, before: record.State, blob_fd: l.fd_t) bool {
    const flags: l.O = .{ .ACCMODE = .WRONLY, .TMPFILE = true, .DIRECTORY = true, .CLOEXEC = true };
    const rc = l.openat(p.fd, ".", flags, before.mode);
    if (l.errno(rc) != .SUCCESS) return false;
    const fd: l.fd_t = @intCast(rc);
    defer _ = l.close(fd);
    var written: [abi.entry_hash_len]u8 = undefined;
    var ok = copyFd(blob_fd, fd, &written) and l.errno(l.fchmod(fd, before.mode)) == .SUCCESS;
    ok = ok and std.mem.eql(u8, &std.fmt.bytesToHex(written, .lower), before.hash);
    ok = ok and l.errno(l.fsync(fd)) == .SUCCESS;
    var pb: [32]u8 = undefined;
    const proc = std.fmt.bufPrintSentinel(&pb, "/proc/self/fd/{d}", .{fd}, 0) catch return false;
    if (!ok or
        l.errno(l.linkat(l.AT.FDCWD, proc.ptr, p.fd, tz.ptr, l.AT.SYMLINK_FOLLOW)) != .SUCCESS)
        return false;
    return renameInto(p, tz);
}

fn restoreLink(p: host.Parent, tz: [:0]const u8, target: []const u8) bool {
    var xb: [std.fs.max_path_bytes]u8 = undefined;
    const xz = std.fmt.bufPrintSentinel(&xb, "{s}", .{target}, 0) catch return false;
    // `symlinkat` makes no name over one: a `tz` already there is the user's, left alone (MV-16).
    if (l.errno(l.symlinkat(xz.ptr, p.fd, tz.ptr)) != .SUCCESS) return false;
    return renameInto(p, tz);
}

/// Renames the temporary this revert made over the leaf, or removes it when that fails.
fn renameInto(p: host.Parent, tz: [:0]const u8) bool {
    const du: usize = @bitCast(@as(isize, p.fd));
    if (l.errno(l.syscall4(
        .renameat,
        du,
        @intFromPtr(tz.ptr),
        du,
        @intFromPtr(p.leaf().ptr),
    )) == .SUCCESS) return true;
    _ = l.unlinkat(p.fd, tz.ptr, 0);
    return false;
}

/// Whether `leaf` names anything in `dir`, a link not followed.
fn leafExists(dir: l.fd_t, leaf: []const u8) bool {
    var nb: [256]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&nb, "{s}", .{leaf}, 0) catch return true;
    var stx: l.Statx = undefined;
    return l.errno(l.statx(dir, z.ptr, l.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &stx)) != .NOENT;
}

/// Resolves `rel` from `root` with `openat2` `RESOLVE_BENEATH` (links inside the tree followed,
/// any step out of it refused, MG-06) and returns the errno: SUCCESS when it resolves beneath,
/// NOENT when a component does not exist yet, EXDEV or another error when it leaves or fails.
fn resolveBeneath(root: l.fd_t, rel: []const u8) l.E {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&buf, "{s}", .{rel}, 0) catch return .NAMETOOLONG;
    var how = open_how{ .flags = O_PATH, .resolve = host.RESOLVE_BENEATH };
    const rc = l.syscall4(.openat2, @as(usize, @bitCast(@as(isize, root))), @intFromPtr(z.ptr), @intFromPtr(&how), @sizeOf(open_how));
    const e = l.errno(rc);
    if (e == .SUCCESS) _ = l.close(@intCast(rc));
    return e;
}

fn refuse(out: *Outcome, rel: []const u8) void {
    out.add(.refused, rel);
}

fn report(tty_fd: l.fd_t, what: []const u8, path: []const u8) void {
    var buf: [std.fs.max_path_bytes + 64]u8 = undefined;
    writeLine(tty_fd, std.fmt.bufPrint(&buf, "  {s}: {s}\n", .{ what, path }) catch "\n");
}

fn hostHashAt(root: l.fd_t, rel: []const u8) ?[abi.entry_hash_len]u8 {
    const fd = openBeneath(root, rel, O_RDONLY, 0) orelse return null;
    defer _ = l.close(fd);
    return host.hashFd(fd);
}

fn hashEqOpt(a: ?[abi.entry_hash_len]u8, b: ?[abi.entry_hash_len]u8) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    return std.mem.eql(u8, &a.?, &b.?);
}

/// Copies `src` to `dst` and writes the SHA-256 of the bytes copied into `out_hash` (so the caller
/// can check them against the content the diff hashed). False on any read/write error.
fn copyFd(src: l.fd_t, dst: l.fd_t, out_hash: *[abi.entry_hash_len]u8) bool {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const n = l.read(src, &buf, buf.len);
        if (l.errno(n) != .SUCCESS) return false;
        if (n == 0) {
            h.final(out_hash);
            return true;
        }
        h.update(buf[0..n]);
        var off: usize = 0;
        while (off < n) {
            const w = l.write(dst, buf[off..].ptr, n - off);
            if (l.errno(w) != .SUCCESS or w == 0) return false;
            off += w;
        }
    }
}

fn renameBeneath(root: l.fd_t, old_rel: []const u8, new_rel: []const u8) bool {
    var ob: [std.fs.max_path_bytes]u8 = undefined;
    var nb: [std.fs.max_path_bytes]u8 = undefined;
    const o = std.fmt.bufPrintSentinel(&ob, "{s}", .{old_rel}, 0) catch return false;
    const n = std.fmt.bufPrintSentinel(&nb, "{s}", .{new_rel}, 0) catch return false;
    const du: usize = @bitCast(@as(isize, root));
    return l.errno(l.syscall4(.renameat, du, @intFromPtr(o.ptr), du, @intFromPtr(n.ptr))) == .SUCCESS;
}

fn unlinkBeneath(root: l.fd_t, rel: []const u8) void {
    var b: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&b, "{s}", .{rel}, 0) catch return;
    _ = l.unlinkat(root, z.ptr, 0);
}

fn writeLine(fd: l.fd_t, s: []const u8) void {
    _ = l.write(fd, s.ptr, s.len);
}

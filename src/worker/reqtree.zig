//! Step 1a of 02-cells sec. 3 (PA-13, FV-06, FV-07, CA-06): each path capability's tree opened as
//! the requester and made idmapped, before the clone, so the child inherits the descriptors. The
//! parent closes its copies after the clone and the child each one as it attaches it.

const std = @import("std");
const abi = @import("abi");
const builtin = @import("builtin");
const linux = @import("linux");
const view = @import("view.zig");
const l = std.os.linux;

/// One slot per mount of the specification; `fd` -1 for a mount that is not a requester's tree.
pub const Trees = struct {
    fds: [abi.spec_max_mounts]linux.fd_t = @splat(-1),
    /// A write tree whose root the requester owns; any other tree is read-only inside (FV-07).
    writable: [abi.spec_max_mounts]bool = @splat(false),

    pub fn close(self: *const Trees) void {
        for (self.fds) |fd| if (fd >= 0) {
            _ = l.close(fd);
        };
    }
};

/// Opens and maps every tree of `spec`; none without a requester, as for a server cell. On a failure nothing stays
/// open and the tree is named. Raises the capabilities it uses and lowers them (CB-01). The
/// supplementary groups go first, the worker's and so every cell's, with a requester or without
/// (CA-06, FV-10).
pub fn open(spec: abi.BuildSpec) linux.Error!Trees {
    var trees: Trees = .{};
    if (!admitted(spec, builtin.is_test)) {
        std.debug.print("zcore-worker: a path tree without a requester\n", .{});
        return error.Perm;
    }
    const caps = linux.cap_setuid | linux.cap_setgid | linux.cap_sys_admin;
    try linux.raiseEffective(caps);
    defer linux.lowerEffective(caps) catch {};
    errdefer trees.close();
    try linux.check(l.setgroups(0, undefined));
    const who = spec.requester orelse return trees;
    const host = abi.cellHostId(spec.subid_base, spec.identity.id);
    var buf: [256]u8 = undefined;
    for (spec.mounts, 0..) |m, i| {
        if (m.kind != .path_ro and m.kind != .path_rw) continue;
        const source = try view.zfmt(&buf, "{s}", .{m.source});
        mapTree(&trees, i, source.ptr, m.kind == .path_rw, who, host) catch |err| {
            std.debug.print("zcore-worker: step 1a {s}: {s}\n", .{ source, @errorName(err) });
            return err;
        };
    }
    return trees;
}

/// Whether a specification may be built: a path tree needs the requester whose reach it is,
/// but in a test build (TH-01), where the held suite builds cells with none (02-cells FV-10).
pub fn admitted(spec: abi.BuildSpec, test_build: bool) bool {
    if (test_build or spec.requester != null) return true;
    for (spec.mounts) |m| if (m.kind == .path_ro or m.kind == .path_rw) return false;
    return true;
}

fn mapTree(
    trees: *Trees,
    i: usize,
    source: [*:0]const u8,
    write: bool,
    who: abi.Requester,
    host: u32,
) linux.Error!void {
    const tree = try linux.openTreeAs(source, who.uid, who.gid);
    trees.fds[i] = tree.fd;
    trees.writable[i] = write and tree.owner == who.uid;
    const ns = try mapNamespace(who, host);
    defer _ = l.close(ns);
    try linux.idmapMount(tree.fd, ns);
}

/// A requester's tree at `target`, read-only as step 1a mapped it; the descriptor closes.
pub fn attach(fd: linux.fd_t, target: [*:0]const u8) linux.Error!void {
    defer _ = l.close(fd);
    try view.mkdirAll(target);
    try linux.moveMount(fd, target);
}

/// A write tree of the requester: its mapped mount attached at `lower/<n>` as the overlay's lower
/// (FV-08), which leaves with the old root at the pivot.
pub fn overlay(n: usize, fd: linux.fd_t, target: [*:0]const u8) linux.Error!void {
    var buf: [32]u8 = undefined;
    const lower = try view.zfmt(&buf, "lower/{d}", .{n});
    try attach(fd, lower.ptr);
    try view.overlay(n, lower, target);
}

/// A throwaway user namespace mapping the requester to the cell's host identifier: its only
/// use is as the idmapping of a mount (mount_setattr(2)).
fn mapNamespace(who: abi.Requester, host: u32) linux.Error!linux.fd_t {
    try linux.setDumpable(); // so the parent may write the child's /proc map files
    var sync: [2]i32 = undefined;
    if (l.errno(l.pipe2(&sync, .{ .CLOEXEC = true })) != .SUCCESS) return error.Inval;
    defer _ = l.close(sync[0]);
    const pid = linux.clone3Userns() catch |err| {
        _ = l.close(sync[1]);
        return err;
    };
    if (pid == 0) {
        _ = l.close(sync[1]);
        var byte: [1]u8 = undefined;
        _ = l.read(sync[0], &byte, 1); // holds the namespace open; the parent's close ends it
        l.exit(0);
    }
    defer {
        _ = l.close(sync[1]);
        var status: i32 = 0;
        _ = l.waitpid(pid, &status, 0);
    }
    var path: [64]u8 = undefined;
    try linux.writeProc((try view.zfmt(&path, "/proc/{d}/setgroups", .{pid})).ptr, "deny");
    try linux.writeIdMap((try view.zfmt(&path, "/proc/{d}/uid_map", .{pid})).ptr, who.uid, host);
    try linux.writeIdMap((try view.zfmt(&path, "/proc/{d}/gid_map", .{pid})).ptr, who.gid, host);
    const ns_path = try view.zfmt(&path, "/proc/{d}/ns/user", .{pid});
    return linux.checkFd(l.open(ns_path.ptr, .{ .CLOEXEC = true }, 0));
}

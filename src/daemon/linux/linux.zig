//! The one wrapper per kernel interface the worker uses to build a cell (01-overview sec. 4,
//! STANDARD ZC-07): namespaces, mounts, identifier maps, the privilege drop. Nothing outside
//! this module calls these system calls directly. Each wrapper is thin and returns a typed
//! error carrying the errno class, so a step can act on it (for example `max_user_namespaces`
//! makes a later namespace creation fail with `NoSpace`, PA-05).
//!
//! Verified on Linux 6.12 by the escape and construction tests of C02.3; the marks are in
//! 02-cells sec. 3 and the evidence.

const std = @import("std");
const l = std.os.linux;

pub const fd_t = l.fd_t;
pub const pid_t = l.pid_t;

/// The seccomp filter builder (02-cells sec. 7), bound to libseccomp in `seccomp.zig`.
pub const Seccomp = @import("seccomp.zig").Filter;

/// The listener of a cell's filter: its hand-off from the cell to the daemon, the notifications
/// the daemon answers, and the wait-killable check (02-cells SF-05, 04-ledger LX-07).
pub const listener = @import("seccomp.zig");

/// The Landlock ruleset builder (02-cells sec. 6) and its file-system access rights.
pub const Landlock = @import("landlock.zig").Ruleset;
pub const landlock_fs = @import("landlock.zig").ACCESS_FS;
pub const landlock_net = @import("landlock.zig").ACCESS_NET;

/// The cell cgroup subtree and budget limits (02-cells sec. 8).
pub const cgroup = @import("cgroup.zig");

/// SHA-256 of an executable's content for an `exec` capability (03-capabilities sec. 9).
pub const hashFd = @import("exec_hash.zig").hashFd;

pub const Error = error{ Perm, NoSpace, Inval, Access, NoEnt, Exist, Busy, NoSys, Seccomp, NoWaitKill, Landlock, Other };

pub fn toErr(e: l.E) Error {
    return switch (e) {
        .PERM => error.Perm,
        .NOSPC => error.NoSpace,
        .INVAL => error.Inval,
        .ACCES => error.Access,
        .NOENT => error.NoEnt,
        .EXIST => error.Exist,
        .BUSY => error.Busy,
        .NOSYS => error.NoSys,
        else => error.Other,
    };
}

/// The errno of the most recent failing wrapper call, for a worker diagnostic.
pub var last_errno: l.E = .SUCCESS;

/// Maps a raw system-call return to the typed error, recording the errno; the sibling
/// wrapper files (`fsops.zig`) use it too.
pub fn check(rc: usize) Error!void {
    const e = l.errno(rc);
    if (e != .SUCCESS) {
        last_errno = e;
        return toErr(e);
    }
}

pub fn checkFd(rc: usize) Error!fd_t {
    try check(rc);
    return @intCast(rc);
}

// --- Namespaces and process creation (step 2) ---

/// The flags of a cell's namespaces (02-cells sec. 3 step 2). A time namespace is not used.
pub const cell_clone_flags: u64 = l.CLONE.NEWUSER | l.CLONE.NEWNS | l.CLONE.NEWPID |
    l.CLONE.NEWIPC | l.CLONE.NEWUTS | l.CLONE.NEWNET | l.CLONE.NEWCGROUP;

/// Every namespace-creating clone flag, the cell's plus the time namespace, so the seccomp
/// filter denies a `clone` with any of them (02-cells sec. 7).
pub const all_clone_ns: u64 = cell_clone_flags | l.CLONE.NEWTIME;

/// `clone3` into the cell's namespaces and cgroup (step 2), and into a new user namespace only
/// for the capture worker (05-snapshots sec. 2); kept in `clone.zig` for the line budget.
pub const clone3Cell = @import("clone.zig").cell;
pub const clone3Userns = @import("clone.zig").userns;

// --- Identifier maps (steps 3, 5) ---

/// Writes a small value to a `/proc` control file: the identifier maps, `setgroups` and
/// `max_user_namespaces` (steps 3 and 5, PA-05). Opened without following symbolic links.
pub fn writeProc(path: [*:0]const u8, data: []const u8) Error!void {
    const fd = try checkFd(l.open(path, .{ .ACCMODE = .WRONLY, .NOFOLLOW = true }, 0));
    defer _ = l.close(fd);
    try check(l.write(fd, data.ptr, data.len));
}

/// Creates `path` (not following a symlink at the final component) and writes `data` with
/// mode `mode`; used for the generated `/etc` files (02-cells sec. 5).
pub fn writeFile(path: [*:0]const u8, data: []const u8, mode: u32) Error!void {
    const fd = try checkFd(l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true }, mode));
    defer _ = l.close(fd);
    var i: usize = 0;
    while (i < data.len) {
        const got = l.write(fd, data[i..].ptr, data.len - i);
        try check(got);
        if (got == 0) return error.Inval;
        i += got;
    }
}

/// Writes one identity map line "`inner outer 1`" to `path` (`/proc/<pid>/uid_map` or
/// `gid_map`), mapping one inner identifier to one host identifier (step 3).
pub fn writeIdMap(path: [*:0]const u8, inner: u32, outer: u32) Error!void {
    var buf: [64]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "{d} {d} 1\n", .{ inner, outer }) catch return error.Inval;
    try writeProc(path, line);
}

// --- Mounts (steps 3a, 4) ---

pub const MS = l.MS;

/// Makes every mount in the current mount namespace private, so later changes do not
/// propagate to the host (step 4).
pub fn makeAllPrivate() Error!void {
    try check(l.mount("none", "/", null, MS.REC | MS.PRIVATE, 0));
}

/// A plain mount: `source` on `target` of type `fstype` with `flags` and string `data`.
pub fn mountFs(source: [*:0]const u8, target: [*:0]const u8, fstype: ?[*:0]const u8, flags: u32, data: usize) Error!void {
    try check(l.mount(source, target, fstype, flags, data));
}

pub fn unmount(target: [*:0]const u8, flags: u32) Error!void {
    try check(l.umount2(target, flags));
}

pub fn pivotRoot(new_root: [*:0]const u8, put_old: [*:0]const u8) Error!void {
    try check(l.pivot_root(new_root, put_old));
}

/// Detached-mount wrappers of step 1a (`open_tree`, `mount_setattr` idmap, `move_mount`) and
/// the directory-removal of step 4 (`fsops.zig`), kept there so this file stays within its
/// line budget (CS-04).
pub const Tree = fsops.Tree;
pub const openTreeAs = fsops.openTreeAs;
pub const idmapMount = fsops.idmapMount;
pub const moveMount = fsops.moveMount;
pub const removeTree = fsops.removeTree;
pub const detachMount = fsops.detachMount;
const fsops = @import("fsops.zig");

/// The revocation kernel effect of 03-capabilities sec. 8 (`nsrevoke.zig`): a short-lived worker
/// enters a running cell's namespaces and detaches a revoked path mount (RV-02). Kept apart for
/// the line budget (CS-04).
pub const enterAndDetach = @import("nsrevoke.zig").enterAndDetach;
pub const enterView = @import("nsrevoke.zig").enterView;
pub const followAs = @import("nsrevoke.zig").followAs;
pub const openNoMagic = @import("nsrevoke.zig").openNoMagic;
pub const openPlain = @import("nsrevoke.zig").openPlain;
/// Enters a cell's user and network namespaces, for the relay's listening sockets (06-network).
pub const enterUserNet = @import("nsrevoke.zig").enterUserNet;
pub const openUserNet = @import("nsrevoke.zig").openUserNet;
pub const enterFds = @import("nsrevoke.zig").enterFds;
pub const UserNet = @import("nsrevoke.zig").UserNet;

/// Rendering a cell's `net` capabilities to an nftables ruleset (06-network sec. 3, `nftables.zig`,
/// ZC-07); applied by running `/usr/sbin/nft -f` as a subprocess (NF-05), never linked (D-12).
pub const renderNft = @import("nftables.zig").render;
pub const nftRelayBase = @import("nftables.zig").relay_base;
pub const nftClassify = @import("nftables.zig").classify;

// --- Path resolution (step 1) ---

const open_how = extern struct { flags: u64, mode: u64 = 0, resolve: u64 };
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const O_PATH: u64 = 0o10000000;
const O_DIRECTORY: u64 = 0o200000;

/// Opens `path` as an `O_PATH` descriptor, failing if any component is a symbolic link
/// (step 1, FV-04, `openat2` with `RESOLVE_NO_SYMLINKS`).
pub fn openNoSymlinks(path: [*:0]const u8) Error!fd_t {
    var how: open_how = .{ .flags = O_PATH, .resolve = RESOLVE_NO_SYMLINKS };
    return checkFd(l.syscall4(.openat2, @bitCast(@as(isize, l.AT.FDCWD)), @intFromPtr(path), @intFromPtr(&how), @sizeOf(open_how)));
}

/// Opens the directory `path` for reading, failing if any component is a symbolic link: unlike
/// `O_PATH`, it needs the read right on `path` itself (step 1a, CA-06).
pub fn openDirNoSymlinks(path: [*:0]const u8) Error!fd_t {
    var how: open_how = .{ .flags = O_DIRECTORY, .resolve = RESOLVE_NO_SYMLINKS };
    const cwd: usize = @bitCast(@as(isize, l.AT.FDCWD));
    return checkFd(l.syscall4(.openat2, cwd, @intFromPtr(path), @intFromPtr(&how), @sizeOf(open_how)));
}

// --- Peer credentials (`peer.zig`, SP-10 / MG-02 authorization) ---

pub const peerUid = @import("peer.zig").peerUid;
pub const peerCred = @import("peer.zig").peerCred;
pub const ucred = @import("peer.zig").ucred;

// --- Network interfaces (step 6, 06-network): in `netsetup.zig` for the line budget ---

/// Brings the loopback device up in the cell's network namespace (step 6, NC-01, R-NET-01).
pub const loopbackUp = @import("netsetup.zig").loopbackUp;
/// Brings interface `name` up (`IFF_UP`), in the caller's network namespace.
pub const ifaceUp = @import("netsetup.zig").ifaceUp;
/// The kernel index of interface `name` (`SIOCGIFINDEX`), for netlink route attributes.
pub const ifaceIndex = @import("netsetup.zig").ifaceIndex;
/// Brings up the cell's `zc0` device with its addresses and default routes (NF-04, `netsetup.zig`).
pub const setupZc0 = @import("netsetup.zig").setupZc0;

// --- Host name, privilege drop (steps 5, 8) ---

pub fn setHostname(name: []const u8) Error!void {
    try check(l.syscall2(.sethostname, @intFromPtr(name.ptr), name.len));
}

const PR_SET_NO_NEW_PRIVS: i32 = 38;

pub fn setNoNewPrivs() Error!void {
    try check(l.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

/// Clears the inheritable capability set of the calling thread while keeping the effective
/// and permitted sets (step 8). It is run while still user-namespace root, before the switch
/// to the cell user, which then clears the effective and permitted sets; the three are empty
/// afterwards. Clearing the inheritable set after the switch is refused, as the switch has
/// already dropped the permitted set the operation would check against.
pub fn clearInheritable() Error!void {
    // The header is fully zeroed first: the kernel's `pid` field is a 4-byte int, so the
    // padding before this type's wider `pid` must be zero or it is read as a stray pid.
    var hdr: l.cap_user_header_t = std.mem.zeroes(l.cap_user_header_t);
    hdr.version = LINUX_CAPABILITY_VERSION_3;
    var data = [2]l.cap_user_data_t{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    try check(l.capget(&hdr, @ptrCast(&data)));
    data[0].inheritable = 0;
    data[1].inheritable = 0;
    try check(l.capset(&hdr, @ptrCast(&data)));
}

/// Capability bits used by the worker's steps (CB-02), all below 32.
pub const cap_setgid: u32 = 1 << 6;
pub const cap_setuid: u32 = 1 << 7;
pub const cap_sys_admin: u32 = 1 << 21;

/// Raises the given permitted capabilities into the effective set for the step that needs
/// them (CB-01). With the worker's file capabilities the permitted set holds them and the
/// effective set starts empty; as host root they are already effective and this is a
/// no-op. Raising a capability not in the permitted set is refused by the kernel.
pub fn raiseEffective(mask: u32) Error!void {
    var hdr: l.cap_user_header_t = std.mem.zeroes(l.cap_user_header_t);
    hdr.version = LINUX_CAPABILITY_VERSION_3;
    var data = [2]l.cap_user_data_t{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    try check(l.capget(&hdr, @ptrCast(&data)));
    data[0].effective |= mask;
    try check(l.capset(&hdr, @ptrCast(&data)));
}

/// Lowers `mask` out of the effective set and leaves the rest, after a step whose caller may
/// hold others it still needs: as host root the identity maps need `CAP_SETFCAP` to map uid 0.
pub fn lowerEffective(mask: u64) Error!void {
    var hdr: l.cap_user_header_t = std.mem.zeroes(l.cap_user_header_t);
    hdr.version = LINUX_CAPABILITY_VERSION_3;
    var data = std.mem.zeroes([2]l.cap_user_data_t);
    try check(l.capget(&hdr, @ptrCast(&data)));
    data[0].effective &= ~@as(u32, @truncate(mask));
    data[1].effective &= ~@as(u32, @truncate(mask >> 32));
    try check(l.capset(&hdr, @ptrCast(&data)));
}

/// Clears the effective set after a step (CB-01), keeping the permitted set for the next.
pub fn clearEffective() Error!void {
    return lowerEffective(std.math.maxInt(u64));
}

/// Clears the effective, permitted and inheritable capability sets of the calling thread,
/// used by the parent worker after the identifier maps so it holds no capability in the
/// host's user namespace (CB-01). It reduces the sets, which needs no capability.
pub fn dropHostCaps() Error!void {
    var hdr: l.cap_user_header_t = std.mem.zeroes(l.cap_user_header_t);
    hdr.version = LINUX_CAPABILITY_VERSION_3;
    const data = [2]l.cap_user_data_t{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    try check(l.capset(&hdr, @ptrCast(&data)));
}

/// Whether the calling thread's effective and permitted capability sets are both empty,
/// read from `/proc/self/status` (CB-01 is stated about the permitted set).
pub fn capsEmpty() bool {
    const fd = l.open("/proc/self/status", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return false;
    defer _ = l.close(@intCast(fd));
    var buf: [4096]u8 = undefined;
    const n = l.read(@intCast(fd), &buf, buf.len);
    if (l.errno(n) != .SUCCESS) return false;
    var eff_zero = false;
    var prm_zero = false;
    var it = std.mem.splitScalar(u8, buf[0..n], '\n');
    while (it.next()) |line| {
        if (capLineZero(line, "CapEff:")) |z| eff_zero = z;
        if (capLineZero(line, "CapPrm:")) |z| prm_zero = z;
    }
    return eff_zero and prm_zero;
}

fn capLineZero(line: []const u8, prefix: []const u8) ?bool {
    if (!std.mem.startsWith(u8, line, prefix)) return null;
    const hex = std.mem.trim(u8, line[prefix.len..], " \t");
    const v = std.fmt.parseInt(u64, hex, 16) catch return false;
    return v == 0;
}

const PR_SET_DUMPABLE: i32 = 4;
/// Marks the thread dumpable: executing the worker's file-capability binary cleared the flag,
/// and a cloned child's `/proc/<pid>` files would be root's, its maps not writable (CB-02).
pub fn setDumpable() Error!void {
    try check(l.prctl(PR_SET_DUMPABLE, 1, 0, 0, 0));
}
/// A process that holds secrets leaves no core and keeps its `/proc` files (SR-04).
pub fn setUndumpable() Error!void {
    try check(l.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0));
}

const PR_CAP_AMBIENT: i32 = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: usize = 4;

/// Clears the ambient capability set (step 8), so no capability survives an `execve`.
pub fn dropAmbient() Error!void {
    try check(l.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0));
}

const PR_CAPBSET_DROP: i32 = 24;

/// Drops every capability from the bounding set (step 8). It needs `CAP_SETPCAP`, so the
/// caller runs it before switching away from the cell's user-namespace root.
pub fn dropBoundingSet() Error!void {
    var cap: i32 = 0;
    while (cap <= @as(i32, l.CAP.LAST_CAP)) : (cap += 1) {
        // A capability not present is already dropped; ignore that case.
        check(l.prctl(PR_CAPBSET_DROP, @intCast(cap), 0, 0, 0)) catch |err| switch (err) {
            error.Inval => {},
            else => return err,
        };
    }
}

/// Switches the real, effective and saved user and group identifiers to the cell user
/// (step 8). The group is set before the user, while the thread still may.
pub fn switchTo(uid: u32, gid: u32) Error!void {
    try check(l.setresgid(gid, gid, gid));
    try check(l.setresuid(uid, uid, uid));
}

pub fn chdir(path: [*:0]const u8) Error!void {
    try check(l.chdir(path));
}

/// Sets the owner of `path` (step 4). The worker chowns a cell's writable overlay layer to
/// the cell user so the cell may create and modify files there; it is user-namespace root
/// (cell 0) at that point and so owns the identifiers it maps (CB-02).
pub fn chown(path: [*:0]const u8, uid: u32, gid: u32) Error!void {
    try check(l.chown(path, uid, gid));
}

pub fn mkdir(path: [*:0]const u8, mode: u32) Error!void {
    check(l.mkdir(path, mode)) catch |err| switch (err) {
        error.Exist => {},
        else => return err,
    };
}

/// Creates a symbolic link `linkpath` -> `target`; an existing link is left as is.
pub fn symlink(target: [*:0]const u8, linkpath: [*:0]const u8) Error!void {
    check(l.symlinkat(target, l.AT.FDCWD, linkpath)) catch |err| switch (err) {
        error.Exist => {},
        else => return err,
    };
}

pub const MNT_DETACH: u32 = 2;

// --- Descriptors (step 7) ---

/// Closes every descriptor from `first` upward (step 7, PA-08), keeping those below it.
pub fn closeFrom(first: fd_t) void {
    _ = l.syscall3(.close_range, @intCast(first), ~@as(usize, 0), 0);
}

test "reference the module" {
    std.testing.refAllDecls(@This());
    _ = @import("exec_hash.zig");
    _ = @import("nftables.zig");
    _ = @import("netsetup.zig");
}

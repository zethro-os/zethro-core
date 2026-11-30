//! The cell's file view (02-cells sec. 5), rendered from the build specification's mounts
//! (CK-01). The worker builds it in step 4 as user-namespace root (cell 0), which holds
//! `CAP_SYS_ADMIN` in the cell's user namespace: a fresh tmpfs root under the cell's
//! directory (FV-02, not a predictable `/tmp` path), each mount of the view in order, a new
//! `/proc`, and the usr-merge links. The worker pivots into the returned root.
//!
//! A read-only path capability is a read-only, `nosuid`, `nodev` bind. A write path
//! capability and the scratch trees are overlays whose writable layer (`upper/<n>`,
//! `work/<n>`) is in the cell's directory and owned by the cell user: the host tree is the
//! read-only lower, so nothing the cell writes reaches it (FV-01, FV-05, R-CELL-02). The
//! cell's directory is never mounted into the cell; the overlays hold their own references
//! to the writable layer, so it stays reachable only through them after the pivot (FV-02,
//! TB-04). The idmapped mount of a requester's tree comes from step 1a (`reqtree.zig`, PA-13).

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const reqtree = @import("reqtree.zig");

/// The cell's directory under `state_dir` (FV-02): `<state_dir>/cells/<id>/`. The daemon
/// creates it owner `zcore`, mode 0700; the worker creates it too when it is absent (the
/// held tests have no daemon), which is idempotent.
pub fn cellDir(buf: []u8, state_dir: []const u8, id: u64) linux.Error![:0]const u8 {
    return zfmt(buf, "{s}/cells/{d}", .{ state_dir, id });
}

/// Builds the view on a fresh tmpfs root inside the cell's directory and returns the root
/// path for the pivot. The mounts are rendered in the order the daemon listed them
/// (02-cells sec. 5). The cell's directory is `<state_dir>/cells/<id>` (FV-02).
pub fn build(
    spec: abi.BuildSpec,
    root_buf: []u8,
    trees: *const reqtree.Trees,
) linux.Error![*:0]const u8 {
    var cdir_buf: [256]u8 = undefined;
    const cdir = try cellDir(&cdir_buf, spec.state_dir, spec.identity.id);
    try cleanWritable(cdir, spec.from_snapshot);
    try makeTree(spec.state_dir, cdir);
    const root = try zfmt(root_buf, "{s}/root", .{cdir});
    // The overlays name their layers relative to the cell's directory, so the cell's mount
    // table shows `upper/<n>`, never the host path (FV-02, 07-security EC-29).
    try linux.chdir(cdir.ptr);
    try linux.mkdir(root.ptr, 0o755);
    try linux.mountFs("tmpfs", root.ptr, "tmpfs", linux.MS.NOSUID | linux.MS.NODEV, 0);

    var path: [256]u8 = undefined;
    var path_n: [32]u8 = undefined;
    var n: usize = 0;
    for (spec.mounts, 0..) |m, i| {
        if (m.kind == .exec_file) continue; // a Landlock rule only, step 9 (EX-10)
        const target = try joinZ(&path, root, m.target);
        const tree = trees.fds[i];
        switch (m.kind) {
            .runtime_ro => try bindReadOnly(m.source, target),
            .path_ro => {
                if (tree >= 0) try reqtree.attach(tree, target);
                if (tree < 0) try bindReadOnly(m.source, target);
            },
            .path_rw => {
                if (tree < 0) {
                    try overlay(n, m.source, target);
                } else if (trees.writable[i]) {
                    try reqtree.overlay(n, tree, target);
                } else { // FV-07: read-only, its empty upper kept for the capture and the merge
                    try linux.mkdir((try zfmt(&path_n, "upper/{d}", .{n})).ptr, 0o755);
                    try reqtree.attach(tree, target);
                }
                n += 1;
            },
            .scratch => {
                try scratchOverlay(n, target);
                n += 1;
            },
            .server_sock => try bindSockDir(m.source, target),
            .exec_file => unreachable,
        }
    }
    try mountProc(root);
    try mountDev(root);
    try generateEtc(root, spec);
    if (spec.cell_sock) |host_sock| try bindCellSock(root, host_sock);
    try usrMerge(root);
    return root.ptr;
}

/// Binds the cell's own listening socket (created and owned by the daemon) into the view at
/// `/run/zcore/cell.sock` (10-interfaces sec. 1, HD-01). The socket node is bound onto an
/// empty file (as a socket cannot be created in the view), so the cell's processes connect to
/// the daemon by this path. The daemon takes the cell's identity from which socket accepted,
/// never from a message (R-API-03).
fn bindCellSock(root: [:0]const u8, host_sock: []const u8) linux.Error!void {
    var path: [256]u8 = undefined;
    try linux.mkdir(try joinZ(&path, root, "/run"), 0o755);
    try linux.mkdir(try joinZ(&path, root, "/run/zcore"), 0o755);
    const target = try joinZ(&path, root, "/run/zcore/cell.sock");
    try linux.writeFile(target, "", 0o600);
    var src: [256]u8 = undefined;
    const src_z = try zfmt(&src, "{s}", .{host_sock});
    try linux.mountFs(src_z.ptr, target, null, linux.MS.BIND, 0);
}

/// Creates `state_dir`, its `cells/` directory, the cell directory and the `upper/`,
/// `work/` and `empty/` parents its overlays use (FV-02). `empty/` is the shared read-only
/// lower of the scratch overlays. Each step is idempotent, so a directory the daemon already
/// made (owner `zcore`, mode 0700) is left as is.
/// Removes the writable layers and root mount point a previous cell with this directory may
/// have left (FV-02): the overlay `upper/` and `work/`, and the `root/` mount point. The
/// un-merged writes of a prior cell are discarded, which is the ephemeral-overlay rule until
/// a snapshot captures them (05-snapshots). The cell's user-namespace root runs this, so it
/// may remove the subordinate-identifier files the layers carry. When `keep_upper` is set, the
/// `upper/` directory was just materialized from a snapshot (rollback step 4, fork FK-03) and
/// is kept; only the stale `work/` and `root/` of a prior incarnation are removed.
fn cleanWritable(cdir: []const u8, keep_upper: bool) linux.Error!void {
    var buf: [256]u8 = undefined;
    inline for (.{ "upper", "work", "root", "lower" }) |sub| {
        if (!(keep_upper and comptime std.mem.eql(u8, sub, "upper")))
            try linux.removeTree((try zfmt(&buf, "{s}/{s}", .{ cdir, sub })).ptr);
    }
}

fn makeTree(state_dir: []const u8, cdir: []const u8) linux.Error!void {
    var buf: [256]u8 = undefined;
    try linux.mkdir((try zfmt(&buf, "{s}", .{state_dir})).ptr, 0o700);
    try linux.mkdir((try zfmt(&buf, "{s}/cells", .{state_dir})).ptr, 0o700);
    try linux.mkdir((try zfmt(&buf, "{s}", .{cdir})).ptr, 0o700);
    inline for (.{ "upper", "work", "empty", "lower" }) |sub| {
        try linux.mkdir((try zfmt(&buf, "{s}/{s}", .{ cdir, sub })).ptr, 0o700);
    }
}

/// Creates `path` and every missing parent component (a nested mount target such as the
/// cell's home has no parent on the fresh tmpfs root). Each component is created 0755;
/// `mkdir` ignores a component that already exists.
pub fn mkdirAll(path: [*:0]const u8) linux.Error!void {
    const p = std.mem.sliceTo(path, 0);
    var i: usize = 1; // skip the leading '/'
    while (i < p.len) : (i += 1) {
        if (p[i] != '/') continue;
        var buf: [256]u8 = undefined;
        try linux.mkdir((try zfmt(&buf, "{s}", .{p[0..i]})).ptr, 0o755);
    }
    try linux.mkdir(path, 0o755);
}

/// A read-only path capability or the runtime view: a non-recursive bind, then a read-only,
/// `nosuid`, `nodev` remount so no submount of the source keeps weaker flags (FV-03).
fn bindReadOnly(source: []const u8, target: [*:0]const u8) linux.Error!void {
    try mkdirAll(target);
    var src: [256]u8 = undefined;
    const src_z = try zfmt(&src, "{s}", .{source});
    try linux.mountFs(src_z.ptr, target, null, linux.MS.BIND, 0);
    const ro = linux.MS.REMOUNT | linux.MS.BIND | linux.MS.RDONLY | linux.MS.NOSUID | linux.MS.NODEV;
    try linux.mountFs("none", target, null, ro, 0);
}

/// A server cell's socket directory (02-cells SV-02): a read-write bind, `nosuid`, `nodev`,
/// `noexec`, the one host directory a cell writes without an overlay; it holds only the socket.
fn bindSockDir(source: []const u8, target: [*:0]const u8) linux.Error!void {
    try mkdirAll(target);
    var src: [256]u8 = undefined;
    const src_z = try zfmt(&src, "{s}", .{source});
    try linux.mountFs(src_z.ptr, target, null, linux.MS.BIND, 0);
    const rw = linux.MS.REMOUNT | linux.MS.BIND | linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC;
    try linux.mountFs("none", target, null, rw, 0);
}

/// A write path capability: an overlay whose lower is the host tree (read-only), with the
/// writable layer in the cell's directory and owned by the cell user (FV-05, R-CELL-02).
pub fn overlay(n: usize, lower: []const u8, target: [*:0]const u8) linux.Error!void {
    try mkdirAll(target);
    try mountOverlay(n, lower, target);
}

/// Scratch (`/tmp` and the cell's home directory): an overlay over a shared empty lower,
/// with the writable layer in the cell's directory and owned by the cell user (sec. 5).
fn scratchOverlay(n: usize, target: [*:0]const u8) linux.Error!void {
    try mkdirAll(target);
    try mountOverlay(n, "empty", target);
}

/// Mounts an overlay at `target` with `lower` read-only and `upper/<n>`, `work/<n>` of the
/// cell's directory as the writable layer, owned by the cell user so it may write there.
/// The working directory is the cell's directory: the layer paths are relative to it, and the
/// kernel shows them as given in the cell's mount table (FV-02).
fn mountOverlay(n: usize, lower: []const u8, target: [*:0]const u8) linux.Error!void {
    var ub: [32]u8 = undefined;
    const upper = try zfmt(&ub, "upper/{d}", .{n});
    try linux.mkdir(upper.ptr, 0o755);
    try linux.chown(upper.ptr, abi.cell_uid, abi.cell_gid);
    var wb: [32]u8 = undefined;
    const work = try zfmt(&wb, "work/{d}", .{n});
    try linux.mkdir(work.ptr, 0o755);
    try linux.chown(work.ptr, abi.cell_uid, abi.cell_gid);
    var opts: [1024]u8 = undefined;
    const data = try zfmt(&opts, "lowerdir={s},upperdir={s},workdir={s}", .{ lower, upper, work });
    try linux.mountFs("overlay", target, "overlay", linux.MS.NOSUID | linux.MS.NODEV, @intFromPtr(data.ptr));
}

/// The `/dev` view (02-cells sec. 5, FV-03): a `nosuid`, `noexec` tmpfs holding only the
/// standard character nodes bound from the host, a new `devpts` instance for the cell's
/// terminals, and a tmpfs `shm`. A device node cannot be created in a user namespace, so each
/// node is a bind of the host node onto an empty file; `/dev` keeps `dev` so the binds work.
fn mountDev(root: [:0]const u8) linux.Error!void {
    var path: [256]u8 = undefined;
    const dev = try joinZ(&path, root, "/dev");
    try linux.mkdir(dev, 0o755);
    // Mode 0755, not tmpfs's sticky 1777: the kernel's `protected_regular` refuses an `O_CREAT`
    // open of a node there, which a runtime makes of `/dev/null` before it starts a program.
    const dev_opts = "mode=755";
    const dev_flags = linux.MS.NOSUID | linux.MS.NOEXEC;
    try linux.mountFs("tmpfs", dev, "tmpfs", dev_flags, @intFromPtr(dev_opts.ptr));

    inline for (.{ "null", "zero", "full", "random", "urandom", "tty" }) |node| {
        try bindNode(root, "/dev/" ++ node);
    }

    var p2: [256]u8 = undefined;
    const pts = try joinZ(&p2, root, "/dev/pts");
    try linux.mkdir(pts, 0o755);
    const pts_opts = "newinstance,ptmxmode=0666,mode=0620";
    try linux.mountFs("devpts", pts, "devpts", dev_flags, @intFromPtr(pts_opts.ptr));
    try linux.symlink("pts/ptmx", try joinZ(&p2, root, "/dev/ptmx"));

    const shm = try joinZ(&p2, root, "/dev/shm");
    try linux.mkdir(shm, 0o755);
    const shm_opts = "mode=1777";
    try linux.mountFs("tmpfs", shm, "tmpfs", linux.MS.NOSUID | linux.MS.NODEV, @intFromPtr(shm_opts.ptr));
}

/// Binds one host character node onto an empty file in the cell's `/dev` (a node cannot be
/// created in a user namespace, so the host node is bound in).
fn bindNode(root: [:0]const u8, comptime name: [:0]const u8) linux.Error!void {
    var path: [256]u8 = undefined;
    const target = try joinZ(&path, root, name);
    try linux.writeFile(target, "", 0o666);
    try linux.mountFs(name, target, null, linux.MS.BIND, 0);
}

/// A new `proc` for the cell's PID namespace, `nosuid`, `nodev`, `noexec` (FV-03).
fn mountProc(root: [:0]const u8) linux.Error!void {
    var path: [256]u8 = undefined;
    const proc = try joinZ(&path, root, "/proc");
    try linux.mkdir(proc, 0o555);
    try linux.mountFs("proc", proc, "proc", linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC, 0);
}

/// The generated `/etc` files (02-cells sec. 5): a fresh tmpfs over `/etc` holding the cell's
/// identity (`passwd`, `group` with the `agent` user, CL-04), name resolution (`hosts`,
/// `resolv.conf`) and host name, then a read-only remount so the cell cannot alter them. The
/// runtime view's own `/etc` binds (`ld.so.cache` and the rest) layer under this in later
/// increments; they are mounted before this remount when they arrive.
fn generateEtc(root: [:0]const u8, spec: abi.BuildSpec) linux.Error!void {
    var path: [256]u8 = undefined;
    const etc = try joinZ(&path, root, "/etc");
    try linux.mkdir(etc, 0o755);
    try linux.mountFs("tmpfs", etc, "tmpfs", linux.MS.NOSUID | linux.MS.NODEV, 0);

    const agent_home = "/home" ++ "/agent";
    var buf: [512]u8 = undefined;
    try writeEtc(root, "/etc/hostname", try zfmt(&buf, "{s}\n", .{spec.hostname}));
    try writeEtc(root, "/etc/hosts", try zfmt(
        &buf,
        "127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\t{s}\n",
        .{spec.hostname},
    ));
    try writeEtc(root, "/etc/passwd", try zfmt(
        &buf,
        "root:x:0:0:root:/root:/usr/bin/false\nagent:x:{d}:{d}:agent:{s}:/bin/sh\n",
        .{ abi.cell_uid, abi.cell_gid, agent_home },
    ));
    try writeEtc(root, "/etc/group", try zfmt(&buf, "root:x:0:\nagent:x:{d}:\n", .{abi.cell_gid}));
    // The resolver answers on 127.0.0.53 for a cell with a net capability (NR-01), for both
    // families (NY-11, NR-06); a cell without one has no resolver at all (06-network).
    try writeEtc(root, "/etc/resolv.conf", if (spec.net)
        "nameserver 127.0.0.53\n"
    else
        "# no resolver without a net capability (06-network)\n");

    // The runtime view's own `/etc`, layered under the generated identity files before the
    // read-only remount (02-cells sec. 5): the linker cache, the CA certificates and the time
    // zone, bound read-only from the host. Each is optional: a host without one is skipped.
    runtimeEtc(root);

    try linux.mountFs("none", etc, null, linux.MS.REMOUNT | linux.MS.RDONLY | linux.MS.NOSUID | linux.MS.NODEV, 0);
}

/// Binds the host's runtime `/etc` entries into the cell's `/etc` (02-cells sec. 5): the linker
/// cache and time zone as read-only file binds (a symlink source, like Debian's `localtime`, is
/// resolved by the bind to its target file), the certificate directory as a read-only dir bind.
/// Read is granted on the whole view (LL-01), so no extra Landlock rule is needed.
fn runtimeEtc(root: [:0]const u8) void {
    bindRuntimeFile(root, "/etc/ld.so.cache");
    bindRuntimeFile(root, "/etc/localtime");
    bindRuntimeDir(root, "/etc/ssl/certs");
}

/// Binds one host file read-only onto an empty file in the cell's `/etc`; a missing source or a
/// bind that fails leaves the empty file, which libc tolerates (an absent cache or zone is UTC).
fn bindRuntimeFile(root: [:0]const u8, name: []const u8) void {
    var path: [256]u8 = undefined;
    const target = joinZ(&path, root, name) catch return;
    linux.writeFile(target, "", 0o644) catch return;
    var src: [256]u8 = undefined;
    const src_z = zfmt(&src, "{s}", .{name}) catch return;
    linux.mountFs(src_z.ptr, target, null, linux.MS.BIND, 0) catch return;
    const ro = linux.MS.REMOUNT | linux.MS.BIND | linux.MS.RDONLY | linux.MS.NOSUID | linux.MS.NODEV;
    linux.mountFs("none", target, null, ro, 0) catch {};
}

/// Binds one host directory read-only under the cell's `/etc`, creating the target first; a
/// missing source or a bind that fails leaves the empty directory (the cell runs without it).
fn bindRuntimeDir(root: [:0]const u8, name: []const u8) void {
    var path: [256]u8 = undefined;
    const target = joinZ(&path, root, name) catch return;
    bindReadOnly(name, target) catch {};
}

/// Writes one generated file under the cell's `/etc`, read-write for now (the directory is
/// remounted read-only once every file is written).
fn writeEtc(root: [:0]const u8, name: []const u8, content: []const u8) linux.Error!void {
    var path: [256]u8 = undefined;
    try linux.writeFile(try joinZ(&path, root, name), content, 0o644);
}

/// The usr-merge links of the runtime view (02-cells sec. 5), so a binary's interpreter and
/// libraries resolve under `/usr`.
fn usrMerge(root: [:0]const u8) linux.Error!void {
    var path: [256]u8 = undefined;
    inline for (.{ "/bin", "/sbin", "/lib", "/lib64" }, .{ "usr/bin", "usr/sbin", "usr/lib", "usr/lib64" }) |link, tgt| {
        try linux.symlink(tgt, try joinZ(&path, root, link));
    }
}

/// Step 9: the Landlock ruleset from the view (02-cells sec. 6). Read on the whole view,
/// write on the write path and scratch trees (LL-03), and `EXECUTE` on the trees of path
/// capabilities with the `exec` right, on the files of `exec` capabilities, on the command's binary
/// and on the ELF interpreter (LL-04, EX-10, EX-05). A right no rule grants is denied everywhere.
pub fn applyLandlock(spec: abi.BuildSpec) linux.Error!void {
    var rs = try linux.Landlock.init();
    defer rs.deinit();
    try rs.allowPath("/", linux.landlock_fs.read);
    // The `/dev` nodes and the pts are read-write with terminal ioctls; `/dev/shm` is a
    // scratch tmpfs, so it gets the full write set (02-cells sec. 5).
    try rs.allowPath("/dev", linux.landlock_fs.dev);
    try rs.allowPath("/dev/shm", linux.landlock_fs.write);
    var buf: [4097]u8 = undefined; // an `exec` file's path, up to the profile's 4,000 bytes
    for (spec.mounts) |m| {
        const target = try zfmt(&buf, "{s}", .{m.target});
        if (m.kind == .path_rw or m.kind == .scratch) try rs.allowPath(target.ptr, linux.landlock_fs.write);
        if (m.exec) try rs.allowPath(target.ptr, linux.landlock_fs.exec);
        if (m.kind == .exec_file) try rs.allowFile(target.ptr, linux.landlock_fs.exec);
    }
    if (spec.command) |cmd| {
        // A server cell's command is its executable's descriptor, granted by descriptor (SV-03).
        if (spec.server == null) try rs.allowPath(cmd.exec_path.ptr, linux.landlock_fs.exec);
        try rs.allowPath(cmd.interpreter.ptr, linux.landlock_fs.exec);
    }
    if (spec.server != null) try @import("server_cell.zig").landlock(&rs);
    // A `net` capability's ports: connect and/or listen (06-network sec. 2). Without a rule all
    // TCP is denied (LL-06); the nftables rules and the relay confine which address (NF-02).
    for (spec.net_ports) |p| {
        var access: u64 = 0;
        if (p.connect) access |= linux.landlock_net.CONNECT_TCP;
        if (p.listen) access |= linux.landlock_net.BIND_TCP;
        if (access != 0) try rs.allowNetPort(p.port, access);
    }
    try rs.restrictSelf();
}

/// Formats into `buf` with a terminating zero and returns the sentinel slice, for the paths
/// the system-call wrappers take.
pub fn zfmt(buf: []u8, comptime fmt: []const u8, args: anytype) linux.Error![:0]const u8 {
    const s = std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args) catch return error.Inval;
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

fn joinZ(buf: []u8, root: [:0]const u8, sub: []const u8) linux.Error![*:0]const u8 {
    return (try zfmt(buf, "{s}{s}", .{ root, sub })).ptr;
}

// --- Tests ------------------------------------------------------------------------------
// The view is built by privileged mounts, so its construction is exercised in held mode (a
// real cell). Here only the pure path helpers are checked.

const testing = std.testing;

test "the cell directory is under the state directory" {
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings("/var/lib/zcore/cells/7", try cellDir(&buf, "/var/lib/zcore", 7));
}

test "zfmt terminates and bounds the path" {
    var buf: [16]u8 = undefined;
    const s = try zfmt(&buf, "/a/{d}", .{42});
    try testing.expectEqualStrings("/a/42", s);
    try testing.expectEqual(@as(u8, 0), buf[s.len]);
    try testing.expectError(error.Inval, zfmt(&buf, "/{s}", .{"0123456789abcdef"}));
}

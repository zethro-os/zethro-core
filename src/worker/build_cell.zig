//! The worker's construction of a cell, steps 2 to 8 of 02-cells sec. 3 (CB-05). Each step
//! is a function that calls only `linux` wrappers, so a test can build a cell and run a body
//! inside it. The daemon, the build-specification pipe and steps 9 to 11 (Landlock, seccomp,
//! exec) are later increments; C02.3 builds the namespaces, identifiers and file view and
//! runs a body as the cell, which the held-mode escape tests use.
//!
//! The flow is the two-sided clone of step 2: the worker clones into the cell's namespaces
//! and cgroup; the parent writes the identifier maps (step 3) while the child waits, then
//! the child builds the view and drops all privilege (steps 4 to 8) and runs the body.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const linux = @import("linux");
const view = @import("view.zig");
const reqtree = @import("reqtree.zig");
const Trees = reqtree.Trees;
const server_cell = @import("server_cell.zig");
const relaygate = @import("relaygate.zig");
const layer = @import("layer.zig");

/// The cell's body: what process 1 does once the cell is built. It returns the cell's exit
/// code. In C02.3 a test passes the held-mode escape checks; later this execs the command.
pub const Body = *const fn () u8;

pub const Error = linux.Error || abi.SpecError || error{ Clone, Pipe, ChildSignalled };

/// Exit codes the child uses to tell the parent a build step failed, distinct from a body's
/// own small codes.
const build_failed_code: u8 = 50;

/// Builds a cell from `spec` into `cgroup_fd` and runs `body` as process 1 of the cell.
/// Returns the cell's exit code. The caller holds `CAP_SYS_ADMIN`, `CAP_SETUID` and
/// `CAP_SETGID` (CB-02); every privilege is dropped before `body` runs. `ret` is the return
/// channel to the daemon: the gateway listener of step 6 and the seccomp listener of step 10
/// go back over it, and the cell closes it before step 11.
pub fn buildAndRun(spec: abi.BuildSpec, cgroup_fd: linux.fd_t, ret: linux.fd_t, body: Body) Error!u8 {
    try abi.validate(spec);
    // Step 1: every source path resolves without following a symbolic link (FV-04). Mounting
    // each source by the resulting descriptor is added with the requester-tree model (C02.4).
    try resolveSources(spec);
    // Step 1a: before the clone, so the child inherits the mounts of the requester's trees.
    const trees = try reqtree.open(spec);
    // Step 1 for a server cell: its two descriptors hash to the specification's values (SV-03).
    server_cell.check(spec);
    mountLayer(spec) catch |err| {
        trees.close();
        return err;
    };
    var sync: [2]i32 = undefined;
    if (l.errno(l.pipe2(&sync, .{})) != .SUCCESS) {
        trees.close();
        return error.Pipe;
    }

    const pid = cloneCell(cgroup_fd) catch |err| {
        _ = l.close(sync[0]);
        _ = l.close(sync[1]);
        trees.close();
        return err;
    };
    if (pid == 0) {
        _ = l.close(sync[1]);
        var byte: [1]u8 = undefined;
        const n = l.read(sync[0], &byte, 1); // wait until the parent has written the maps
        _ = l.close(sync[0]);
        // The handshake is explicit: proceed only on the parent's go-ahead byte, so a parent
        // that failed after the maps (closing the pipe without writing) never leaves the cell
        // running while the parent still holds host capabilities (CB-01).
        if (l.errno(n) != .SUCCESS or n != 1 or byte[0] != sync_go)
            l.exit(build_failed_code);
        childBuild(spec, ret, body, &trees); // never returns; exits the child
    }

    trees.close();
    _ = l.close(sync[0]);
    // The cell's process 1 holds the return channel; the parent's copy goes, so the channel's end
    // tells the daemon the cell has gone without handing a listener over.
    _ = l.close(ret);
    // Step 3: write the identifier maps, with CAP_SETUID and CAP_SETGID raised for them.
    parentSteps(pid, spec) catch |err| {
        _ = l.close(sync[1]);
        _ = waitExit(pid);
        return err;
    };
    // CB-01: with the maps written (step 3), the worker drops every capability in the host's
    // user namespace while the cell runs.
    linux.dropHostCaps() catch |err| {
        _ = l.close(sync[1]);
        _ = waitExit(pid);
        return err;
    };
    _ = l.write(sync[1], &[_]u8{sync_go}, 1);
    _ = l.close(sync[1]);
    return waitExit(pid);
}

/// The cell's writable layer, mounted by the parent before the clone, so that the child's mount
/// namespace has it (FV-09).
fn mountLayer(spec: abi.BuildSpec) linux.Error!void {
    var buf: [256]u8 = undefined;
    const dir = try view.cellDir(&buf, spec.state_dir, spec.identity.id);
    try layer.ensure(dir, spec.layer_bytes, spec.zcore_host_id);
}

/// The go-ahead byte the parent writes once the maps are in place and its own capabilities
/// are dropped (CB-01).
const sync_go: u8 = 'x';

/// Step 2: clone the cell's process into its namespaces and cgroup, with the privilege the
/// clone and the identifier maps need. Creating the cell's user namespace needs
/// CAP_SYS_ADMIN when the host restricts unprivileged user namespaces (the Debian default);
/// the worker raises it from its `cap_sys_admin+p` file capability and keeps it through the
/// maps (step 3), since opening a freshly cloned child's `/proc/<pid>` map files also needs
/// ptrace access to it. It drops every host capability before the cell runs (CB-01), and as
/// host root the raise is a no-op (CB-02: `cap_setuid,cap_setgid,cap_sys_admin+p` suffice).
/// Executing the file-capability binary cleared the dumpable flag, which the worker restores
/// so the child's `/proc` map files are owned by the `zcore` user and writable by the parent.
fn cloneCell(cgroup_fd: linux.fd_t) linux.Error!linux.pid_t {
    try linux.raiseEffective(linux.cap_sys_admin);
    try linux.setDumpable();
    return linux.clone3Cell(cgroup_fd);
}

/// Step 1: open each mount source with `RESOLVE_NO_SYMLINKS`, failing the build if any
/// component is a symbolic link (FV-04). The descriptor is closed. A requester's tree is opened
/// as the requester in step 1a; `zcore` may not be able to walk to it.
fn resolveSources(spec: abi.BuildSpec) linux.Error!void {
    var buf: [128]u8 = undefined;
    for (spec.mounts) |m| {
        if (m.source.len == 0) continue;
        if (spec.requester != null and (m.kind == .path_ro or m.kind == .path_rw)) continue;
        const src = try view.zfmt(&buf, "{s}", .{m.source});
        const fd = try linux.openNoSymlinks(src.ptr);
        _ = l.close(fd);
    }
}

/// Whether the worker holds no capability in the host's user namespace (CB-01), for the
/// test to assert after a build.
pub fn hostCapsEmpty() bool {
    return linux.capsEmpty();
}

/// The parent's privileged step 3, bracketed by raising and clearing the capability it needs
/// (CB-01).
fn parentSteps(pid: linux.pid_t, spec: abi.BuildSpec) linux.Error!void {
    try linux.raiseEffective(linux.cap_setuid | linux.cap_setgid);
    defer linux.clearEffective() catch {};
    try parentMaps(pid, spec);
}

/// Step 3: the parent denies `setgroups`, then maps cell 0 to the host `zcore` identifier
/// and cell 1000 to the cell's host identifier, in one write each (CB-07, PA-09).
fn parentMaps(pid: linux.pid_t, spec: abi.BuildSpec) linux.Error!void {
    var path: [64]u8 = undefined;
    try linux.writeProc(try procPath(&path, pid, "setgroups"), "deny");
    const cell_host = abi.cellHostId(spec.subid_base, spec.identity.id);
    var maps: [96]u8 = undefined;
    const uid_map = std.fmt.bufPrint(&maps, "0 {d} 1\n{d} {d} 1\n", .{ spec.zcore_host_id, abi.cell_uid, cell_host }) catch return error.Inval;
    try linux.writeProc(try procPath(&path, pid, "uid_map"), uid_map);
    const gid_map = std.fmt.bufPrint(&maps, "0 {d} 1\n{d} {d} 1\n", .{ spec.zcore_host_id, abi.cell_gid, cell_host }) catch return error.Inval;
    try linux.writeProc(try procPath(&path, pid, "gid_map"), gid_map);
}

fn procPath(buf: []u8, pid: linux.pid_t, name: []const u8) linux.Error![*:0]const u8 {
    return (try view.zfmt(buf, "/proc/{d}/{s}", .{ pid, name })).ptr;
}

/// Steps 4 to 8 in the child, then the body. Any failure exits with `build_failed_code`.
fn childBuild(spec: abi.BuildSpec, ret: linux.fd_t, body: Body, trees: *const Trees) noreturn {
    const code = childBuildInner(spec, ret, body, trees) catch |err| {
        std.debug.print("childBuild failed at step {d}: {s} (errno {s})\n", .{ build_step, @errorName(err), @tagName(linux.last_errno) });
        l.exit(build_failed_code);
    };
    l.exit(code);
}

/// The last construction step the child entered, for a diagnostic on failure.
var build_step: u8 = 0;

const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);

/// Binds the gateway's loopback listener (`127.0.0.1:<gateway_port>`) in the cell's netns and sends
/// it to the daemon over the return channel `ret` (08-models GW-01). On any failure the daemon gets
/// no listener, so the cell has no gateway and fails closed.
fn sendGatewayListener(ret: l.fd_t) void {
    const s = l.socket(l.AF.INET, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(s) != .SUCCESS) return;
    const fd: l.fd_t = @intCast(s);
    defer _ = l.close(fd);
    var addr = l.sockaddr.in{ .family = l.AF.INET, .port = std.mem.nativeToBig(u16, abi.gateway_port), .addr = std.mem.nativeToBig(u32, 0x7f000001), .zero = @splat(0) };
    if (l.errno(l.bind(fd, @ptrCast(&addr), @sizeOf(l.sockaddr.in))) != .SUCCESS) return;
    if (l.errno(l.listen(fd, 16)) != .SUCCESS) return;
    var cbuf: [cmsg_hdr + @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    const ch: *l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    ch.* = .{ .len = cmsg_hdr + @sizeOf(l.fd_t), .level = l.SOL.SOCKET, .type = 0x01 }; // SCM_RIGHTS
    const data: [*]u8 = @as([*]u8, @ptrCast(&cbuf)) + cmsg_hdr;
    var v: l.fd_t = fd;
    @memcpy(data[0..@sizeOf(l.fd_t)], std.mem.asBytes(&v));
    var byte: [1]u8 = .{0};
    var iov = [_]std.posix.iovec_const{.{ .base = &byte, .len = 1 }};
    var msg = l.msghdr_const{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    _ = l.sendmsg(ret, &msg, 0);
}

fn childBuildInner(spec: abi.BuildSpec, ret: linux.fd_t, body: Body, trees: *const Trees) linux.Error!u8 {
    build_step = 3; // deny further user namespaces while ns-root, before the pivot and drop (PA-05)
    try linux.writeProc("/proc/sys/user/max_user_namespaces", "0");

    // Step 4: a private mount namespace, the view on a fresh tmpfs root (FV-02, TB-04).
    build_step = 4;
    try linux.makeAllPrivate();
    var root_buf: [256]u8 = undefined;
    const root = try view.build(spec, &root_buf, trees);

    build_step = 5; // Step 5: the cell's host name
    try linux.setHostname(spec.hostname);

    // Pivot into the new root and detach the old one.
    build_step = 6;
    try linux.chdir(root);
    try linux.pivotRoot(".", ".");
    try linux.unmount(".", linux.MNT_DETACH);
    try linux.chdir("/");

    // Step 6: loopback up in the cell's netns (ns-root has CAP_NET_ADMIN); a route out needs a net cap.
    try linux.loopbackUp();

    // Step 6: a `model` cell binds the gateway's loopback listener now, while ns-root in its own netns
    // (no race, no setns), and hands it to the daemon (08-models GW-01).
    if (spec.gateway) sendGatewayListener(ret);

    // Step 7: keep the standard three, the return channel and a server cell's two files (SV-03).
    build_step = 7;
    const ret_slot = try closeAllBut(spec, ret);

    // Step 6 (continued): a `net` cell's `zc0` and firewall, after `closeFrom` so `nft` inherits only
    // standard I/O (NF-04, NF-05); then, still ns-root, it waits until its relay listens (NY-12).
    if (spec.nft_rules) |rules| try applyFirewall(rules);
    if (spec.net) relaygate.awaitGo(ret_slot) catch return error.Other;

    // Step 8: clear every privilege and become the cell user. The bounding and ambient sets are
    // cleared while ns-root (bounding needs CAP_SETPCAP); the switch then empties effective/permitted.
    build_step = 8;
    try linux.dropBoundingSet();
    try linux.dropAmbient();
    try linux.clearInheritable();
    try linux.switchTo(abi.cell_uid, abi.cell_gid);
    try linux.setNoNewPrivs();
    if (spec.server != null) _ = l.syscall1(.umask, 0); // the gateway's uid connects (SV-04)

    // Step 9: the Landlock ruleset (02-cells sec. 6): read on the view, write on scratch and
    // write-path trees, EXECUTE only on the command binary, interpreter and exec trees (LL-04).
    build_step = 9;
    try view.applyLandlock(spec);

    // Step 10: the seccomp filter (02-cells sec. 7), the last boundary, applied after the
    // construction calls it denies; `no_new_privs` (step 8) lets the cell user load it.
    build_step = 10;
    try @import("filter.zig").install(ret_slot); // closes the channel: the cell keeps none

    // Step 11: exec the cell's command, or run the test body when there is none.
    if (spec.command) |cmd| return runCommand(cmd);
    return body();
}

/// Step 11 and the process-1 duties (CB-03): fork the cell's command, then reap every
/// orphan and exit with the command's status. Signal forwarding is added with `zc`'s
/// terminal handling (a later increment).
fn runCommand(cmd: abi.Command) u8 {
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return build_failed_code;
    if (@as(linux.pid_t, @intCast(pid)) == 0) {
        // Changing user at step 8 cleared `dumpable`, and this memory is the worker's, of the
        // host's user namespace: only a dumpable one lets the daemon's probe read the first exec.
        linux.setDumpable() catch l.exit(127);
        // The vector is bounded by the protocol (abi.run_max_argv); never silently truncate it.
        if (cmd.argv.len > abi.run_max_argv) l.exit(127);
        var argv: [abi.run_max_argv:null]?[*:0]const u8 = @splat(null);
        for (cmd.argv, 0..) |a, i| argv[i] = a.ptr;
        const envp = [_:null]?[*:0]const u8{};
        _ = l.execve(cmd.exec_path.ptr, &argv, &envp);
        l.exit(127); // exec refused
    }
    const command_pid: linux.pid_t = @intCast(pid);
    linux.closeFrom(3); // process 1 keeps no descriptor of a server cell's (CB-03)
    var code: u8 = 0;
    while (true) {
        var status: i32 = 0;
        const rc = l.waitpid(-1, &status, 0);
        switch (l.errno(rc)) {
            .SUCCESS => {},
            .CHILD => break, // no child left
            .INTR => continue,
            else => break,
        }
        if (@as(linux.pid_t, @intCast(rc)) == command_pid) {
            const s: u32 = @bitCast(status);
            code = if (l.W.IFEXITED(s)) l.W.EXITSTATUS(s) else 128 +% @as(u8, @intCast(@backingInt(l.W.TERMSIG(s))));
        }
    }
    return code;
}

/// Step 7: closes every descriptor but the standard three, a server cell's two files and the
/// return channel, which it moves to the slot above them (3, or `server_cell.return_fd`), close-
/// on-exec, and returns. The channel is first copied above every slot, since a server cell's
/// model file lands on 3, where the worker received the channel.
fn closeAllBut(spec: abi.BuildSpec, ret: l.fd_t) linux.Error!l.fd_t {
    const hi = l.fcntl(ret, l.F.DUPFD_CLOEXEC, @as(usize, 16));
    if (l.errno(hi) != .SUCCESS) return error.Other;
    const slot: l.fd_t = if (spec.server != null) server_cell.return_fd else 3;
    if (spec.server != null) server_cell.placeFds();
    if (l.errno(l.dup2(@intCast(hi), slot)) != .SUCCESS) return error.Other;
    _ = l.fcntl(slot, l.F.SETFD, @as(usize, l.FD_CLOEXEC));
    linux.closeFrom(slot + 1);
    return slot;
}

fn waitExit(pid: linux.pid_t) u8 {
    var status: i32 = 0;
    while (true) {
        const rc = l.waitpid(pid, &status, 0);
        if (l.errno(rc) == .INTR) continue;
        break;
    }
    const s: u32 = @bitCast(status);
    if (l.W.IFEXITED(s)) return l.W.EXITSTATUS(s);
    return build_failed_code;
}

const nft_path = "/usr/sbin/nft";
const rules_file = "/run/zcore/firewall.nft";

/// Brings up `zc0` and applies the cell's firewall (06-network NF-04, NF-05): the rules are
/// written to a worker-owned file (never a cell path, SC-05) and applied by running
/// `/usr/sbin/nft -f` as a subprocess (no `libnftables` link, D-12; no shell, LG-03). Run while
/// user-namespace root (CAP_NET_ADMIN) and before privilege is dropped.
fn applyFirewall(rules: []const u8) linux.Error!void {
    try linux.setupZc0();
    linux.mkdir("/run", 0o755) catch {}; // present from the cell socket bind; ensure it anyway
    linux.mkdir("/run/zcore", 0o755) catch {};
    try linux.writeFile(rules_file, rules, 0o600);
    const argv = [_:null]?[*:0]const u8{ nft_path, "-f", rules_file };
    const envp = [_:null]?[*:0]const u8{};
    const pid = l.fork();
    if (l.errno(pid) != .SUCCESS) return error.Other;
    if (@as(linux.pid_t, @intCast(pid)) == 0) {
        _ = l.execve(nft_path, &argv, &envp);
        l.exit(127);
    }
    if (waitExit(@intCast(pid)) != 0) return error.Other; // nft refused the ruleset
}

test {
    _ = view;
}

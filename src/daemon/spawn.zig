//! Starting a worker for a cell (ZC-03): the daemon authors the build specification from the
//! cell's view plan (02-cells sec. 3), forks the worker, writes the specification to its input
//! pipe, and hands back the output pipe and the worker's pid. The daemon holds no Linux
//! capability (OV-02); the worker is the privileged builder it authors (OV-01).

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const control = @import("control.zig");
const profile_caps = @import("profile_caps.zig");
const l = std.os.linux;

/// The ELF interpreter of the runtime view (EX-05); the worker grants Landlock EXECUTE on it
/// and on the command binary (LL-04). Fixed while the view is the host's `/usr`.
pub const interpreter = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";

/// What the worker needs that is not in the cell's plan: where its binary is, and the host's
/// subordinate-id mapping (CB-06, CB-07). Built from the daemon's configuration.
pub const Params = struct {
    worker_path: [:0]const u8,
    zcore_host_id: u32,
    subid_base: u32,
    state_dir: []const u8 = "/var/lib/zcore",
    /// From `SO_PEERCRED` (02-cells step 1a); a server cell has none.
    requester: ?abi.Requester = null,

    /// The parameters of a run for the peer `who` (`cfg` is the daemon's configuration).
    pub fn of(cfg: anytype, who: linux.ucred) Params {
        return .{
            .worker_path = cfg.worker_path,
            .zcore_host_id = cfg.zcore_host_id,
            .subid_base = cfg.subid_base,
            .state_dir = cfg.state_dir,
            .requester = .{ .uid = who.uid, .gid = who.gid },
        };
    }
};

/// A started worker: its process id. The output pipe is the daemon's (`out_write`), so it is not
/// returned here; the daemon holds its read end and hands it to the client once.
pub const Spawn = struct {
    pid: l.pid_t,
    /// The gateway's loopback listener the cell bound at step 6 and sent back (08-models GW-01),
    /// or -1 when the cell has no `model` capability. The daemon gives it to `zmodel`.
    gateway_listen: l.fd_t = -1,
    /// The daemon's end of the worker's return channel, on which the cell hands back its seccomp
    /// listener at step 10 (02-cells SF-02). The caller owns it (`denials.Listener`).
    deny_return: l.fd_t = -1,
};

const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);

/// Starts the worker with `out_write` as the cell's standard output and error (the daemon owns the
/// pipe, so the same stream survives a rollback that builds the cell again, 05-snapshots sec. 5);
/// the build specification goes to a second pipe that is its standard input (02-cells sec. 3). The
/// arguments carry the cell identity and the cgroup leaf.
pub fn start(arena: std.mem.Allocator, params: Params, cell: *linux.cgroup.Cell, id: u64, cmd_argv: []const []const u8, cell_sock: [:0]const u8, plan: profile_caps.Plan, out_write: l.fd_t, from_snapshot: bool) !Spawn {
    var spec = try buildSpec(arena, params, id, cmd_argv, cell_sock, plan, from_snapshot);
    spec.layer_bytes = abi.layerBytes(plan.write_mib, cell.memory_max); // FV-09
    return startSpec(arena, params, cell, spec, out_write, &.{});
}

/// Starts a worker for `spec` (the work of `start`), with `extra` placed at descriptors 4 and up:
/// a server cell's executable and model file (02-cells SV-03).
pub fn startSpec(arena: std.mem.Allocator, params: Params, cell: *linux.cgroup.Cell, spec: abi.BuildSpec, out_write: l.fd_t, extra: []const l.fd_t) !Spawn {
    const id = spec.identity.id;
    // No cell without the wait-killable receive of its listener (02-cells SF-05): refused here,
    // with the reason, rather than by the worker at step 10.
    if (!linux.listener.waitKillSupported()) {
        std.debug.print("zcored: cell {d} not started: {s}\n", .{ id, linux.listener.waitkill_refusal });
        return error.NoWaitKill;
    }
    const spec_bytes = try serializeSpec(arena, spec);
    if (extra.len > 2) return error.Spawn;

    // zcore-worker <id> <cgroup_path>
    const argv = [_:null]?[*:0]const u8{
        params.worker_path.ptr,
        (try std.fmt.allocPrintSentinel(arena, "{d}", .{id}, 0)).ptr,
        cell.proc.ptr,
    };
    const envp = [_:null]?[*:0]const u8{};

    var specfd: [2]l.fd_t = undefined;
    if (l.errno(l.pipe2(&specfd, .{ .CLOEXEC = true })) != .SUCCESS) return error.Spawn;
    errdefer closePair(specfd);
    // The return channel: the cell hands back the gateway listener it binds at step 6 (GW-01) and
    // its seccomp listener at step 10 (SF-02). The worker inherits one end at descriptor 3.
    var nsp: [2]l.fd_t = undefined;
    if (l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0, &nsp)) != .SUCCESS) return error.Spawn;

    const fr = l.fork();
    if (l.errno(fr) != .SUCCESS) {
        closePair(nsp);
        return error.Spawn;
    }
    if (@as(l.pid_t, @intCast(fr)) == 0) {
        // The child becomes the worker: the spec pipe as input (0), output and error to the daemon's
        // output pipe (1, 2), the return channel (3), a server cell's two files (4, 5), and
        // no other inherited descriptor.
        var srcs: [6]l.fd_t = .{ specfd[0], out_write, out_write, nsp[1], -1, -1 };
        for (extra, 0..) |fd, i| srcs[4 + i] = fd;
        placeFds(srcs[0 .. 4 + extra.len]);
        _ = l.execve(params.worker_path.ptr, &argv, &envp);
        l.exit(127);
    }
    _ = l.close(specfd[0]); // the read end lives only in the cell now
    _ = l.close(nsp[1]);
    // The specification is bounded and the worker drains it as its first act, so this write
    // cannot deadlock; the close gives the worker end of input.
    control.writeAll(specfd[1], spec_bytes) catch {};
    _ = l.close(specfd[1]);
    const gw_listen: l.fd_t = if (spec.gateway) recvGatewayListen(nsp[0]) else -1;
    @import("trace.zig").emit(.worker_started, @intCast(fr), 0);
    return .{ .pid = @intCast(fr), .gateway_listen = gw_listen, .deny_return = nsp[0] };
}

/// Receives the gateway listener the cell sends at step 6 over `sock` (GW-01), waiting briefly. -1
/// if it does not arrive (the cell failed before step 6, or sent nothing); then the cell has no
/// gateway and fails closed. A message that is not the gateway's (the seccomp listener of step 10,
/// tagged, when the cell sent no gateway listener) is left on the channel for its reader.
fn recvGatewayListen(sock: l.fd_t) l.fd_t {
    var pfd = [_]l.pollfd{.{ .fd = sock, .events = l.POLL.IN, .revents = 0 }};
    if (l.errno(l.poll(&pfd, 1, 3000)) != .SUCCESS or pfd[0].revents & l.POLL.IN == 0) return -1;
    var tag: [1]u8 = undefined;
    const peek = l.recvfrom(sock, &tag, 1, l.MSG.PEEK, null, null);
    if (l.errno(peek) != .SUCCESS or peek != 1 or tag[0] != 0) return -1;
    var byte: [1]u8 = undefined;
    var iov = [_]std.posix.iovec{.{ .base = &byte, .len = 1 }};
    var cbuf: [cmsg_hdr + @sizeOf(l.fd_t)]u8 align(@alignOf(l.cmsghdr)) = undefined;
    var msg = l.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    const rc = l.recvmsg(sock, &msg, l.MSG.CMSG_CLOEXEC);
    if (l.errno(rc) != .SUCCESS or rc != 1 or msg.controllen < cmsg_hdr + @sizeOf(l.fd_t)) return -1;
    const ch: *const l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    if (ch.level != l.SOL.SOCKET or ch.type != 0x01 or ch.len < cmsg_hdr + @sizeOf(l.fd_t)) return -1;
    const data: [*]const u8 = @as([*]const u8, @ptrCast(&cbuf)) + cmsg_hdr;
    var fd: l.fd_t = undefined;
    @memcpy(std.mem.asBytes(&fd), data[0..@sizeOf(l.fd_t)]);
    return fd;
}

/// Places `srcs[i]` at descriptor `i`, clobber-free: each is first copied above every target, then
/// moved down; every other descriptor is closed. A copy made by `dup2` is not close-on-exec. A
/// failure ends the child, so the worker never runs with the daemon's descriptor in a slot.
fn placeFds(srcs: []const l.fd_t) void {
    var tmp: [6]l.fd_t = undefined;
    for (srcs, 0..) |fd, i| {
        const r = l.fcntl(fd, l.F.DUPFD_CLOEXEC, @as(usize, 16));
        if (l.errno(r) != .SUCCESS) l.exit(127); // never exec with a descriptor of the daemon's in place
        tmp[i] = @intCast(r);
    }
    for (srcs, 0..) |_, i| if (l.errno(l.dup2(tmp[i], @intCast(i))) != .SUCCESS) l.exit(127);
    linux.closeFrom(@intCast(srcs.len));
}

fn closePair(fds: [2]l.fd_t) void {
    _ = l.close(fds[0]);
    _ = l.close(fds[1]);
}

/// Builds the cell's build specification (02-cells sec. 3): the view is the profile's rendered
/// mounts (`plan`); the command is the run's argv. Loopback-only network until C06.
fn buildSpec(arena: std.mem.Allocator, params: Params, id: u64, cmd_argv: []const []const u8, cell_sock: [:0]const u8, plan: profile_caps.Plan, from_snapshot: bool) !abi.BuildSpec {
    const hostname = try std.fmt.allocPrint(arena, "cell-{d}", .{id});
    const exec_path = try resolveExec(arena, cmd_argv[0]);
    const argv = try arena.alloc([:0]const u8, cmd_argv.len);
    for (cmd_argv, 0..) |a, i| argv[i] = try std.fmt.allocPrintSentinel(arena, "{s}", .{a}, 0);
    return .{
        .identity = .{ .host = 1, .id = id, .parent = 0, .profile = std.mem.zeroes([abi.profile_len]u8) },
        .zcore_host_id = params.zcore_host_id,
        .subid_base = params.subid_base,
        .mounts = plan.mounts,
        .hostname = hostname,
        .state_dir = params.state_dir,
        .net = plan.nft_rules != null,
        .gateway = plan.model_caps > 0,
        .agent_sandbox = plan.agent_sandbox,
        .layer_bytes = abi.layer_min, // set by `start` from the cell's memory limit
        .command = .{ .exec_path = exec_path, .interpreter = interpreter, .argv = argv },
        .cell_sock = cell_sock,
        .from_snapshot = from_snapshot,
        .nft_rules = plan.nft_rules,
        .net_ports = plan.net_ports,
        .requester = params.requester,
    };
}

fn serializeSpec(arena: std.mem.Allocator, spec: abi.BuildSpec) ![]u8 {
    const buf = try arena.alloc(u8, abi.encodedSpecLen(spec));
    return abi.encodeSpec(buf, spec) catch error.Spawn;
}

/// Runs the command to an absolute path: an argument with a slash is taken as given, a bare
/// name is looked up in the runtime view's `/usr/bin` (the only binaries the view carries).
fn resolveExec(arena: std.mem.Allocator, arg0: []const u8) ![:0]const u8 {
    if (std.mem.indexOfScalar(u8, arg0, '/') != null) return std.fmt.allocPrintSentinel(arena, "{s}", .{arg0}, 0);
    return std.fmt.allocPrintSentinel(arena, "/usr/bin/{s}", .{arg0}, 0);
}

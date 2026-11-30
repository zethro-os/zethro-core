//! zcore-worker: builds one cell from a build specification and stays as its process 1;
//! the only executable with file capabilities (01-overview sec. 2, OV-02, TB-01). The
//! construction steps are in `build_cell.zig` (CB-05).
//!
//! The daemon starts the worker with the build specification on its standard input and the
//! cell's identity as arguments (02-cells sec. 3, ZC-03). The worker reads the specification
//! whole, decodes it (`abi.decodeSpec`) and validates it as untrusted input (OV-03): a
//! garbled or oversized message is refused, never misread. The arguments are:
//!   zcore-worker <id> <cgroup_path>
//! `id` is the cell identity; it is cross-checked against the decoded specification. The full
//! profile that shapes the specification is the daemon's (the capability model, C03).
//!
//! The worker also runs the revocation kernel effect (03-capabilities sec. 8), a short-lived
//! second mode that builds no cell:
//!   zcore-worker revoke <pid> <target>
//! It enters cell process `<pid>`'s namespaces and detaches the mount at `<target>` (RV-02).
//! `zcore-worker execprobe <pid> <dirfd> <path> <argv> <flags>` reads what one exec names for its
//! ledger entry (04-ledger LX-05).
//! `zcore-worker blobput <blobs_root> <n>` stores a model call's content as blobs
//! (08-models ML-02).

const std = @import("std");
const abi = @import("abi");
const linux = @import("linux");
const build_cell = @import("build_cell.zig");
const layer = @import("layer.zig");
const caller = @import("caller.zig");
const server_cell = @import("server_cell.zig");

pub const buildAndRun = build_cell.buildAndRun;
pub const Body = build_cell.Body;
pub const Error = build_cell.Error;
pub const hostCapsEmpty = build_cell.hostCapsEmpty;

/// The largest build specification the worker reads from the pipe. The daemon bounds a run
/// request well below this, so a correct specification always fits; a larger read is refused.
const spec_max_bytes = 256 * 1024;

/// The probe's end with no reply: the cell can cause it, so it logs nothing (04-ledger LX-12).
const exec_refused: u8 = 1;

const WorkerError = error{ Usage, BadId, Cgroup, Spec, Revoke, Capture } || Error || caller.Error;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    run(arena, args) catch |err| {
        std.debug.print("zcore-worker: {s} (errno {s})\n", .{ @errorName(err), @tagName(linux.last_errno) });
        std.process.exit(70);
    };
}

fn run(arena: std.mem.Allocator, args: []const [:0]const u8) WorkerError!void {
    // Only the daemon's user, whatever the mode, with what the install allows it (OV-14).
    const inst = try caller.install();
    try caller.admit(inst, std.os.linux.getuid(), args);
    if (args.len >= 2 and std.mem.eql(u8, args[1], "revoke")) return revoke(args);
    if (args.len >= 2 and std.mem.eql(u8, args[1], "release")) return release(args);
    if (args.len >= 2 and std.mem.eql(u8, args[1], "capture"))
        return @import("capture_worker.zig").run(arena, args) catch return error.Capture;
    if (args.len >= 2 and std.mem.eql(u8, args[1], "restore"))
        return @import("restore_worker.zig").run(arena, args) catch return error.Capture;
    if (args.len >= 2 and std.mem.eql(u8, args[1], "relaysock"))
        return @import("relaysock.zig").run(args) catch return error.Revoke;
    if (args.len >= 2 and std.mem.eql(u8, args[1], "nftadd"))
        return @import("nftadd.zig").run(args) catch return error.Revoke;
    if (args.len >= 2 and std.mem.eql(u8, args[1], "execprobe"))
        return @import("execprobe.zig").run(args) catch std.process.exit(exec_refused);
    if (args.len >= 2 and std.mem.eql(u8, args[1], "blobput"))
        return @import("blobput.zig").run(arena, args) catch return error.Capture;
    if (args.len != 3) return error.Usage;
    const id = parseU64(args[1]) orelse return error.BadId;
    const cgroup_path = args[2];

    // Read and decode the specification the daemon wrote to standard input.
    const spec_bytes = readSpec(arena) catch return error.Spec;
    var mount_store: [abi.spec_max_mounts]abi.Mount = undefined;
    var argv_store: [abi.run_max_argv][:0]const u8 = undefined;
    var net_port_store: [abi.spec_max_net_ports]abi.NetPort = undefined;
    const spec = abi.decodeSpec(spec_bytes, &mount_store, &argv_store, &net_port_store) catch return error.Spec;
    // The worker never trusts the pipe (OV-03): the identity argument must match the spec, and
    // the host identities and the state directory the install's (OV-14).
    if (spec.identity.id != id) return error.Spec;
    try caller.checkSpec(inst, spec);
    try abi.validate(spec); // before a server cell's marker is written where it names (SV-01)

    const l = std.os.linux;
    const fd = l.open(cgroup_path.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(fd) != .SUCCESS) return error.Cgroup;

    // A server cell that ended by itself, or could not be built, tells the gateway so (MP-09, SV-03).
    // The daemon's return channel is descriptor 3 (`spawn.startSpec`).
    const code = buildAndRun(spec, @intCast(fd), 3, noBody) catch |err| {
        if (spec.server != null) if (server_cell.sockDir(spec)) |dir| server_cell.markEnded(dir);
        return err;
    };
    if (spec.server != null) if (server_cell.sockDir(spec)) |dir| server_cell.markEnded(dir);
    std.process.exit(code);
}

/// Revocation mode (03-capabilities sec. 8): enters cell process `<pid>`'s namespaces and
/// detaches the mount at `<target>` (RV-02), then exits. A separate short-lived invocation
/// because a mount-namespace `setns` cannot be undone, so the daemon never does it in-process.
fn revoke(args: []const [:0]const u8) WorkerError!void {
    if (args.len != 4) return error.Usage;
    const pid = parseU64(args[2]) orelse return error.BadId;
    linux.enterAndDetach(@intCast(pid), args[3].ptr) catch return error.Revoke;
}

/// Release mode (02-cells FV-09): unmounts the writable layer on a cell's directory, after the
/// cell's end capture.
fn release(args: []const [:0]const u8) WorkerError!void {
    if (args.len != 3 or !layer.isCellDir(args[2])) return error.Usage;
    layer.release(args[2]) catch return error.Cgroup;
}

/// Reads the whole specification from standard input (fd 0), to end of input. The daemon
/// sends it then closes the pipe; the message is bounded, so this read is bounded.
fn readSpec(arena: std.mem.Allocator) ![]u8 {
    const buf = try arena.alloc(u8, spec_max_bytes);
    const l = std.os.linux;
    var n: usize = 0;
    while (n < buf.len) {
        const got = l.read(0, buf[n..].ptr, buf.len - n);
        if (l.errno(got) != .SUCCESS) return error.Read;
        if (got == 0) break;
        n += got;
    }
    return buf[0..n];
}

fn noBody() u8 {
    return 71; // never called: the command is always set here
}

fn parseU64(s: []const u8) ?u64 {
    return std.fmt.parseInt(u64, s, 10) catch null;
}

test {
    @import("std").testing.refAllDecls(build_cell);
    _ = @import("blobs.zig");
    _ = @import("capture.zig");
    _ = @import("capture_test.zig");
    _ = layer;
    _ = @import("caller_test.zig");
    _ = @import("capture_worker.zig");
    _ = @import("restore.zig");
    _ = @import("restore_worker.zig");
    _ = @import("relaysock.zig");
    _ = @import("nftadd.zig");
    _ = @import("blobput.zig");
    _ = @import("execprobe.zig");
    _ = @import("filter.zig");
    _ = @import("relaygate.zig");
    _ = @import("server_cell.zig");
}

//! libzcore, the whole API of the Core (R-ARCH-06): the daemon socket for `zc` and the
//! per-cell socket for agents in cells (01-overview sec. 2). `zc` reaches the daemon only
//! through this library (OV-07); the wire form is `abi`'s (OV-09).

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;

// The C ABI (`zcore.h`) is part of this library; referencing it here includes its exported
// symbols in `libzcore` and its tests in the suite (R-ARCH-06).
comptime {
    _ = @import("c_api.zig");
    _ = @import("recover.zig");
    _ = @import("mdiff.zig");
    _ = @import("ledger_dump.zig");
    _ = @import("merge.zig");
    _ = @import("mergeclient.zig");
    _ = @import("mergeapply.zig");
    _ = @import("mergehost_test.zig");
    _ = @import("mergeapply_test.zig");
    _ = @import("mergerevert.zig");
    _ = @import("results_test.zig");
    _ = @import("source.zig");
    _ = @import("ledger_verify.zig");
    _ = @import("ledger_head_test.zig");
}

/// The text of the C ABI header `zcore.h`; the build writes it to `usr/include/zcore.h`
/// (there is no C source in the repository, STANDARD LG-02).
pub const header_text = @import("zcore_header.zig").text;

/// How a cell ended and which budget stopped it, re-exported so `zc` reads them without
/// reaching past this library (OV-07).
pub const RunResult = abi.RunResult;
pub const Budget = abi.Budget;
/// The daemon's default control socket (01-overview sec. 2).
pub const default_sock = abi.daemon_sock;

/// `zc ledger verify --ledger-dir` (04-ledger sec. 10): every stream of a copied ledger, offline.
pub const ledgerVerify = @import("ledger_verify.zig").verify;
/// `zc ledger head --ledger-dir` (CM-14).
pub const ledgerHead = @import("ledger_verify.zig").latest;
/// What each command prints (10-interfaces CM-04 to CM-06), and the daemon requests behind them.
pub const results = @import("results.zig");
pub const client = @import("client.zig");
pub const Source = @import("source.zig").Source;
pub const default_blobs_dir = @import("source.zig").default_blobs_dir;
/// The ledger's default directory (04-ledger sec. 3).
pub const default_ledger_dir = "/var/lib/zcore/ledger";
/// The daemon's key directory, whose `public` an offline verify expects (04-ledger LV-03).
pub const default_keys_dir = "/var/lib/zcore/keys";

/// `zc recover`, `zc replay` (R-LED-04, R-SNP-04) and `zc diff` (R-LED-07) over a `Source`.
pub const recover = @import("recover.zig");
pub const mdiff = @import("mdiff.zig");
/// `zc merge` (05-snapshots sec. 9): the requester-side change-set, approval and host-write flow.
pub const mergeRun = @import("mergeclient.zig").run;
pub const MergeOutcome = @import("mergeclient.zig").Outcome;
pub const mergeRevert = @import("mergerevert.zig").run;
pub const isHex = @import("abi").merge_record.isHex;
/// `zc ledger <cell>` print/filter/JSON-lines export (R-LED-07), in `ledger_dump.zig`.
pub const ledgerDump = @import("ledger_dump.zig").dump;
pub const LedgerFilter = @import("ledger_dump.zig").Filter;
pub const snapshot_hex_len = 2 * abi.entry_hash_len;

pub const RunError = error{
    Connect,
    Send,
    Receive,
    Protocol,
    /// The daemon refused the request; its code and detail are in the caller's `Refusal` (CM-04).
    Refused,
} || abi.RunError;

/// How a run or fork ended (SP-11): its cell, its result and its end entry's cause.
pub const Ran = struct { cell: u64, result: abi.RunResult, cause: ?[]const u8 };

/// Runs one command in a cell through the daemon (10-interfaces sec. 1): greets the daemon
/// (SP-04), sends the `run` request, receives the command's output pipe (SP-05) and copies it to
/// `out`, then reads the final `end` frame (SP-11). `argv[0]` is the binary; `wall_secs` bounds it
/// (BE-02); `profile` is the cell's `cell.zon`, empty for a no-rights cell. The answer lives in
/// `gpa`; a refusal before any cell is built is `error.Refused` with `refusal` set (CA-04).
pub fn run(gpa: std.mem.Allocator, sock: []const u8, wall_secs: u32, argv: []const []const u8, profile: []const u8, out: l.fd_t, refusal: *client.Refusal) RunError!Ran {
    return runRequest(gpa, sock, .{ .v = abi.wire.version, .id = @as(u64, 2), .op = "run", .wall_secs = wall_secs, .argv = argv, .profile = profile }, out, refusal);
}

/// `zc fork <cell> <snapshot> [--profile F]` (05-snapshots sec. 6): forks a sibling cell from a
/// snapshot and runs it like `run`. The forked cell's command and capabilities come from `profile`
/// (the daemon gates them against the source, FK-02); `snapshot` is the 64-hex identifier.
pub fn fork(gpa: std.mem.Allocator, sock: []const u8, wall_secs: u32, source: u64, snapshot: []const u8, profile: []const u8, out: l.fd_t, refusal: *client.Refusal) RunError!Ran {
    return runRequest(gpa, sock, .{ .v = abi.wire.version, .id = @as(u64, 2), .op = "fork", .wall_secs = wall_secs, .source = source, .snapshot = snapshot, .profile = profile }, out, refusal);
}

/// Connects, greets, sends a `run`/`fork` request `req`, streams the cell's output to `out` and
/// returns how it ended (SP-04 to SP-06, SP-11).
fn runRequest(gpa: std.mem.Allocator, sock: []const u8, req: anytype, out: l.fd_t, refusal: *client.Refusal) RunError!Ran {
    const fd = connect(sock) catch return error.Connect;
    defer _ = l.close(fd);
    try hello(gpa, fd);
    try sendFrame(fd, std.json.Stringify.valueAlloc(gpa, req, .{}) catch return error.Send);
    // The start response hands back the command's output pipe (SP-05), or an error with no cell.
    var out_fd: l.fd_t = -1;
    const start = try recvFrameFd(gpa, fd, &out_fd);
    const Resp = struct { id: u64 = 0, ok: ?struct { cell: u64 } = null, err: ?client.Refusal = null };
    const sp = std.json.parseFromSliceLeaky(Resp, gpa, start, .{ .allocate = .alloc_always }) catch return error.Protocol;
    const ok = sp.ok orelse {
        if (out_fd >= 0) _ = l.close(out_fd);
        refusal.* = sp.err orelse return error.Protocol;
        return error.Refused;
    };
    if (out_fd < 0) return error.Protocol;
    relayOutput(out_fd, out);
    _ = l.close(out_fd);
    const EndFrame = struct { id: u64 = 0, end: abi.EndResult };
    const ep = std.json.parseFromSliceLeaky(EndFrame, gpa, try recvFrame(gpa, fd), .{ .allocate = .alloc_always }) catch return error.Protocol;
    return .{ .cell = ok.cell, .result = try abi.resultFromEnd(ep.end), .cause = ep.end.cause };
}

/// Greets the daemon and checks the negotiated version (SP-04).
pub fn hello(gpa: std.mem.Allocator, fd: l.fd_t) RunError!void {
    const body = std.json.Stringify.valueAlloc(gpa, .{
        .v = abi.wire.version,
        .id = @as(u64, 1),
        .op = "hello",
        .version = abi.wire.version,
    }, .{}) catch return error.Send;
    defer gpa.free(body);
    try sendFrame(fd, body);
    const resp = try recvFrame(gpa, fd);
    defer gpa.free(resp);
    const Resp = struct {
        id: u64 = 0,
        ok: ?struct { version: u32 } = null,
        err: ?struct { code: []const u8, detail: []const u8 } = null,
    };
    const p = std.json.parseFromSlice(Resp, gpa, resp, .{}) catch return error.Protocol;
    defer p.deinit();
    const ok = p.value.ok orelse return error.Protocol;
    // SP-04: the daemon answers with its own version, which is this client's version or one
    // above it when the daemon is newer; any other answer is a protocol error.
    if (!abi.wire.accepts(abi.wire.version, ok.version)) return error.Protocol;
}

/// Copies the command's output from the pipe descriptor to `out` until the cell closes it.
fn relayOutput(fd: l.fd_t, out: l.fd_t) void {
    var buf: [4096]u8 = undefined;
    while (true) {
        const got = l.read(fd, &buf, buf.len);
        if (l.errno(got) != .SUCCESS or got == 0) return;
        writeAll(out, buf[0..got]) catch return;
    }
}

pub fn connect(path: []const u8) !l.fd_t {
    const sr = l.socket(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(sr) != .SUCCESS) return error.Connect;
    const fd: l.fd_t = @intCast(sr);
    errdefer _ = l.close(fd);

    var addr = l.sockaddr.un{ .path = undefined };
    if (path.len >= addr.path.len) return error.Connect;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;
    const addr_len: l.socklen_t = @intCast(@offsetOf(l.sockaddr.un, "path") + path.len + 1);
    if (l.errno(l.connect(fd, @ptrCast(&addr), addr_len)) != .SUCCESS) return error.Connect;
    return fd;
}

fn writeAll(fd: l.fd_t, bytes: []const u8) !void {
    var i: usize = 0;
    while (i < bytes.len) {
        const got = l.write(fd, bytes[i..].ptr, bytes.len - i);
        if (l.errno(got) != .SUCCESS) return error.Send;
        if (got == 0) return error.Send;
        i += got;
    }
}

fn readExact(fd: l.fd_t, buf: []u8) !void {
    var i: usize = 0;
    while (i < buf.len) {
        const got = l.read(fd, buf[i..].ptr, buf.len - i);
        if (l.errno(got) != .SUCCESS) return error.Receive;
        if (got == 0) return error.Receive; // the daemon closed before the frame completed
        i += got;
    }
}

// --- The JSON frame protocol on the client side (10-interfaces sec. 1, SP-01) -----------
//
// The library sends request frames to the daemon and reads response frames (SP-03). A run's
// start response hands back the command's output as a pipe descriptor over `SCM_RIGHTS`
// (SP-05), received here with `recvFrameFd`.

const fd_bytes = @sizeOf(l.fd_t);
const cmsg_hdr = std.mem.alignForward(usize, @sizeOf(l.cmsghdr), l.cmsg_align);
const cmsg_space = cmsg_hdr + std.mem.alignForward(usize, fd_bytes, l.cmsg_align);
const msg_cmsg_cloexec: u32 = 0x40000000; // MSG_CMSG_CLOEXEC: the received descriptor is CLOEXEC

/// Sends one frame: the 4-byte length prefix then the body (SP-01).
pub fn sendFrame(fd: l.fd_t, body: []const u8) !void {
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(body.len), .little);
    writeAll(fd, &len_buf) catch return error.Send;
    writeAll(fd, body) catch return error.Send;
}

/// Sends one frame whole in one `sendmsg`, with `pass_fd` attached over `SCM_RIGHTS` (SP-05).
pub fn sendFrameFd(fd: l.fd_t, body: []const u8, pass_fd: l.fd_t) !void {
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(body.len), .little);
    var iov = [_]std.posix.iovec_const{
        .{ .base = &len_buf, .len = 4 },
        .{ .base = body.ptr, .len = body.len },
    };
    var cbuf: [cmsg_space]u8 align(@alignOf(l.cmsghdr)) = @splat(0);
    const ch: *l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    ch.* = .{ .len = cmsg_hdr + fd_bytes, .level = l.SOL.SOCKET, .type = l.SCM.RIGHTS };
    @memcpy(cbuf[cmsg_hdr..][0..fd_bytes], std.mem.asBytes(&pass_fd));
    const msg = l.msghdr_const{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 2,
        .control = &cbuf,
        .controllen = cbuf.len,
        .flags = 0,
    };
    const rc = l.sendmsg(fd, &msg, 0);
    if (l.errno(rc) != .SUCCESS or rc != 4 + body.len)
        return error.Send; // a small frame goes whole
}

/// Reads one frame body into `gpa` (SP-01); the caller frees it.
pub fn recvFrame(gpa: std.mem.Allocator, fd: l.fd_t) ![]u8 {
    var len_buf: [4]u8 = undefined;
    try readExact(fd, &len_buf);
    const len = std.mem.readInt(u32, &len_buf, .little);
    if (len == 0 or len > abi.wire.max_frame) return error.Protocol;
    const body = gpa.alloc(u8, len) catch return error.Receive;
    errdefer gpa.free(body);
    try readExact(fd, body);
    return body;
}

/// Reads one frame and the descriptor it carries over `SCM_RIGHTS` (SP-05); `out_fd` is set to
/// the received descriptor or to -1 when the frame carries none. The descriptor arrives with
/// the first `recvmsg`, so the length prefix is read that way and the body with plain reads.
pub fn recvFrameFd(gpa: std.mem.Allocator, fd: l.fd_t, out_fd: *l.fd_t) ![]u8 {
    out_fd.* = -1;
    var len_buf: [4]u8 = undefined;
    var iov = [_]std.posix.iovec{.{ .base = &len_buf, .len = 4 }};
    var cbuf: [cmsg_space]u8 align(@alignOf(l.cmsghdr)) = undefined;
    var msg = l.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    const rc = l.recvmsg(fd, &msg, msg_cmsg_cloexec);
    if (l.errno(rc) != .SUCCESS or rc == 0) return error.Receive;
    if (msg.controllen >= cmsg_hdr + fd_bytes) {
        const ch: *const l.cmsghdr = @ptrCast(@alignCast(&cbuf));
        if (ch.level == l.SOL.SOCKET and ch.type == l.SCM.RIGHTS) {
            const data: [*]const u8 = @as([*]const u8, @ptrCast(&cbuf)) + cmsg_hdr;
            var got_fd: l.fd_t = undefined;
            @memcpy(std.mem.asBytes(&got_fd), data[0..fd_bytes]);
            out_fd.* = got_fd;
        }
    }
    // A descriptor already received is this function's to close if the rest of the frame fails,
    // so a malformed or truncated frame that still carried an fd does not leak it.
    errdefer if (out_fd.* >= 0) {
        _ = l.close(out_fd.*);
        out_fd.* = -1;
    };
    if (rc < 4) try readExact(fd, len_buf[rc..]); // a short first read: finish the prefix
    const len = std.mem.readInt(u32, &len_buf, .little);
    if (len == 0 or len > abi.wire.max_frame) return error.Protocol;
    const body = gpa.alloc(u8, len) catch return error.Receive;
    errdefer gpa.free(body);
    try readExact(fd, body);
    return body;
}

test "the client receives a frame and its SCM_RIGHTS descriptor" {
    const gpa = std.testing.allocator;
    var sp: [2]i32 = undefined;
    try std.testing.expect(l.errno(l.socketpair(l.AF.UNIX, l.SOCK.STREAM, 0, &sp)) == .SUCCESS);
    defer _ = l.close(sp[0]);
    defer _ = l.close(sp[1]);
    var pipe: [2]i32 = undefined;
    try std.testing.expect(l.errno(l.pipe2(&pipe, .{})) == .SUCCESS);
    defer _ = l.close(pipe[0]);
    defer _ = l.close(pipe[1]);
    // Send a frame with the pipe's write end attached, by hand (the daemon's job).
    const body = "{\"id\":2,\"ok\":{\"cell\":9}}";
    var frame: [64]u8 = undefined;
    std.mem.writeInt(u32, frame[0..4], body.len, .little);
    @memcpy(frame[4 .. 4 + body.len], body);
    var iov = [_]std.posix.iovec_const{.{ .base = &frame, .len = 4 + body.len }};
    var cbuf: [cmsg_space]u8 align(@alignOf(l.cmsghdr)) = undefined;
    const ch: *l.cmsghdr = @ptrCast(@alignCast(&cbuf));
    ch.* = .{ .len = cmsg_hdr + fd_bytes, .level = l.SOL.SOCKET, .type = l.SCM.RIGHTS };
    const cdata: [*]u8 = @as([*]u8, @ptrCast(&cbuf)) + cmsg_hdr;
    var wfd: l.fd_t = pipe[1];
    @memcpy(cdata[0..fd_bytes], std.mem.asBytes(&wfd));
    var smsg = l.msghdr_const{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    try std.testing.expect(l.errno(l.sendmsg(sp[0], &smsg, 0)) == .SUCCESS);
    // Receive with the function under test.
    var got_fd: l.fd_t = undefined;
    const rbody = try recvFrameFd(gpa, sp[1], &got_fd);
    defer gpa.free(rbody);
    try std.testing.expectEqualStrings(body, rbody);
    try std.testing.expect(got_fd >= 0);
    defer _ = l.close(got_fd);
    // The received descriptor refers to the same pipe: a write appears on the original read end.
    const n = l.write(got_fd, "ok", 2);
    try std.testing.expect(l.errno(n) == .SUCCESS and n == 2);
    var rb: [2]u8 = undefined;
    try std.testing.expect(l.errno(l.read(pipe[0], &rb, 2)) == .SUCCESS);
    try std.testing.expectEqualStrings("ok", &rb);
}

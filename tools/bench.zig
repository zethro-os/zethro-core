//! The cell-start benchmark (09-testing BM-01, BM-02; R-CELL-05, 01-overview sec. 7). A host
//! program (01-overview sec. 4, the `tools` module: `std` only) that measures the control path
//! from the `run` request to the cell's command running -- the cell start time, whose target is
//! under 150 ms on the reference box. It speaks the socket protocol directly (`std` only, no
//! `lib`): it is a measurement tool, not a product.
//!
//! One measurement: greet the daemon (outside the timed region), then time from sending the `run`
//! request to receiving the final `end` frame of a cell whose command is `/usr/bin/true` -- which
//! does nothing, so the end frame arrives once the cell is built and its command has run its first
//! (and last) instruction. That spans the daemon's request handling, the worker's cell build
//! (namespaces, mounts, pivot, seccomp, Landlock) and the `execve` (step 11): the cell start.
//!
//! The daemon's `run` start response carries the command's output pipe as an `SCM_RIGHTS`
//! descriptor; this reads frames with a plain `read`, so the kernel drops that descriptor (the
//! command is `true`, which writes nothing). BM-01: ReleaseSafe, an idle host, 20 runs after 3
//! discarded warm-ups. BM-02: prints `bench: <name> <median> <max> <unit>`; a target holds when
//! the median is under it. The figure is evidence only (BM-04); no boundary is changed to improve
//! it (PROCESS rule 8). The reference box is the build-host class (PROCESS sec. 4); run elsewhere,
//! the figure is reported with the host and is not the reference-box figure (PROCESS rule 11).

const std = @import("std");
const l = std.os.linux;

const default_sock = "/run/zcore/zcored.sock";
const warmups = 3;
const runs = 20;

// The protocol frames (10-interfaces SP-01 to SP-03): a 4-byte little-endian length then a JSON
// object. These two are fixed, so they are written out rather than built by a JSON encoder.
const hello_frame = "{\"v\":1,\"id\":1,\"op\":\"hello\",\"version\":1}";
const run_frame = "{\"v\":1,\"id\":2,\"op\":\"run\",\"wall_secs\":10,\"argv\":[\"/usr/bin/true\"],\"profile\":\"\"}";

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var sock: []const u8 = default_sock;
    var ai: usize = 1;
    while (ai < args.len) : (ai += 1) {
        if (std.mem.eql(u8, args[ai], "--sock")) {
            ai += 1;
            if (ai >= args.len) fail("--sock needs a path");
            sock = args[ai];
        }
    }

    var samples: [runs]u64 = undefined;
    var i: usize = 0;
    while (i < warmups + runs) : (i += 1) {
        const ns = measure(sock) catch |err| fail(@errorName(err));
        if (i >= warmups) samples[i - warmups] = ns;
    }
    std.mem.sort(u64, &samples, {}, std.sort.asc(u64));
    var buf: [128]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "bench: cell_start {d:.2} {d:.2} ms\n", .{ msOf(samples[runs / 2]), msOf(samples[runs - 1]) }) catch return;
    _ = l.write(1, line.ptr, line.len);
}

fn msOf(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / 1_000_000.0;
}

const Error = error{ Connect, Io };

/// One cell-start measurement: greet (untimed), then time the `run` of `/usr/bin/true` from the
/// request to its `end` frame. Returns the elapsed nanoseconds.
fn measure(sock: []const u8) Error!u64 {
    const fd = try connect(sock);
    defer _ = l.close(fd);
    try sendFrame(fd, hello_frame);
    try readFrame(fd); // the hello response (untimed)

    const t0 = now();
    try sendFrame(fd, run_frame);
    try readFrame(fd); // the start response (its SCM_RIGHTS pipe fd is dropped by the plain read)
    try readFrame(fd); // the end frame: the cell has ended, the command has run
    return now() - t0;
}

fn connect(path: []const u8) Error!l.fd_t {
    const s = l.socket(l.AF.UNIX, l.SOCK.STREAM | l.SOCK.CLOEXEC, 0);
    if (l.errno(s) != .SUCCESS) return error.Connect;
    const fd: l.fd_t = @intCast(s);
    errdefer _ = l.close(fd);
    var addr = l.sockaddr.un{ .family = l.AF.UNIX, .path = undefined };
    if (path.len >= addr.path.len) return error.Connect;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;
    const len: l.socklen_t = @intCast(@offsetOf(l.sockaddr.un, "path") + path.len + 1);
    if (l.errno(l.connect(fd, @ptrCast(&addr), len)) != .SUCCESS) return error.Connect;
    return fd;
}

fn sendFrame(fd: l.fd_t, body: []const u8) Error!void {
    var len: [4]u8 = undefined;
    std.mem.writeInt(u32, &len, @intCast(body.len), .little);
    try writeAll(fd, &len);
    try writeAll(fd, body);
}

/// Reads one frame (a 4-byte length then the body) and discards it; we time frame arrival, not
/// contents. A frame with a passed descriptor is read plainly, so the kernel drops the descriptor.
fn readFrame(fd: l.fd_t) Error!void {
    var len_buf: [4]u8 = undefined;
    try readAll(fd, &len_buf);
    var remaining = std.mem.readInt(u32, &len_buf, .little);
    var buf: [4096]u8 = undefined;
    while (remaining > 0) {
        const want = @min(remaining, buf.len);
        try readAll(fd, buf[0..want]);
        remaining -= want;
    }
}

fn writeAll(fd: l.fd_t, bytes: []const u8) Error!void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = l.write(fd, bytes[off..].ptr, bytes.len - off);
        if (l.errno(n) != .SUCCESS or n == 0) return error.Io;
        off += n;
    }
}

fn readAll(fd: l.fd_t, buf: []u8) Error!void {
    var off: usize = 0;
    while (off < buf.len) {
        const n = l.read(fd, buf[off..].ptr, buf.len - off);
        if (l.errno(n) != .SUCCESS or n == 0) return error.Io;
        off += n;
    }
}

fn now() u64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn fail(msg: []const u8) noreturn {
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "bench: {s}\n", .{msg}) catch "bench: error\n";
    _ = l.write(2, line.ptr, line.len);
    std.process.exit(1);
}

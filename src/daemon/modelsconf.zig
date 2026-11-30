//! The host configuration in force, as the ledger records it (08-models MM-05, 10-interfaces
//! HZ-02): its hash at the daemon's start for `host.start`, a `host.degrade` when the file exists
//! but cannot be read, and a `host.degrade` naming the new hash when a model cell's start finds
//! the file changed. The file is read without blocking, as a regular file of at most 1 MiB.

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;
const Ledger = @import("ledger.zig").Ledger;

pub const max_len = 1024 * 1024; // as the gateway's limit (zmodel/serve.zig)

pub const State = enum { absent, unreadable, read };

/// What a read of the file gave: its SHA-256 (zero unless `read`) and why not.
pub const Read = struct {
    hash: [abi.entry_hash_len]u8 = std.mem.zeroes([abi.entry_hash_len]u8),
    state: State = .absent,
};

/// Reads the file at `path`: `absent` when it does not exist, `unreadable` when it exists but is
/// no regular file, cannot be read whole or exceeds `max_len`, else its hash.
pub fn read(path: [:0]const u8) Read {
    const rc = l.open(path.ptr, .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true }, 0);
    if (l.errno(rc) == .NOENT) return .{};
    if (l.errno(rc) != .SUCCESS) return .{ .state = .unreadable };
    const fd: l.fd_t = @intCast(rc);
    defer _ = l.close(fd);
    var st: l.Statx = undefined;
    if (l.errno(l.statx(fd, "", l.AT.EMPTY_PATH, .{ .TYPE = true, .SIZE = true }, &st)) != .SUCCESS) return .{ .state = .unreadable };
    if (st.mode & l.S.IFMT != l.S.IFREG or st.size > max_len) return .{ .state = .unreadable };
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [4096]u8 = undefined;
    var total: u64 = 0;
    while (true) {
        const n = l.read(fd, &buf, buf.len);
        if (l.errno(n) == .INTR) continue;
        if (l.errno(n) != .SUCCESS) return .{ .state = .unreadable }; // a part is no hash of the file
        if (n == 0) break;
        total += n;
        if (total > max_len) return .{ .state = .unreadable }; // grew while read
        h.update(buf[0..n]);
    }
    var out: Read = .{ .state = .read };
    h.final(&out.hash);
    return out;
}

/// The configuration in force since the last record; one daemon, one run at a time (SC-13).
var in_force: Read = .{};

/// At the daemon's start: reads the file and returns the hash for `host.start`.
pub fn atStart(path: [:0]const u8) [abi.entry_hash_len]u8 {
    in_force = read(path);
    return in_force.hash;
}

/// After `host.start`: a file that exists but cannot be read is a `host.degrade` (MM-05).
pub fn recordStart(ledger: *Ledger) void {
    if (in_force.state == .unreadable) ledger.appendCell(0, .host_degrade, .failed, in_force.hash, "models.zon unreadable");
}

/// At a model cell's start: a configuration other than the one in force is a `host.degrade`
/// carrying the new hash, which is then in force (MM-05, HZ-02). True when one was recorded.
pub fn atModelCell(ledger: *Ledger, path: [:0]const u8) bool {
    const now = read(path);
    if (now.state == in_force.state and std.mem.eql(u8, &now.hash, &in_force.hash)) return false;
    const why = switch (now.state) {
        .read => "models.zon changed since it was recorded",
        .absent => "models.zon removed since it was recorded",
        .unreadable => "models.zon unreadable",
    };
    ledger.appendCell(0, .host_degrade, if (now.state == .read) .allowed else .failed, now.hash, why); // host stream
    in_force = now;
    return true;
}

const testing = std.testing;

fn writeFile(path: [:0]const u8, text: []const u8) !void {
    const rc = l.open(path.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (l.errno(rc) != .SUCCESS) return error.Io;
    const fd: l.fd_t = @intCast(rc);
    defer _ = l.close(fd);
    if (l.errno(l.write(fd, text.ptr, text.len)) != .SUCCESS) return error.Io;
}

fn sha(text: []const u8) [abi.entry_hash_len]u8 {
    var h: [abi.entry_hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(text, &h, .{});
    return h;
}

test "a read gives the file's hash, absent, or unreadable for a directory or a FIFO (MM-05)" {
    var pbuf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pbuf, "/tmp/zc-models-{d}.zon", .{l.getpid()}, 0);
    defer _ = l.unlink(path.ptr);
    try writeFile(path, ".{ .currency = \"USD\" }\n");
    const r = read(path);
    try testing.expectEqual(State.read, r.state);
    try testing.expectEqualSlices(u8, &sha(".{ .currency = \"USD\" }\n"), &r.hash);
    try testing.expectEqual(State.absent, read("/nonexistent/models.zon").state);
    try testing.expectEqual(State.unreadable, read("/tmp").state);
    var fbuf: [64]u8 = undefined;
    const fifo = try std.fmt.bufPrintSentinel(&fbuf, "/tmp/zc-models-fifo-{d}", .{l.getpid()}, 0);
    try testing.expectEqual(l.E.SUCCESS, l.errno(l.mknodat(l.AT.FDCWD, fifo.ptr, l.S.IFIFO | 0o600, 0)));
    defer _ = l.unlink(fifo.ptr);
    try testing.expectEqual(State.unreadable, read(fifo).state); // returns; never blocks
}

test "a change found at a model cell is recorded once with its new hash (MM-05, HZ-02)" {
    var pbuf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pbuf, "/tmp/zc-models-c-{d}.zon", .{l.getpid()}, 0);
    defer _ = l.unlink(path.ptr);
    try writeFile(path, "a");
    try testing.expectEqualSlices(u8, &sha("a"), &atStart(path));
    var led = Ledger{}; // not live: the record only logs
    try testing.expect(!atModelCell(&led, path)); // unchanged
    try writeFile(path, "b");
    try testing.expect(atModelCell(&led, path)); // changed: recorded
    try testing.expectEqualSlices(u8, &sha("b"), &in_force.hash);
    try testing.expect(!atModelCell(&led, path)); // now in force
}

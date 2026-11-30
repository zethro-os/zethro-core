//! The per-cell socket's `secret` op (03-capabilities SE-02 `fd`), tested end to end through
//! `cellsock.dispatch`: a cell with a `secret` capability bearing the `fd` right receives the host
//! value as a sealed, read-only descriptor over `SCM_RIGHTS`, and the value appears in no response
//! field (SE-03, R-CAP-05). A cell without the capability, or with only `proxy`, is refused.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const cap = abi.cap;
const cellsock = @import("cellsock.zig");
const caps = @import("caps.zig");
const secrets = @import("secrets.zig");

const t = std.testing;
const a_cell = cap.CellId{ .host = 1, .id = 9 };

fn secretRec(name: []const u8, rights: cap.RightSet) cap.Record {
    return .{ .cell = a_cell, .handle = 0, .type = .secret, .resource = .{ .secret = name }, .rights = rights, .origin = .profile };
}

test "the secret op delivers a sealed fd and leaks the value in no response field" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dfd: l.fd_t = tmp.dir.handle;
    const wrc = l.openat(dfd, "api-key", .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    try t.expect(l.errno(wrc) == .SUCCESS);
    const wfd: l.fd_t = @intCast(wrc);
    const value = "p4ssw0rd-do-not-leak";
    try t.expect(l.errno(l.write(wfd, value, value.len)) == .SUCCESS);
    _ = l.close(wfd);
    const store = secrets.Store{ .dir_fd = dfd };

    var tables = caps.Tables.init(t.allocator);
    defer tables.deinit();
    const h = try tables.issue(secretRec("api-key", cap.RightSet.initOne(.fd)));

    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var greeted: u32 = 1;
    const body = try std.fmt.allocPrint(arena.allocator(), "{{\"v\":1,\"id\":4,\"op\":\"secret\",\"handle\":{d}}}", .{h});
    const reply = cellsock.dispatch(arena.allocator(), &greeted, a_cell, &tables, &store, body) orelse return error.TestUnexpectedResult;

    // A descriptor is attached and the name (not the value) is what gets ledgered.
    try t.expect(reply.fd >= 0);
    defer _ = l.close(reply.fd);
    try t.expect(reply.deliver != null);
    try t.expectEqualStrings("api-key", reply.deliver.?.name);
    // The response body carries the name only; the value never appears in it (SE-03).
    try t.expect(std.mem.indexOf(u8, reply.body, value) == null);
    try t.expect(std.mem.indexOf(u8, reply.body, "api-key") != null);
    // The delivered descriptor reads back the exact value and cannot be written (sealed).
    var rb: [64]u8 = undefined;
    const got = l.read(reply.fd, &rb, rb.len);
    try t.expectEqual(value.len, got);
    try t.expectEqualStrings(value, rb[0..value.len]);
    try t.expect(l.errno(l.write(reply.fd, "x", 1)) != .SUCCESS);
}

test "the secret op is refused without the capability or the fd right" {
    const store = secrets.Store{}; // no store needed: the check fails first
    var tables = caps.Tables.init(t.allocator);
    defer tables.deinit();
    // A secret capability with only the `proxy` right: the `fd` delivery is denied.
    const h = try tables.issue(secretRec("api-key", cap.RightSet.initOne(.proxy)));

    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var greeted: u32 = 1;
    const body = try std.fmt.allocPrint(arena.allocator(), "{{\"v\":1,\"id\":4,\"op\":\"secret\",\"handle\":{d}}}", .{h});
    const reply = cellsock.dispatch(arena.allocator(), &greeted, a_cell, &tables, &store, body) orelse return error.TestUnexpectedResult;
    try t.expect(reply.fd < 0);
    try t.expect(reply.deliver == null);
    try t.expect(std.mem.indexOf(u8, reply.body, "denied") != null);

    // An unknown handle is refused not_found.
    const body2 = "{\"v\":1,\"id\":5,\"op\":\"secret\",\"handle\":999}";
    const reply2 = cellsock.dispatch(arena.allocator(), &greeted, a_cell, &tables, &store, body2) orelse return error.TestUnexpectedResult;
    try t.expect(reply2.fd < 0);
    try t.expect(std.mem.indexOf(u8, reply2.body, "not_found") != null);
}

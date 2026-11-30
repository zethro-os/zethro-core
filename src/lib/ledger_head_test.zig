//! `zc ledger head --ledger-dir` and `ledger verify --head` on copied files (04-ledger LV-05).

const std = @import("std");
const abi = @import("abi");
const results = @import("results.zig");
const verify = @import("ledger_verify.zig");
const l = std.os.linux;
const t = std.testing;

/// Writes host segments 0 (`host.key`) and 1 (`host.stop`), each sealed, under `root`.
fn writeHost(a: std.mem.Allocator, root: []const u8, keys: abi.SealKeys) !void {
    const pub_bytes = abi.pubKeysToBytes(keys.pub_keys());
    const kinds = [_]abi.LedgerKind{ .host_key, .host_stop };
    var head: [abi.entry_hash_len]u8 = @splat(0);
    var previous: [abi.entry_hash_len]u8 = @splat(0);
    for (kinds, 0..) |kind, n| {
        var e = abi.LedgerEntry{ .kind = kind, .seq = n, .time = 1, .cell = 0, .prev = head };
        if (kind == .host_key) e.detail = &pub_bytes;
        const buf = try a.alloc(u8, abi.encodedEntryLen(e) + abi.seal_len);
        const enc = try abi.encodeEntry(buf, e);
        head = abi.hashEntry(enc);
        var s = abi.Seal{
            .host = abi.hostId(keys.pub_keys()),
            .stream = 0,
            .segment = @intCast(n),
            .first = n,
            .last = n,
            .head = head,
            .previous = previous,
            .key = abi.seal_key_id,
        };
        try abi.signSeal(&s, keys);
        previous = abi.hashSeal(s);
        abi.encodeSeal(buf[enc.len..][0..abi.seal_len], s);
        const p = try std.fmt.allocPrintSentinel(a, "{s}/host/{d}.seg", .{ root, n }, 0);
        const fd: l.fd_t = @intCast(l.open(p.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600));
        defer _ = l.close(fd);
        try t.expectEqual(buf.len, l.write(fd, buf.ptr, buf.len));
    }
}

test "a copy's head is its latest host seal, and a cut copy fails against it (LV-05)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const stamp = .{ l.getpid(), ts.nsec };
    const root = try std.fmt.allocPrintSentinel(a, "/tmp/zc-head-{d}-{d}", stamp, 0);
    const host = try std.fmt.allocPrintSentinel(a, "{s}/host", .{root}, 0);
    for ([_][:0]const u8{ root, host }) |d| _ = l.mkdir(d.ptr, 0o700);
    var files: [2][:0]const u8 = undefined;
    for (&files, 0..) |*f, n| f.* = try std.fmt.allocPrintSentinel(a, "{s}/{d}.seg", .{ host, n }, 0);
    defer {
        for (files) |f| _ = l.unlink(f.ptr);
        for ([_][:0]const u8{ host, root }) |d| _ = l.rmdir(d.ptr);
    }
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(12)));
    try writeHost(a, root, keys);
    const hex = try std.fmt.allocPrint(a, "{x}", .{&abi.pubKeysToBytes(keys.pub_keys())});
    const exported = results.Keys{ .host = "00", .ed25519 = hex[0..64], .ml_dsa_65 = hex[64..] };

    const got = verify.latest(a, root, exported);
    try t.expectEqual(@as(u32, 1), got.head.segment);
    try t.expectEqual(@as(usize, 64), got.head.seal.len);
    var want: [abi.entry_hash_len]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, got.head.seal);
    try t.expect(verify.verify(a, root, exported, want).ok);

    _ = l.unlink(files[1].ptr); // cut back to the first seal
    try t.expect(verify.verify(a, root, exported, null).ok);
    const cut = verify.verify(a, root, exported, want);
    try t.expect(!cut.ok);
    try t.expect(std.mem.indexOf(u8, cut.failure.?, "expected head") != null);

    _ = l.unlink(files[0].ptr); // no seal at all
    try t.expect(!verify.latest(a, root, exported).failed.ok);
}

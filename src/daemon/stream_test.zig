//! Tests for the on-disk ledger stream (`stream.zig`): the append chain and open-recovery
//! (LE-05/LE-07/LC-01), sealing (LS-04) and multi-segment rollover and recovery (LS-01/LC-01).

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;
const stream = @import("stream.zig");
const Stream = stream.Stream;
const testing = std.testing;

fn tempDir(buf: []u8) [:0]const u8 {
    const pid = l.getpid();
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    const ns = ts.nsec;
    return std.fmt.bufPrintSentinel(buf, "/tmp/zcore-stream-test-{d}-{d}", .{ pid, ns }, 0) catch unreachable;
}

fn mkEntry(kind: abi.LedgerKind, cell: u64) abi.LedgerEntry {
    return .{ .kind = kind, .seq = 0, .time = 1, .cell = cell };
}

test "append chains entries and open recovers the next seq and head" {
    const gpa = testing.allocator;
    var dbuf: [256]u8 = undefined;
    const dir = tempDir(&dbuf);

    var s = try Stream.open(gpa, dir, 7, null);
    const a0 = try s.append(gpa, mkEntry(.cell_request, 7));
    const a1 = try s.append(gpa, mkEntry(.cell_start, 7));
    try testing.expectEqual(@as(u64, 0), a0.seq);
    try testing.expectEqual(@as(u64, 1), a1.seq);
    try testing.expectEqual(@as(u64, 2), s.next_seq);
    s.close();

    // Reopen: the scan recovers seq 2 and the head, and the next append chains onto it.
    var s2 = try Stream.open(gpa, dir, 7, null);
    try testing.expectEqual(@as(u64, 2), s2.next_seq);
    try testing.expectEqualSlices(u8, &a1.hash, &s2.head);
    const a2 = try s2.append(gpa, mkEntry(.cell_end, 7));
    try testing.expectEqual(@as(u64, 2), a2.seq);
    s2.close();

    cleanup(dir, 0);
}

test "a torn tail entry is dropped on open (LE-07)" {
    const gpa = testing.allocator;
    var dbuf: [256]u8 = undefined;
    const dir = tempDir(&dbuf);

    var s = try Stream.open(gpa, dir, 7, null);
    _ = try s.append(gpa, mkEntry(.cell_request, 3));
    const good_len = s.seg_len;
    s.close();

    // Simulate a crash mid-write: append a partial record (a length header promising more
    // bytes than follow) to the segment.
    var pbuf: [256]u8 = undefined;
    const seg = std.fmt.bufPrintSentinel(&pbuf, "{s}/0.seg", .{dir}, 0) catch unreachable;
    const of = l.open(seg.ptr, .{ .ACCMODE = .WRONLY }, 0);
    try testing.expect(l.errno(of) == .SUCCESS);
    const fd: l.fd_t = @intCast(of);
    var torn: [8]u8 = undefined;
    std.mem.writeInt(u32, torn[0..4], 0, .little);
    std.mem.writeInt(u32, torn[4..8], 999, .little); // a length far past the bytes present
    try testing.expect(l.errno(l.pwrite(fd, &torn, torn.len, @intCast(good_len))) == .SUCCESS);
    _ = l.close(fd);

    // Open truncates the torn tail back to the last whole entry.
    var s2 = try Stream.open(gpa, dir, 7, null);
    try testing.expectEqual(@as(u64, 1), s2.next_seq);
    try testing.expectEqual(good_len, s2.seg_len);
    s2.close();
    cleanup(dir, 0);
}

test "a tampered entry breaks the chain and open refuses it (LC-01)" {
    const gpa = testing.allocator;
    var dbuf: [256]u8 = undefined;
    const dir = tempDir(&dbuf);

    var s = try Stream.open(gpa, dir, 7, null);
    _ = try s.append(gpa, mkEntry(.cell_request, 9));
    _ = try s.append(gpa, mkEntry(.cell_start, 9));
    s.close();

    // Flip a byte inside the first entry: the second entry's `prev` no longer matches, so the
    // chain is broken and open reports it (LE-07 verification failure).
    var pbuf: [256]u8 = undefined;
    const seg = std.fmt.bufPrintSentinel(&pbuf, "{s}/0.seg", .{dir}, 0) catch unreachable;
    const of = l.open(seg.ptr, .{ .ACCMODE = .RDWR }, 0);
    try testing.expect(l.errno(of) == .SUCCESS);
    const fd: l.fd_t = @intCast(of);
    var one: [1]u8 = undefined;
    _ = l.pread(fd, &one, 1, 24); // the host field of entry 0
    one[0] ^= 0xff;
    _ = l.pwrite(fd, &one, 1, 24);
    _ = l.close(fd);

    try testing.expectError(error.Chain, Stream.open(gpa, dir, 7, null));
    cleanup(dir, 0);
}

test "a sealed segment verifies, refuses more appends, and reopens on the next segment (LS-04)" {
    const gpa = testing.allocator;
    var dbuf: [256]u8 = undefined;
    const dir = tempDir(&dbuf);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(5)));

    var s = try Stream.open(gpa, dir, 42, null);
    _ = try s.append(gpa, mkEntry(.cell_request, 42));
    const last = try s.append(gpa, mkEntry(.cell_end, 42));
    const seal = try s.seal(keys, 1);
    // The seal names the segment's span and head, and verifies with both schemes (LS-02).
    try testing.expectEqual(@as(u64, 42), seal.stream);
    try testing.expectEqual(@as(u64, 0), seal.first);
    try testing.expectEqual(@as(u64, 1), seal.last);
    try testing.expectEqualSlices(u8, &last.hash, &seal.head);
    try testing.expect(abi.verifySeal(seal, keys.pub_keys()));
    // A sealed segment takes no more entries, and sealing again is refused (LS-04).
    try testing.expectError(error.Sealed, s.append(gpa, mkEntry(.cell_start, 42)));
    try testing.expectError(error.Sealed, s.seal(keys, 1));
    s.close();

    // Reopening a stream whose only segment is sealed begins the next, empty segment (C04.3):
    // the chain and seq continue, so the next append is seq 2 in segment 1.
    var s2 = try Stream.open(gpa, dir, 42, null);
    try testing.expect(!s2.sealed);
    try testing.expectEqual(@as(u32, 1), s2.segment);
    try testing.expectEqual(@as(u64, 2), s2.next_seq);
    try testing.expectEqualSlices(u8, &seal.head, &s2.head);
    const a2 = try s2.append(gpa, mkEntry(.cell_start, 42));
    try testing.expectEqual(@as(u64, 2), a2.seq);
    s2.close();
    cleanup(dir, 2);
}

test "a stream rolls across segments and recovers the whole chain (LS-01, LC-01)" {
    const gpa = testing.allocator;
    var dbuf: [256]u8 = undefined;
    const dir = tempDir(&dbuf);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(8)));

    var s = try Stream.open(gpa, dir, 9, null);
    _ = try s.append(gpa, mkEntry(.cell_request, 9)); // seq 0, segment 0
    const s0 = try s.seal(keys, 1);
    try s.roll(); // segment 1 begins
    try testing.expectEqual(@as(u32, 1), s.segment);
    const a1 = try s.append(gpa, mkEntry(.cell_start, 9)); // seq 1, segment 1
    try testing.expectEqual(@as(u64, 1), a1.seq);
    const s1 = try s.seal(keys, 1);
    // The second seal chains to the first (its `previous` is the first seal's hash).
    try testing.expectEqualSlices(u8, &abi.hashSeal(s0), &s1.previous);
    try testing.expectEqual(@as(u32, 1), s1.segment);
    try s.roll(); // segment 2 begins
    _ = try s.append(gpa, mkEntry(.cell_end, 9)); // seq 2, segment 2
    s.close();

    // Reopen: recovery walks all three segments, continues the chain across them, and lands on
    // the open segment 2 with seq 3 next.
    var s2 = try Stream.open(gpa, dir, 9, null);
    try testing.expectEqual(@as(u32, 2), s2.segment);
    try testing.expectEqual(@as(u64, 3), s2.next_seq);
    const a3 = try s2.append(gpa, mkEntry(.cell_start, 9));
    try testing.expectEqual(@as(u64, 3), a3.seq);
    s2.close();

    // An unsealed open segment refuses a roll (only a sealed segment may be rolled).
    var s3 = try Stream.open(gpa, dir, 9, null);
    try testing.expectError(error.Open, s3.roll());
    s3.close();
    cleanup(dir, 3);
}

fn cleanup(dir: [:0]const u8, segments: u32) void {
    var pbuf: [256]u8 = undefined;
    var n: u32 = 0;
    while (n <= segments) : (n += 1) {
        const seg = std.fmt.bufPrintSentinel(&pbuf, "{s}/{d}.seg", .{ dir, n }, 0) catch continue;
        _ = l.unlink(seg.ptr);
        const tmp = std.fmt.bufPrintSentinel(&pbuf, "{s}/{d}.seal.tmp", .{ dir, n }, 0) catch continue;
        _ = l.unlink(tmp.ptr);
    }
    _ = l.rmdir(dir.ptr);
}

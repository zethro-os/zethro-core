//! Tests for the ledger's seal triggers (`ledger.zig`, LS-01): the 60 s timer (`tick`) and the
//! 4 MiB size roll (`record`), each sealing a segment, mirroring a cell seal on the host stream
//! (LC-02) and beginning the next, and every segment recovering as one continuous chain.

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;
const Ledger = @import("ledger.zig").Ledger;
const stream = @import("stream.zig");
const Stream = stream.Stream;
const recover = @import("recover.zig");
const ledgerops = @import("ledgerops.zig");
const testing = std.testing;

pub fn tempRoot(buf: []u8) [:0]const u8 {
    const pid = l.getpid();
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.REALTIME, &ts);
    return std.fmt.bufPrintSentinel(buf, "/tmp/zcore-ledger-test-{d}-{d}", .{ pid, ts.nsec }, 0) catch unreachable;
}

fn subdir(buf: []u8, root: []const u8, suffix: []const u8) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, "{s}{s}", .{ root, suffix }, 0) catch unreachable;
}

pub fn zeroHash() [abi.entry_hash_len]u8 {
    return std.mem.zeroes([abi.entry_hash_len]u8);
}

/// Removes a stream directory's segments and seal temporaries (at most a handful here), then the
/// directory; the fork's `std.fs` has no whole-tree delete.
pub fn rmStreamDir(root: []const u8, suffix: []const u8) void {
    var dbuf: [256]u8 = undefined;
    const dir = subdir(&dbuf, root, suffix);
    var n: u32 = 0;
    while (n < 64) : (n += 1) {
        var fbuf: [300]u8 = undefined;
        const seg = std.fmt.bufPrintSentinel(&fbuf, "{s}/{d}.seg", .{ dir, n }, 0) catch continue;
        _ = l.unlink(seg.ptr);
        const tmp = std.fmt.bufPrintSentinel(&fbuf, "{s}/{d}.seal.tmp", .{ dir, n }, 0) catch continue;
        _ = l.unlink(tmp.ptr);
    }
    _ = l.rmdir(dir.ptr);
}

fn cleanup(root: [:0]const u8) void {
    rmStreamDir(root, "/host");
    rmStreamDir(root, "/cells/1");
    var buf: [256]u8 = undefined;
    _ = l.rmdir(subdir(&buf, root, "/cells").ptr);
    _ = l.rmdir(root.ptr);
}

/// A refused derivation (`cap.widen`) to append repeatedly to one cell's stream (AT-02).
fn aWiden() struct { want: abi.cap.Record, source: abi.cap.Ref } {
    return .{
        .want = .{
            .cell = .{ .host = 1, .id = 1 },
            .handle = 2,
            .type = .path,
            .resource = .{ .path = "/x" },
            .rights = abi.cap.RightSet.initOne(.read),
            .origin = .derived,
        },
        .source = .{ .cell = .{ .host = 1, .id = 1 }, .handle = 1 },
    };
}

test {
    _ = @import("reconcile_test.zig");
}

test "the 60 s timer seals and rolls the host and cell segments, mirroring the cell seal (LS-01)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(7)));

    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    try testing.expect(led.live);
    led.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true");
    led.started(1, 4321);

    // The host (host.start/host.key) and the cell (cell.request/cell.start) each hold an unsealed
    // segment. A tick 60 s past the first unsealed entry seals and rolls both; the cell seal is
    // mirrored on the host, so the host advances onto a new segment with that entry.
    const due = led.host.first_ms + 60_000;
    const host_seq_before = led.host.next_seq;
    led.tick(due);
    try testing.expectEqual(@as(u32, 1), led.host.segment);
    try testing.expectEqual(@as(u32, 1), led.cells.getPtr(1).?.segment);
    try testing.expect(led.host.next_seq > host_seq_before); // the mirror of the cell seal

    led.ended(1, .{ .exited = 0 });
    led.deinit();

    // The whole ledger recovers: the host chain spans its sealed segments, the cell's too.
    var hbuf: [256]u8 = undefined;
    var host = try Stream.open(gpa, subdir(&hbuf, root, "/host"), 0, null);
    try testing.expect(host.segment >= 1);
    host.close();
    var cbuf: [256]u8 = undefined;
    var cell = try Stream.open(gpa, subdir(&cbuf, root, "/cells/1"), 1, null);
    try testing.expect(cell.segment >= 1);
    cell.close();
}

test "a cell segment seals and rolls when it reaches 4 MiB (LS-01 size trigger)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(9)));

    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    try testing.expect(led.live);
    led.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true");

    // Append refused derivations until the 4 MiB trigger seals the open segment and rolls to the
    // next; one segment holds about 23k such entries, so the cap is generous.
    const w = aWiden();
    var i: usize = 0;
    while (i < 60_000) : (i += 1) {
        led.widened(w.want, w.source);
        if (led.cells.getPtr(1).?.segment == 1) break;
    }
    const cell_ptr = led.cells.getPtr(1).?;
    try testing.expectEqual(@as(u32, 1), cell_ptr.segment);
    try testing.expect(cell_ptr.seg_len < stream.seal_at); // the new segment is well under 4 MiB

    led.ended(1, .{ .exited = 0 });
    led.deinit();

    // The cell stream recovers across its sealed segment 0 and the rolled segment 1, and the host
    // holds the mirror of the size seal (its chain recovers too).
    var cbuf: [256]u8 = undefined;
    var cell = try Stream.open(gpa, subdir(&cbuf, root, "/cells/1"), 1, null);
    try testing.expect(cell.segment >= 1);
    cell.close();
    var hbuf: [256]u8 = undefined;
    var host = try Stream.open(gpa, subdir(&hbuf, root, "/host"), 0, null);
    host.close();
}

test "restart reconciliation ends an in-flight cell and never reuses its id (OV-13, OV-11)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(11)));

    // A daemon starts cell 1 and then crashes: close the streams without sealing (no `deinit`),
    // so cell 1 is left with request+start in an unsealed open segment and no `cell.end`.
    var a = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    a.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true");
    a.started(1, 7777);
    var it = a.cells.valueIterator();
    while (it.next()) |s| s.close();
    a.cells.deinit(gpa);
    a.host.close();

    // The next daemon reconciles on start: cell 1 has no end, so it is ended (and sealed), its id
    // is reported in-flight, and the next cell takes id 2 -- never cell 1 again.
    var b = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight: @import("recover.zig").Inflight = .{};
    const next_id = b.reconcile(&inflight);
    try testing.expectEqualSlices(u64, &.{1}, inflight.slice());
    try testing.expectEqual(@as(u64, 2), next_id);
    b.deinit();

    // Cell 1 now recovers with a sealed end (request+start+end = 3 entries), and a second
    // reconciliation sees it ended: no in-flight cell, and the next id is still 2.
    var cbuf: [256]u8 = undefined;
    var cell = try Stream.open(gpa, subdir(&cbuf, root, "/cells/1"), 1, null);
    try testing.expect(cell.next_seq >= 3);
    cell.close();

    var c = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight2: @import("recover.zig").Inflight = .{};
    try testing.expectEqual(@as(u64, 2), c.reconcile(&inflight2));
    try testing.expectEqual(@as(usize, 0), inflight2.n);
    c.deinit();
}

test "a revocation is recorded on the cell stream and recovers as a valid entry (RV-04)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(13)));

    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    led.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true"); // seq 0
    led.revoked(1, 2, 3, "detached"); // cap.revoke, seq 1 (RV-04: handle 2, 3 records, effect)
    try testing.expectEqual(@as(u64, 2), led.cells.getPtr(1).?.next_seq);
    led.ended(1, .{ .exited = 0 }); // cell.end, seq 2, then the segment is sealed
    led.deinit();

    // The cell stream recovers: request + revoke + end chain and the sealed segment verifies.
    var cbuf: [256]u8 = undefined;
    var cell = try Stream.open(gpa, subdir(&cbuf, root, "/cells/1"), 1, null);
    try testing.expect(cell.next_seq >= 3);
    cell.close();
}

test "restart reconciliation ends every cell of the last run left without an end (OV-13, MP-07)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer {
        inline for (.{ "/cells/2", "/cells/3", "/cells/4" }) |c| rmStreamDir(root, c);
        cleanup(root);
    }
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(12)));
    // A model cell 1 with server cells 2 to 4: 2 and 4 were refused (ended), 1 and 3 run; then a crash.
    var a = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    a.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true");
    a.started(1, 7777);
    for ([_]u64{ 2, 3, 4 }) |id| a.requested(.{ .cell = id, .parent = 1, .profile = zeroHash() }, "/opt/server");
    a.ended(2, .worker_failed);
    a.started(3, 7778);
    a.ended(4, .worker_failed);
    var it = a.cells.valueIterator();
    while (it.next()) |s| s.close();
    a.cells.deinit(gpa);
    a.host.close();

    var b = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight: @import("recover.zig").Inflight = .{};
    try testing.expectEqual(@as(u64, 5), b.reconcile(&inflight));
    try testing.expectEqualSlices(u64, &.{ 3, 1 }, inflight.slice());
    b.deinit();
}

test "restart reconciliation ends no id that was never requested (OV-13, LC-03)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer {
        rmStreamDir(root, "/cells/3");
        cleanup(root);
    }
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(13)));
    // Cells 1 and 3 end; id 2 went to a connection that never became a cell.
    var a = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    for ([_]u64{ 1, 3 }) |id| {
        a.requested(.{ .cell = id, .parent = 0, .profile = zeroHash() }, "/bin/true");
        a.ended(id, .{ .exited = 0 });
    }
    a.deinit();
    var b = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight: @import("recover.zig").Inflight = .{};
    try testing.expectEqual(@as(u64, 4), b.reconcile(&inflight));
    try testing.expectEqual(@as(usize, 0), inflight.n);
    b.deinit();
    var cbuf: [256]u8 = undefined;
    try testing.expect(l.errno(l.faccessat(l.AT.FDCWD, subdir(&cbuf, root, "/cells/2").ptr, l.F_OK, 0)) == .NOENT);
}

test "host.start carries the hash of the host configuration the daemon started with (MM-05)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(14)));
    const models: [abi.entry_hash_len]u8 = @splat(0x5a);
    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, models);
    led.deinit();
    var pbuf: [256]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pbuf, "{s}/host/0.seg", .{root}, 0);
    const fd: l.fd_t = @intCast(l.open(path.ptr, .{ .ACCMODE = .RDONLY }, 0));
    defer _ = l.close(fd);
    var buf: [4096]u8 = undefined;
    const n = l.read(fd, &buf, buf.len);
    const length = std.mem.readInt(u32, buf[4..8], .little);
    try testing.expect(n >= length);
    const e = try abi.decodeEntry(buf[0..length]);
    try testing.expectEqual(abi.LedgerKind.host_start, e.kind);
    try testing.expectEqualSlices(u8, &models, &e.content);
}

test "restart reconciliation ends a tree of more than nine cells, deepest first (DL-26)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer {
        inline for (.{ "/cells/1", "/cells/2", "/cells/3", "/cells/4", "/cells/5", "/cells/6", "/cells/7", "/cells/8", "/cells/9", "/cells/10", "/cells/11", "/cells/12" }) |c| rmStreamDir(root, c);
        cleanup(root);
    }
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(15)));
    var a = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    a.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true");
    a.started(1, 7000);
    var id: u64 = 2;
    while (id <= 12) : (id += 1) {
        a.requested(.{ .cell = id, .parent = id - 1, .profile = zeroHash() }, "/bin/true");
        a.started(id, @intCast(7000 + id));
    }
    var it = a.cells.valueIterator();
    while (it.next()) |s| s.close();
    a.cells.deinit(gpa);
    a.host.close();
    var b = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight: @import("recover.zig").Inflight = .{};
    try testing.expectEqual(@as(u64, 13), b.reconcile(&inflight));
    try testing.expectEqual(@as(usize, 12), inflight.slice().len);
    try testing.expectEqual(@as(u64, 12), inflight.slice()[0]); // the deepest first
    try testing.expectEqual(@as(u64, 1), inflight.slice()[11]);
    b.deinit();
}

/// The number of entries of `kind` on cell `id`'s stream, by the loader the daemon's fork uses.
fn countKind(gpa: std.mem.Allocator, root: []const u8, id: u64, kind: abi.LedgerKind) !usize {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var out: std.ArrayListUnmanaged(abi.LedgerEntry) = .empty;
    recover.loadEntries(arena.allocator(), root, id, &out);
    var n: usize = 0;
    for (out.items) |e| n += @intFromBool(e.kind == kind);
    return n;
}

test "an ended cell's merge is on its own stream, sealed, and on the host stream (LS-06)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(12)));
    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    led.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true");
    led.ended(1, .{ .exited = 0 });
    const host_before = led.host.next_seq;
    led.appendCell(1, .merge_show, .allowed, zeroHash(), "show");
    led.appendCell(1, .merge_approve, .allowed, zeroHash(), "approved");
    led.appendCell(1, .merge_result, .allowed, zeroHash(), "1 applied");
    // On the host stream too: three lines and one mirrored seal for each reopened segment.
    try testing.expectEqual(host_before + 6, led.host.next_seq);
    led.deinit();

    try testing.expectEqual(@as(usize, 1), try countKind(gpa, root, 1, .merge_show));
    try testing.expectEqual(@as(usize, 1), try countKind(gpa, root, 1, .merge_approve));
    try testing.expectEqual(@as(usize, 1), try countKind(gpa, root, 1, .merge_result));

    // Every segment is sealed and mirrored, the chain whole; the host's refs cover each seal.
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    try testing.expect(ledgerops.verify(arena.allocator(), root, 1, keys.pub_keys(), null).ok);

    // A restart ends nothing: `cell.end` is no longer in the last segment, and is still seen.
    var b = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    var inflight: recover.Inflight = .{};
    try testing.expectEqual(@as(u64, 2), b.reconcile(&inflight));
    try testing.expectEqual(@as(usize, 0), inflight.n);
    // A later merge, after the restart, takes a segment of its own (MG-09).
    b.appendCell(1, .merge_show, .allowed, zeroHash(), "show");
    b.deinit();
    try testing.expectEqual(@as(usize, 1), try countKind(gpa, root, 1, .cell_end));
    try testing.expectEqual(@as(usize, 2), try countKind(gpa, root, 1, .merge_show));
    try testing.expect(ledgerops.verify(arena.allocator(), root, 1, keys.pub_keys(), null).ok);
}

test "a stream with no directory is not created by a merge entry (LS-06)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(13)));
    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    led.appendCell(1, .merge_show, .allowed, zeroHash(), "show");
    led.deinit();
    try testing.expect(!recover.hasStream(root, 1));
}

test "a reopen cut off before its entry leaves a stream that verifies (LS-06)" {
    const gpa = testing.allocator;
    var rbuf: [256]u8 = undefined;
    const root = tempRoot(&rbuf);
    defer cleanup(root);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(14)));
    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zeroHash());
    led.requested(.{ .cell = 1, .parent = 0, .profile = zeroHash() }, "/bin/true");
    led.ended(1, .{ .exited = 0 });
    led.deinit();
    var cbuf: [256]u8 = undefined;
    var s = try Stream.open(gpa, subdir(&cbuf, root, "/cells/1"), 1, null); // the empty next segment
    s.close();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    try testing.expect(ledgerops.verify(arena.allocator(), root, 1, keys.pub_keys(), null).ok);
}

//! Tests of `readops.zig` on a real temporary ledger: paged entries, a stream's facts, a manifest
//! named by its stream (02-cells DL-29 to DL-33). Split for the file line budget (CS-04).

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;
const readops = @import("readops.zig");
const entries = readops.entries;
const facts = readops.facts;
const manifest = readops.manifest;
const t = std.testing;
const Ledger = @import("ledger.zig").Ledger;

fn tempDir(buf: []u8, tag: []const u8) ![:0]const u8 {
    const p = try std.fmt.bufPrintSentinel(buf, "/tmp/zc-readops-{s}-{d}", .{ tag, l.getpid() }, 0);
    _ = l.mkdir(p.ptr, 0o700);
    return p;
}

fn rmTree(path: [:0]const u8) void {
    const argv = [_:null]?[*:0]const u8{ "/usr/bin/rm", "-rf", path.ptr };
    const envp = [_:null]?[*:0]const u8{};
    const pid = l.fork();
    if (pid == 0) {
        _ = l.execve("/usr/bin/rm", &argv, &envp);
        l.exit(127);
    }
    var st: i32 = 0;
    _ = l.waitpid(@intCast(pid), &st, 0);
}

fn oneCell(gpa: std.mem.Allocator, root: []const u8, extra: u32) !void {
    return cellOf(gpa, root, extra, 2, @splat(0xab));
}

/// Cell 3 of uid 1000 under `parent`, with `extra` captures naming `capture`, ended and sealed.
fn testKeys() !abi.SealKeys {
    return abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(21)));
}

fn signer() !abi.SealPubKeys {
    return (try testKeys()).pub_keys();
}

fn cellOf(gpa: std.mem.Allocator, root: []const u8, extra: u32, parent: u64, capture: [abi.entry_hash_len]u8) !void {
    const zero = std.mem.zeroes([abi.entry_hash_len]u8);
    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), try testKeys(), 1, .copy, zero);
    defer led.deinit();
    led.requested(.{ .cell = 3, .parent = parent, .profile = std.mem.zeroes([abi.entry_hash_len]u8), .uid = 1000 }, "\x05\x00\x00\x00\x00\x00\x00\x00/usr/bin/true");
    led.started(3, 99);
    var i: u32 = 0;
    while (i < extra) : (i += 1) led.appendCell(3, .file_capture, .allowed, capture, "x");
    led.endedAs(3, .{ .outcome = .allowed, .cause = "exited 0" });
}

test "a stream is read in pages from `from`, each entry as stored, then next (DL-29)" {
    var buf: [96]u8 = undefined;
    const root = try tempDir(&buf, "page");
    defer rmTree(root);
    try oneCell(t.allocator, root, 3);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const p1 = try entries(arena.allocator(), root, 3, 0, 2);
    try t.expectEqual(@as(usize, 2), p1.entries.len);
    try t.expectEqual(@as(u64, 2), p1.next);
    var raw: [abi.entry_max]u8 = undefined;
    const e0 = try abi.decodeEntry(try std.fmt.hexToBytes(&raw, p1.entries[0]));
    try t.expectEqual(abi.LedgerKind.cell_request, e0.kind);
    const p2 = try entries(arena.allocator(), root, 3, p1.next, 16);
    try t.expectEqual(@as(usize, 4), p2.entries.len); // three captures and the end
    try t.expectEqual(@as(u64, 6), p2.next);
    const p3 = try entries(arena.allocator(), root, 3, p2.next, 16);
    try t.expectEqual(@as(usize, 0), p3.entries.len);
    try t.expectEqual(@as(u64, 6), p3.next); // `from` when there is none
}

test "a stream's facts: parent, requester, command and end (DL-30, DL-31)" {
    var buf: [96]u8 = undefined;
    const root = try tempDir(&buf, "facts");
    defer rmTree(root);
    try oneCell(t.allocator, root, 0);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const f = facts(arena.allocator(), root, 3) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 2), f.parent);
    try t.expectEqual(@as(u32, 1000), f.uid);
    try t.expectEqualStrings("/usr/bin/true", f.command);
    try t.expect(f.ended);
    try t.expectEqualStrings("exited 0", f.cause);
    try t.expect(facts(arena.allocator(), root, 77) == null);
}

test "a manifest is read only when the stream names it (DL-33)" {
    var buf: [96]u8 = undefined;
    const root = try tempDir(&buf, "snap");
    defer rmTree(root);
    try oneCell(t.allocator, root, 1); // a file.capture naming ab..ab
    var bbuf: [128]u8 = undefined;
    const blobs = try blobDir(&bbuf, root);
    const h: [abi.entry_hash_len]u8 = @splat(0xab);
    try putBlob(blobs, h, "manifest-bytes");
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    try t.expectEqualStrings("fest", manifest(arena.allocator(), root, blobs, 3, h, 4, 4).?);
    try t.expectEqualStrings("", manifest(arena.allocator(), root, blobs, 3, h, 1 << 63, 4).?); // past any end, no panic
    try t.expect(manifest(arena.allocator(), root, blobs, 3, @splat(0xcd), 0, 4) == null);
}

fn blobDir(buf: []u8, root: []const u8) ![:0]const u8 {
    const blobs = try std.fmt.bufPrintSentinel(buf, "{s}/blobs", .{root}, 0);
    _ = l.mkdir(blobs.ptr, 0o700);
    return blobs;
}

fn putBlob(blobs: []const u8, h: [abi.entry_hash_len]u8, bytes: []const u8) !void {
    var rel: [80]u8 = undefined;
    const r = abi.blob.relPath(h, &rel);
    var dbuf: [256]u8 = undefined;
    const dir = try std.fmt.bufPrintSentinel(&dbuf, "{s}/{s}", .{ blobs, std.fs.path.dirname(r).? }, 0);
    _ = l.mkdir(dir.ptr, 0o700);
    var fbuf: [256]u8 = undefined;
    const file = try std.fmt.bufPrintSentinel(&fbuf, "{s}/{s}", .{ blobs, r }, 0);
    const fd: l.fd_t = @intCast(l.open(file.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600));
    defer _ = l.close(fd);
    try t.expectEqual(bytes.len, l.write(fd, bytes.ptr, bytes.len));
}

const ledgerops = @import("ledgerops.zig");

test "a blob is read only when the snapshot the stream names lists it (CM-12)" {
    var buf: [96]u8 = undefined;
    const root = try tempDir(&buf, "blob");
    defer rmTree(root);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const content: [abi.entry_hash_len]u8 = @splat(0x11);
    const entry = [_]abi.manifest.Entry{.{ .path = "a", .kind = .regular, .mode = 0o644, .size = 5, .hash = content }};
    const m = try abi.manifest.encode(arena.allocator(), &.{.{ .index = 0, .tree = "/w", .entries = &entry }});
    const mh = abi.manifest.hash(m);
    try cellOf(t.allocator, root, 1, 0, mh);
    var bbuf: [128]u8 = undefined;
    const blobs = try blobDir(&bbuf, root);
    try putBlob(blobs, mh, m);
    try putBlob(blobs, content, "hello");
    try putBlob(blobs, @splat(0x22), "other");
    const a = arena.allocator();
    try t.expectEqualStrings("ell", ledgerops.blob(a, root, blobs, 3, mh, content, 1, 3).?);
    try t.expect(ledgerops.blob(a, root, blobs, 3, mh, @splat(0x22), 0, 5) == null); // not listed
    try t.expect(ledgerops.blob(a, root, blobs, 3, @splat(0x22), @splat(0x22), 0, 5) == null); // not named
}

test "a cell's stream verifies with the host stream, and a changed byte fails it (CM-12, LV-01)" {
    var buf: [96]u8 = undefined;
    const root = try tempDir(&buf, "verify");
    defer rmTree(root);
    try cellOf(t.allocator, root, 2, 0, @splat(0xab));
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const good = ledgerops.verify(arena.allocator(), root, 3, try signer(), null);
    try t.expect(good.ok);
    try t.expectEqual(@as(u32, 2), good.streams);
    var pbuf: [128]u8 = undefined;
    const seg = try std.fmt.bufPrintSentinel(&pbuf, "{s}/cells/3/0.seg", .{root}, 0);
    const fd: l.fd_t = @intCast(l.open(seg.ptr, .{ .ACCMODE = .RDWR }, 0));
    var byte: [1]u8 = undefined;
    _ = l.pread(fd, &byte, 1, 200);
    byte[0] ^= 0xff; // a change whatever the byte was: a fixed one is already there 1 in 256
    _ = l.pwrite(fd, &byte, 1, 200);
    _ = l.close(fd);
    const bad = ledgerops.verify(arena.allocator(), root, 3, try signer(), null);
    try t.expect(!bad.ok);
    try t.expect(bad.failure.len > 0);
}

test "a ledger sealed with another key than the daemon's fails verify (LV-03)" {
    var buf: [96]u8 = undefined;
    const root = try tempDir(&buf, "forged");
    defer rmTree(root);
    try cellOf(t.allocator, root, 1, 0, @splat(0xab)); // sealed with `testKeys`
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const ours = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(16)));
    try t.expect(ledgerops.verify(arena.allocator(), root, 3, try signer(), null).ok);
    try t.expect(!ledgerops.verify(arena.allocator(), root, 3, ours.pub_keys(), null).ok);
}

test "every ledger read on the daemon socket is not_found for another uid's cell (CM-12, DL-29)" {
    var buf: [96]u8 = undefined;
    const root = try tempDir(&buf, "others");
    defer rmTree(root);
    try cellOf(t.allocator, root, 1, 0, @splat(0xab));
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const led = Ledger{ .root = root };
    const hex: [2 * abi.entry_hash_len]u8 = @splat('a');
    for ([_][]const u8{ "ledger.read", "ledger.verify", "snap.read", "blob.read" }) |op| {
        const r = readops.DaemonRead{ .v = 2, .id = 4, .op = op, .cell = 3, .snapshot = &hex, .blob = &hex, .max = 4 };
        const other = readops.daemonRead(arena.allocator(), &led, root, 2000, r).?;
        try t.expect(std.mem.indexOf(u8, other, "not_found") != null);
        const own = readops.daemonRead(arena.allocator(), &led, root, 1000, r).?;
        if (std.mem.startsWith(u8, op, "ledger.")) try t.expect(std.mem.indexOf(u8, own, "not_found") == null);
    }
}

test "facts find the end of a cell whose merge follows it in a later segment (LS-06)" {
    const gpa = t.allocator;
    var pbuf: [128]u8 = undefined;
    const root = try tempDir(&pbuf, "mergeend");
    defer rmTree(root);
    try oneCell(gpa, root, 0);
    const keys = try abi.SealKeys.fromSeed(@as([abi.seal_seed_len]u8, @splat(21)));
    const zero = std.mem.zeroes([abi.entry_hash_len]u8);
    var led = try Ledger.init(gpa, root, std.mem.zeroes([16]u8), keys, 1, .copy, zero);
    led.appendCell(3, .merge_show, .allowed, zero, "show");
    led.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const f = facts(arena.allocator(), root, 3) orelse return error.NoFacts;
    try t.expect(f.ended);
    try t.expect(f.cause.len != 0);
}

//! The daemon's trace ring (10-interfaces sec. 8): a fixed array of records in memory, the oldest
//! overwritten. Every thread writes it under the daemon's lock (TT-02, 01-overview OV-15);
//! before `setup`, as in a test of another module, `emit` does nothing. Each event is one line at
//! its site.

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const tr = abi.trace;

pub const Ring = struct {
    records: []tr.Record,
    written: u64 = 0,

    pub fn write(self: *Ring, event: tr.Event, time: u64, a: u64, b: u64) void {
        const at: usize = @intCast(self.written % self.records.len);
        self.records[at] = .{ .time = time, .event = @backingInt(event), .a = a, .b = b };
        self.written += 1;
    }

    /// The records held, oldest first, in `out` (at least `records.len` long).
    pub fn ordered(self: *const Ring, out: []tr.Record) []tr.Record {
        const n = self.records.len;
        const held: usize = @intCast(@min(self.written, n));
        const start: usize = if (self.written > n) @intCast(self.written % n) else 0;
        for (0..held) |i| out[i] = self.records[(start + i) % n];
        return out[0..held];
    }
};

/// The one ring, under the daemon's lock.
var ring: ?Ring = null;

/// Allocates the ring once at start, `count` already in bounds.
pub fn setup(gpa: std.mem.Allocator, count: u32) error{OutOfMemory}!void {
    ring = .{ .records = try gpa.alloc(tr.Record, count) };
}

/// Records `event` with two identifiers or lengths, never content (TT-03).
pub fn emit(event: tr.Event, a: u64, b: u64) void {
    if (ring == null) return;
    const took = @import("runs.zig").hold(); // a connection's thread writes without the lock (OV-15)
    defer @import("runs.zig").drop(took);
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    const ns = @as(u64, @intCast(ts.sec)) *% 1_000_000_000 +% @as(u64, @intCast(ts.nsec));
    ring.?.write(event, ns, a, b);
}

/// `trace` for `uid`, the daemon's user or root only: the records name every requester's cells.
pub fn answer(arena: std.mem.Allocator, id: u64, uid: u32) ?[]u8 {
    if (uid != 0 and uid != l.getuid()) {
        return abi.wire.encodeErr(arena, id, .denied, "the daemon's user only") catch null;
    }
    return encode(arena, id, &ring.?) catch null; // `setup` ran before the socket listened
}

fn encode(arena: std.mem.Allocator, id: u64, r: *const Ring) error{OutOfMemory}![]u8 {
    const held = r.ordered(try arena.alloc(tr.Record, r.records.len));
    const lines = try arena.alloc(tr.Line, held.len);
    for (held, lines) |rec, *line| {
        const event = std.enums.fromInt(tr.Event, rec.event).?; // `write` took an `Event`
        line.* = .{ .time = rec.time, .event = @tagName(event), .a = rec.a, .b = rec.b };
    }
    const dump = .{ .capacity = r.records.len, .written = r.written, .records = lines };
    return abi.wire.encodeOk(arena, id, dump);
}

const t = std.testing;

test "the ring holds the last `capacity` records, oldest first (TT-01)" {
    var store: [4]tr.Record = undefined;
    var r = Ring{ .records = &store };
    var out: [4]tr.Record = undefined;
    try t.expectEqual(@as(usize, 0), r.ordered(&out).len);
    r.write(.seal, 1, 10, 0);
    r.write(.worker_started, 2, 20, 0);
    try t.expectEqual(@as(usize, 2), r.ordered(&out).len);
    try t.expectEqual(@as(u64, 10), r.ordered(&out)[0].a);
    for (3..8) |i| r.write(.ledger_sync, i, i * 10, 7);
    const got = r.ordered(&out);
    try t.expectEqual(@as(usize, 4), got.len);
    for (got, 0..) |rec, i| try t.expectEqual(@as(u64, (i + 4) * 10), rec.a);
    try t.expectEqual(@as(u64, 7), r.written);
}

test "the dump names each event and carries no more than the ring holds (TT-03)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var store: [2]tr.Record = undefined;
    var r = Ring{ .records = &store };
    for (0..3) |_| r.write(.relay_started, 5, 6, 7);
    const body = try encode(arena.allocator(), 9, &r);
    try t.expect(std.mem.indexOf(u8, body, "\"capacity\":2,\"written\":3") != null);
    try t.expectEqual(@as(usize, 2), std.mem.count(u8, body, "\"event\":\"relay_started\""));
}

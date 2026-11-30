//! One test per `zc` command (10-interfaces CM-04 to CM-06): its `--json` record parses, starts
//! with `v`, and carries what its text shows -- every value of the record is in the text, and
//! every number in the text is a value of the record, so the text says nothing the record does not.

const std = @import("std");
const r = @import("results.zig");
const t = std.testing;

/// Renders `obj` both ways and checks the rule above: the JSON parses back into the record's
/// type; `hex` names string fields whose text form is their bytes decoded and escaped (CM-02).
fn carries(obj: anytype, hex: []const []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const json = try r.render(a, obj, true);
    const text = try r.render(a, obj, false);
    try t.expect(std.mem.startsWith(u8, json, "{\"v\":"));
    try t.expect(std.mem.endsWith(u8, json, "}\n"));
    const back = try std.json.parseFromSliceLeaky(@TypeOf(obj), a, json, .{});
    var seen: Seen = .{};
    try leaves(a, back, "", text, hex, &seen);
    const bare = try a.dupe(u8, text); // the text without its string values, for its numbers
    std.mem.sort([]const u8, seen.strs.items, {}, longer); // a long value before one it contains
    for (seen.strs.items) |str| {
        if (str.len == 0) continue;
        while (std.mem.indexOf(u8, bare, str)) |at| @memset(bare[at .. at + str.len], ' ');
    }
    var it = std.mem.tokenizeAny(u8, bare, " \n\t,:=()[]{}/");
    while (it.next()) |tok| {
        const n = std.fmt.parseInt(u64, tok, 10) catch continue;
        if (std.mem.indexOfScalar(u64, seen.nums.items, n) == null) {
            std.debug.print("text number {d} is not in the record: {s}\n", .{ n, json });
            return error.TestUnexpectedResult;
        }
    }
}

fn longer(_: void, x: []const u8, y: []const u8) bool {
    return x.len > y.len;
}

const Seen = struct { nums: std.ArrayListUnmanaged(u64) = .empty, strs: std.ArrayListUnmanaged([]const u8) = .empty };

/// Every value of `v` but `v` itself: each shown by the text, the numbers and strings kept.
fn leaves(a: std.mem.Allocator, v: anytype, key: []const u8, text: []const u8, hex: []const []const u8, seen: *Seen) !void {
    const T = @TypeOf(v);
    switch (@typeInfo(T)) {
        .@"struct" => |s| inline for (s.field_names) |name| {
            if (comptime !std.mem.eql(u8, name, "v")) try leaves(a, @field(v, name), name, text, hex, seen);
        },
        .optional => if (v) |x| try leaves(a, x, key, text, hex, seen),
        .int => {
            try seen.nums.append(a, v);
            try shows(text, try std.fmt.allocPrint(a, "{d}", .{v}));
        },
        .bool => try shows(text, key),
        .pointer => |p| if (p.child == u8) {
            const shown = for (hex) |h| {
                if (std.mem.eql(u8, h, key)) break try r.escapeHex(a, v);
            } else v;
            try seen.strs.append(a, shown);
            try shows(text, shown);
        } else for (v) |x| try leaves(a, x, key, text, hex, seen),
        else => @compileError("a record field of an unexpected type"),
    }
}

fn shows(text: []const u8, want: []const u8) !void {
    if (std.mem.indexOf(u8, text, want) == null) {
        std.debug.print("the text does not show {s}: {s}\n", .{ want, text });
        return error.TestUnexpectedResult;
    }
}

const h64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

test "zc run: the record and its text (CM-06)" {
    try carries(r.Run{ .cell = 7, .status = "exited", .code = 3, .cause = "exited 3" }, &.{});
}

test "zc fork: the record and its text (CM-06)" {
    try carries(r.Run{ .cell = 9, .status = "budget", .budget = "wall", .cause = "budget:wall", .source = 7 }, &.{});
}

test "zc ls: the record and its text (CM-06)" {
    const cells = [_]r.LsCell{
        .{ .id = 7, .parent = 0, .state = "running", .cause = "", .command = "2f62696e2f7368" },
        .{ .id = 8, .parent = 7, .state = "ended", .cause = "exited 0", .command = "2f7573722f62696e2f74727565" },
    };
    try carries(r.Ls{ .cells = &cells }, &.{"command"});
}

test "zc grant: the record and its text (CM-06)" {
    try carries(r.Grant{ .cell = 7, .handle = 12 }, &.{});
}

test "zc revoke: the record and its text (CM-06)" {
    try carries(r.Revoke{ .cell = 7, .revoked = &.{ 4, 5 } }, &.{});
}

test "zc ledger: each line parses, keys in the order of sec. 6, `v` the entry's (CM-05, JX-01)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const line = r.LedgerLine{ .v = 1, .seq = 4, .time = 99, .cell = 7, .parent = 0, .handle = 2, .time_utc = "1970-01-01T00:00:00.000000099Z", .kind = "cell.start", .host = "00", .profile = h64, .content = h64, .prev = h64, .hash = h64, .outcome = "allowed", .detail = "6869" };
    const json = try r.render(arena.allocator(), line, true);
    _ = try std.json.parseFromSliceLeaky(r.LedgerLine, arena.allocator(), json, .{});
    const order = [_][]const u8{ "v", "seq", "time", "cell", "parent", "handle", "time_utc", "kind", "host", "profile", "content", "prev", "hash", "outcome", "detail" };
    var at: usize = 0;
    for (order) |k| {
        const q = try std.fmt.allocPrint(arena.allocator(), "\"{s}\":", .{k});
        at = (std.mem.indexOfPos(u8, json, at, q) orelse return error.TestUnexpectedResult) + q.len;
    }
    try t.expect(std.mem.startsWith(u8, json, "{\"v\":1,"));
}

test "zc ledger verify: the record and its text (CM-06)" {
    try carries(r.Verify{ .ok = true, .streams = 2, .entries = 10 }, &.{});
    try carries(r.Verify{ .ok = false, .streams = 2, .entries = 4, .failure = "cell 3 segment 0 chain broken at seq 2" }, &.{});
}

test "zc ledger keys: the record and its text (CM-06)" {
    try carries(r.Keys{ .host = "00112233445566778899aabbccddeeff", .ed25519 = h64, .ml_dsa_65 = h64 ++ "ff" }, &.{});
}

test "zc snap: the record and its text (CM-06)" {
    try carries(r.Snap{ .cell = 7, .snapshot = h64 }, &.{});
}

test "zc rollback: the record and its text (CM-06)" {
    try carries(r.Rollback{ .cell = 7, .snapshot = h64 }, &.{});
}

test "zc diff: the record and its text (CM-06)" {
    const ch = [_]r.Change{ .{ .path = "/w/a", .change = "added" }, .{ .path = "/w/b", .change = "kind" } };
    try carries(r.Diff{ .cell = 7, .a = "4", .b = h64, .changes = &ch }, &.{});
}

test "zc merge: the record and its text (CM-06)" {
    const none = [_][]const u8{};
    try carries(r.Merge{ .cell = 7, .hash = h64, .applied = &.{"/w/a"}, .conflicts = &.{"/w/b"}, .refused = &none }, &.{});
}

test "zc recover: the record and its text (CM-06)" {
    try carries(r.Recover{ .cell = 7, .snapshot = h64, .files = 3, .bytes = 120 }, &.{});
    try carries(r.Recover{ .cell = 7, .files = 1, .bytes = 5 }, &.{});
}

test "zc replay: the record and its text (CM-06)" {
    try carries(r.Replay{ .cell = 7, .from = h64, .to = h64, .files = 2, .bytes = 64 }, &.{});
}

test "zc top: the record and its text (CM-08)" {
    const cells = [_]r.TopCell{
        .{ .id = 7, .parent = 0, .state = "running", .tokens_used = 120, .money_used = 33, .budget_left = .{ .tokens = 880, .money = 967 }, .wall_left_ms = 5000, .last_seq = 12, .last_kind = "model.call" },
        .{ .id = 8, .parent = 7, .state = "running", .tokens_used = 0, .money_used = 0, .budget_left = .{ .tokens = 0, .money = 0 }, .wall_left_ms = 4000, .last_seq = 2, .last_kind = "cell.start" },
    };
    try carries(r.Top{ .cells = &cells }, &.{});
}

test "zc stop: the record and its text (CM-06)" {
    try carries(r.Stop{ .cell = 7, .state = "stopping" }, &.{});
}

test "a failure: the record and its text (CM-04)" {
    try carries(r.Failure{ .@"error" = .{ .code = "not_found", .detail = "cell" } }, &.{});
}

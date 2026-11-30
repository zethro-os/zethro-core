//! The record of a merge and of a revert (04-ledger LB-05; 05-snapshots MV-02, MV-11).

const std = @import("std");
const rec = @import("merge_record.zig");
const t = std.testing;

const h1 = "1111111111111111111111111111111111111111111111111111111111111111";

test "a record reads back as written, in the order applied (MV-02)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const lines = [_]rec.Line{
        .{
            .tree = "/srv/p",
            .rel = "z",
            .before = .{},
            .after = .{ .kind = .regular, .mode = 0o644, .hash = h1 },
        },
        .{
            .tree = "/srv/p",
            .rel = "d/a",
            .before = .{ .kind = .regular, .mode = 0o600, .hash = h1 },
            .after = .{ .kind = .symlink, .mode = 0o777, .link = "z" },
        },
    };
    const got = try rec.parse(a, try rec.encode(a, &lines));
    try t.expectEqual(@as(usize, 2), got.len);
    try t.expectEqualStrings("z", got[0].rel);
    try t.expectEqual(rec.Kind.absent, got[0].before.kind);
    try t.expectEqual(@as(u16, 0o600), got[1].before.mode);
    try t.expectEqualStrings("z", got[1].after.link);
}

test "a record line that could steer a revert is refused (SC-01)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ok = "{\"tree\":\"/p\",\"rel\":\"x\"," ++
        "\"before\":{\"kind\":\"absent\"},\"after\":{\"kind\":\"dir\"}}\n";
    _ = try rec.parse(
        a,
        ok,
    );
    const bad = [_][]const u8{
        "{\"tree\":\"/p\",\"rel\":\"x\"," ++
            "\"before\":{\"kind\":\"absent\"},\"after\":{\"kind\":\"absent\"}}\n", // MV-16
        "{\"tree\":\"/p\",\"rel\":\"../x\"," ++
            "\"before\":{\"kind\":\"absent\"},\"after\":{\"kind\":\"dir\"}}\n",
        "{\"tree\":\"/p\",\"rel\":\"/x\"," ++
            "\"before\":{\"kind\":\"absent\"},\"after\":{\"kind\":\"dir\"}}\n",
        "{\"tree\":\"p\",\"rel\":\"x\"," ++
            "\"before\":{\"kind\":\"absent\"},\"after\":{\"kind\":\"dir\"}}\n",
        "{\"tree\":\"/p\",\"rel\":\"x\"," ++
            "\"before\":{\"kind\":\"regular\"},\"after\":{\"kind\":\"dir\"}}\n",
        "{\"tree\":\"/p\",\"rel\":\"x\"," ++
            "\"before\":{\"kind\":\"absent\"}," ++
            "\"after\":{\"kind\":\"regular\",\"mode\":2541,\"hash\":\"" ++ h1 ++ "\"}}\n",
        "{\"tree\":\"/p\",\"rel\":\"x\"," ++
            "\"before\":{\"kind\":\"fifo\"},\"after\":{\"kind\":\"dir\"}}\n",
        "{\"tree\":\"/p\",\"rel\":\"x\",\"extra\":1," ++
            "\"before\":{\"kind\":\"absent\"},\"after\":{\"kind\":\"dir\"}}\n",
    };
    for (bad) |b| try t.expectError(error.BadRecord, rec.parse(a, b));
}

test "the detail names the record, and a 0.9.0 approval names none (LB-05)" {
    const want: [32]u8 = @splat(0x11);
    try t.expectEqualSlices(u8, &want, &rec.detailRecord("approved record=" ++ h1).?);
    try t.expectEqualSlices(u8, &want, &rec.detailRecord("record=" ++ h1).?);
    try t.expect(rec.detailRecord("approved") == null);
    try t.expect(rec.detailRecord("approved record=zz") == null);
    var buf: [rec.detail_len]u8 = undefined;
    try t.expectEqualStrings("approved record=" ++ h1, rec.approveDetail(want, &buf));
}

test "a record line with no state after the merge is refused, on both sides (MV-16)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const before: rec.State = .{ .kind = .regular, .hash = h1 };
    const ln: rec.Line = .{ .tree = "/p", .rel = "x", .before = before, .after = .{} };
    try t.expect(!rec.valid(ln)); // `zc` checks each line of a revert so
    const bytes = try rec.encode(arena.allocator(), &.{ln});
    try t.expectError(error.BadRecord, rec.parse(arena.allocator(), bytes)); // the daemon so
}

//! The details of `cap.grant` and `cap.derive` (04-ledger LC-03).

const std = @import("std");
const cap = @import("capability.zig");
const entry = @import("cap_entry.zig");
const t = std.testing;

fn path(origin: cap.Origin, parent: ?cap.Ref) cap.Record {
    return .{
        .cell = .{ .host = 1, .id = 5 },
        .handle = 3,
        .type = .path,
        .resource = .{ .path = "/srv/project" },
        .rights = cap.RightSet.initOne(.read),
        .origin = origin,
        .parent = parent,
    };
}

test "a grant names the granting uid and the record's origin (LC-03)" {
    var buf: [256]u8 = undefined;
    for ([_]cap.Origin{ .profile, .runtime, .grant }, [_]u32{ 0, 0, 1000 }) |origin, uid| {
        const e = try entry.encode(path(origin, null), uid, &buf);
        try t.expectEqual(.cap_grant, e.kind);
        const got = try entry.decodeGranted(t.allocator, e.detail);
        try t.expectEqual(uid, got.uid);
        try t.expectEqual(origin, got.origin);
        try t.expectEqualStrings("/srv/project", got.grant.resource.path);
    }
}

test "a derived record is a cap.derive that names its source (LC-03)" {
    var buf: [256]u8 = undefined;
    const source = cap.Ref{ .cell = .{ .host = 1, .id = 4 }, .handle = 7 };
    const e = try entry.encode(path(.derived, source), 0, &buf);
    try t.expectEqual(.cap_derive, e.kind);
    const got = try entry.decodeDerived(t.allocator, e.detail);
    try t.expectEqual(@as(u64, 4), got.cell);
    try t.expectEqual(@as(u32, 7), got.handle);
    try t.expectEqualStrings("/srv/project", got.grant.resource.path);
    try t.expectError(error.GrantMalformed, entry.encode(path(.derived, null), 0, &buf));
}

test "a grant of a derived or unknown origin, or a short detail, is refused (LE-03)" {
    var buf: [256]u8 = undefined;
    const e = try entry.encode(path(.profile, null), 0, &buf);
    var bad: [256]u8 = undefined;
    @memcpy(bad[0..e.detail.len], e.detail);
    for ([_]u8{ @backingInt(cap.Origin.derived), 9 }) |origin| {
        bad[4] = origin;
        const got = entry.decodeGranted(t.allocator, bad[0..e.detail.len]);
        try t.expectError(error.GrantMalformed, got);
    }
    try t.expectError(error.GrantMalformed, entry.decodeGranted(t.allocator, bad[0..4]));
    try t.expectError(error.GrantMalformed, entry.decodeDerived(t.allocator, bad[0..11]));
}

test "a uid is named by a grant of `zc grant` and by no other (LC-03)" {
    var buf: [256]u8 = undefined;
    var bad: [256]u8 = undefined;
    const origins = [_]cap.Origin{ .profile, .runtime, .grant };
    for (origins, [_]u32{ 5, 5, 0 }) |origin, uid| {
        const e = try entry.encode(path(origin, null), uid, &buf);
        @memcpy(bad[0..e.detail.len], e.detail);
        const got = entry.decodeGranted(t.allocator, bad[0..e.detail.len]);
        try t.expectError(error.GrantMalformed, got);
    }
}

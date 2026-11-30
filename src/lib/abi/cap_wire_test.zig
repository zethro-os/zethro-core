//! The replayable form of a record (`cap_wire.zig`, 04-ledger CR-03, LE-02, LE-03). Split
//! from it for the file line budget (CS-04).

const std = @import("std");
const cap = @import("capability.zig");
const wire = @import("cap_wire.zig");

test "a path grant round-trips through encode and decode" {
    var buf: [256]u8 = undefined;
    const record = cap.Record{
        .cell = .{ .host = 1, .id = 1 },
        .handle = 3,
        .type = .path,
        .resource = .{ .path = "/srv/project" },
        .rights = cap.RightSet.initMany(&.{ .read, .write }),
        .origin = .profile,
        .strict = true,
    };
    const g = try wire.decode(std.testing.allocator, try wire.encode(record, &buf));
    try std.testing.expectEqual(cap.Type.path, g.type);
    try std.testing.expect(g.strict);
    try std.testing.expect(g.rights.eql(record.rights));
    try std.testing.expectEqualStrings("/srv/project", g.resource.path);
}

test "an exec grant round-trips its path, hash and args tag" {
    var buf: [256]u8 = undefined;
    var hash: [cap.hash_len]u8 = undefined;
    for (&hash, 0..) |*b, i| b.* = @intCast(i);
    const record = cap.Record{
        .cell = .{ .host = 1, .id = 1 },
        .handle = 2,
        .type = .exec,
        .resource = .{ .exec = .{ .path = "/usr/bin/git", .hash = hash, .args = .any } },
        .rights = cap.RightSet.initOne(.run),
        .origin = .profile,
    };
    const g = try wire.decode(std.testing.allocator, try wire.encode(record, &buf));
    try std.testing.expectEqual(cap.Type.exec, g.type);
    try std.testing.expectEqualStrings("/usr/bin/git", g.resource.exec.path);
    try std.testing.expectEqualSlices(u8, &hash, &g.resource.exec.hash);
    try std.testing.expect(g.resource.exec.args == .any);
}

test "a net grant round-trips its hosts, ports and protocols (06-network)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var buf: [512]u8 = undefined;
    const record = cap.Record{
        .cell = .{ .host = 1, .id = 1 },
        .handle = 4,
        .type = .net,
        .resource = .{ .net = .{ .hosts = &.{ "api.example.com", "192.0.2.0/24" }, .ports = &.{ 443, 8080 }, .protocols = &.{"tls"} } },
        .rights = cap.RightSet.initOne(.connect),
        .origin = .profile,
    };
    const g = try wire.decode(arena.allocator(), try wire.encode(record, &buf));
    try std.testing.expectEqual(cap.Type.net, g.type);
    try std.testing.expect(g.rights.contains(.connect));
    try std.testing.expectEqual(@as(usize, 2), g.resource.net.hosts.len);
    try std.testing.expectEqualStrings("192.0.2.0/24", g.resource.net.hosts[1]);
    try std.testing.expectEqual(@as(u16, 8080), g.resource.net.ports[1]);
    try std.testing.expectEqualStrings("tls", g.resource.net.protocols[0]);
}

test "a budget grant round-trips its amounts (03-capabilities sec. 11)" {
    var buf: [128]u8 = undefined;
    const record = cap.Record{
        .cell = .{ .host = 1, .id = 1 },
        .handle = 8,
        .type = .budget,
        .resource = .{ .budget = .{ .cpu_ns = 1, .memory_bytes = 2, .wall_ns = 3, .tokens = 1000, .money = 42, .net_bytes = 4096 } },
        .rights = cap.RightSet.initMany(&.{ .consume, .allocate }),
        .origin = .profile,
    };
    const g = try wire.decode(std.testing.allocator, try wire.encode(record, &buf));
    try std.testing.expectEqual(cap.Type.budget, g.type);
    try std.testing.expectEqual(@as(u64, 1000), g.resource.budget.tokens);
    try std.testing.expectEqual(@as(u64, 42), g.resource.budget.money);
    try std.testing.expectEqual(@as(?u64, 4096), g.resource.budget.net_bytes);
}

test "a model grant round-trips its roles and budget handle (08-models MM-01)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var buf: [128]u8 = undefined;
    const record = cap.Record{
        .cell = .{ .host = 1, .id = 1 },
        .handle = 9,
        .type = .model,
        .resource = .{ .model = .{ .roles = &.{ "coder", "planner" }, .budget_handle = 8 } },
        .rights = cap.RightSet.initOne(.call),
        .origin = .profile,
    };
    const g = try wire.decode(arena.allocator(), try wire.encode(record, &buf));
    try std.testing.expectEqual(cap.Type.model, g.type);
    try std.testing.expect(g.rights.contains(.call));
    try std.testing.expectEqual(@as(u32, 8), g.resource.model.budget_handle);
    try std.testing.expectEqual(@as(usize, 2), g.resource.model.roles.len);
    try std.testing.expectEqualStrings("planner", g.resource.model.roles[1]);
}

test "a secret grant round-trips its name only (03-capabilities SE-03)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var buf: [128]u8 = undefined;
    const record = cap.Record{
        .cell = .{ .host = 1, .id = 1 },
        .handle = 7,
        .type = .secret,
        .resource = .{ .secret = "registry-token" },
        .rights = cap.RightSet.initMany(&.{ .fd, .proxy }),
        .origin = .profile,
    };
    const g = try wire.decode(arena.allocator(), try wire.encode(record, &buf));
    try std.testing.expectEqual(cap.Type.secret, g.type);
    try std.testing.expect(g.rights.contains(.fd) and g.rights.contains(.proxy));
    try std.testing.expectEqualStrings("registry-token", g.resource.secret);
}

test "a spawn grant round-trips its ceiling (02-cells DL-14)" {
    var buf: [64]u8 = undefined;
    const rec = cap.Record{ .cell = .{ .host = 1, .id = 1 }, .handle = 2, .type = .spawn, .resource = .{ .spawn = .{ .depth = 2, .count = 3 } }, .rights = cap.RightSet.initOne(.create), .origin = .profile };
    const bytes = try wire.encode(rec, &buf);
    const g = try wire.decode(std.testing.allocator, bytes);
    try std.testing.expectEqual(@as(u8, 2), g.resource.spawn.depth);
    try std.testing.expectEqual(@as(u8, 3), g.resource.spawn.count);
    try std.testing.expect(g.rights.contains(.create));
    try std.testing.expectError(error.GrantMalformed, wire.decode(std.testing.allocator, bytes[0 .. bytes.len - 1]));
}

test "a ledger grant round-trips its selector as one byte (02-cells DL-28)" {
    var buf: [64]u8 = undefined;
    for ([_]cap.LedgerStream{ .own, .descendants }, [_]u8{ 0, 1 }) |sel, byte| {
        const rec = cap.Record{ .cell = .{ .host = 1, .id = 1 }, .handle = 5, .type = .ledger, .resource = .{ .ledger = sel }, .rights = cap.RightSet.initOne(.read), .origin = .runtime };
        const bytes = try wire.encode(rec, &buf);
        try std.testing.expectEqual(@as(usize, 5), bytes.len);
        try std.testing.expectEqual(byte, bytes[4]);
        try std.testing.expectEqual(sel, (try wire.decode(std.testing.allocator, bytes)).resource.ledger);
    }
}

test "an exec grant keeps its argument prefixes, which a fork is held to (KV-04, PZ-01)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var buf: [256]u8 = undefined;
    const want: []const []const []const u8 = &.{ &.{ "git", "status" }, &.{}, &.{"make"} };
    const record = cap.Record{
        .cell = .{ .host = 1, .id = 1 },
        .handle = 2,
        .type = .exec,
        .resource = .{ .exec = .{ .path = "/usr/bin/git", .hash = @splat(1), .args = .{
            .prefixes = want,
        } } },
        .rights = cap.RightSet.initOne(.run),
        .origin = .profile,
    };
    const got = try wire.decode(arena.allocator(), try wire.encode(record, &buf));
    try std.testing.expectEqualDeep(want, got.resource.exec.args.prefixes);
    try std.testing.expect(cap.argPolicySubset(got.resource.exec.args, .{ .prefixes = want }));
}

test "a record with a right of no meaning, a strict above 1 or bytes left over is refused (LE-03)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kinds = [_]struct { type: cap.Type, resource: cap.Resource }{
        .{ .type = .exec, .resource = .{ .exec = .{ .path = "/x", .hash = @splat(2), .args = .any } } },
        .{ .type = .net, .resource = .{ .net = .{ .hosts = &.{"a.example"}, .ports = &.{443}, .protocols = &.{"tls"} } } },
        .{ .type = .budget, .resource = .{ .budget = .{ .tokens = 1 } } },
        .{ .type = .model, .resource = .{ .model = .{ .roles = &.{"coder"}, .budget_handle = 1 } } },
    };
    for (kinds) |k| {
        var buf: [256]u8 = undefined;
        const rights = cap.rightsOf(k.type);
        const rec = cap.Record{ .cell = .{ .host = 1, .id = 1 }, .handle = 1, .type = k.type, .resource = k.resource, .rights = rights, .origin = .profile };
        const n = (try wire.encode(rec, &buf)).len;
        buf[n] = 0;
        try std.testing.expectError(error.GrantMalformed, wire.decode(a, buf[0 .. n + 1]));
        buf[3] = 2;
        try std.testing.expectError(error.GrantMalformed, wire.decode(a, buf[0..n]));
        buf[3] = 0;
        buf[2] |= 0x80; // a bit no right has
        try std.testing.expectError(error.GrantMalformed, wire.decode(a, buf[0..n]));
    }
}

//! Tests of the profile validator (C03.1): well-formed profiles validate, every invalid
//! case of the schema's test set is refused with its line, and the validator never crashes
//! on arbitrary bytes (a fuzz test from a fixed seed).

const std = @import("std");
const testing = std.testing;
const p = @import("profile.zig");

// A 64-digit lower-case hex SHA-256 for the tests.
const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn expectOk(src: [:0]const u8) !void {
    const r = try p.validate(testing.allocator, src);
    if (r != .ok) {
        std.debug.print("expected ok, refused at line {d}: {s}\n", .{ r.refused.line, r.refused.reason });
        return error.TestUnexpectedResult;
    }
}

fn expectRefusedAt(src: [:0]const u8, line: usize) !void {
    const r = try p.validate(testing.allocator, src);
    switch (r) {
        .ok => {
            std.debug.print("expected a refusal at line {d}, got ok\n", .{line});
            return error.TestUnexpectedResult;
        },
        .refused => |ref| {
            if (ref.line != line) {
                std.debug.print("expected refusal at line {d}, got line {d}: {s}\n", .{ line, ref.line, ref.reason });
                return error.TestUnexpectedResult;
            }
        },
    }
}

test "a well-formed profile validates" {
    try expectOk(".{ .version = 1, .name = \"example\", .command = .{\"/usr/bin/sh\"}, .exec = .{ .{ .path = \"/usr/bin/sh\", .sha256 = \"" ++ sha ++ "\", .args = .any } } }");
}

test "a fuller profile validates" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "coder",
        \\    .command = .{ "/usr/bin/git", "status" },
        \\    .paths = .{
        \\        .{ .tree = "/srv/project", .rights = .{ .read, .write }, .strict = false },
        \\    },
        \\    .exec = .{
        \\        .{ .path = "/usr/bin/git", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .{ .prefixes = .{.{"status"}} } },
        \\    },
        \\    .budget = .{ .cpu_s = 3600, .memory_mib = 4096, .wall_s = 7200, .net_bytes = null },
        \\    .processes = 512,
        \\    .capture_interval = 60,
        \\    .env = .{ .{ "LANG", "C.UTF-8" } },
        \\}
    ;
    try expectOk(src);
}

test "unknown field is refused at its line" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .exec = .{ .{ .path = "/a", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\    .bogus = 1,
        \\}
    ;
    try expectRefusedAt(src, 6);
}

test "a duplicate field is refused (SP-02; ZonGen catches it at the first occurrence)" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .exec = .{ .{ .path = "/a", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\    .name = "y",
        \\}
    ;
    try expectRefusedAt(src, 3);
}

test "version other than 1 is refused" {
    const src =
        \\.{
        \\    .version = 2,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .exec = .{ .{ .path = "/a", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\}
    ;
    try expectRefusedAt(src, 2);
}

test "a non-LDH name is refused at its line" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "bad name",
        \\    .command = .{"/a"},
        \\    .exec = .{ .{ .path = "/a", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\}
    ;
    try expectRefusedAt(src, 3);
}

test "command[0] without an exec capability is refused" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/usr/bin/other"},
        \\    .exec = .{ .{ .path = "/a", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\}
    ;
    try expectRefusedAt(src, 4);
}

test "a short sha256 is refused at its line" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .exec = .{
        \\        .{ .path = "/a", .sha256 = "abc", .args = .any },
        \\    },
        \\}
    ;
    try expectRefusedAt(src, 6);
}

test "a non-canonical path is refused at its line" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .exec = .{ .{ .path = "/a", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\    .paths = .{
        \\        .{ .tree = "/srv/../etc", .rights = .{.read} },
        \\    },
        \\}
    ;
    try expectRefusedAt(src, 7);
}

test "processes out of range is refused" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .exec = .{ .{ .path = "/a", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\    .processes = 8,
        \\}
    ;
    try expectRefusedAt(src, 6);
}

test "exec_rate out of range is refused (LX-13)" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .exec = .{ .{ .path = "/a", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\    .exec_rate = 0,
        \\}
    ;
    try expectRefusedAt(src, 6);
}

test "refused_rate is read, null when absent, 1 to 65,536 (BU-05)" {
    const head = ".{ .version = 1, .name = \"x\", .command = .{\"/a\"}, " ++
        ".exec = .{ .{ .path = \"/a\", .sha256 = \"" ++ sha ++ "\", .args = .any } }";
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(@as(?u32, null), (try p.parse(a, a, head ++ " }")).refused_rate);
    const set = try p.parse(a, a, head ++ ", .refused_rate = 64 }");
    try testing.expectEqual(@as(?u32, 64), set.refused_rate);
    try expectOk(head ++ ", .refused_rate = 65536 }");
    try expectRefusedAt(head ++ ", .refused_rate = 0 }", 1);
    try expectRefusedAt(head ++ ", .refused_rate = 65537 }", 1);
}

test "an exec entry without sha256 is refused at its line, unless fill_hashes (EX-07)" {
    const bare = ".{ .version = 1, .name = \"x\", .command = .{\"/a\"},\n" ++
        "    .exec = .{ .{ .path = \"/a\", .args = .any } }";
    try expectRefusedAt(bare ++ " }", 2);
    try expectOk(bare ++ ", .fill_hashes = true }");
    try expectRefusedAt(bare ++ ", .fill_hashes = false }", 2);
    try expectRefusedAt(bare ++ ", .fill_hashes = 1 }", 2);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const filled = try p.parse(a, a, bare ++ ", .fill_hashes = true }");
    try testing.expect(filled.fill_hashes and filled.exec[0].sha256 == null);
}

test "memfd_exec is a boolean, false when absent (EX-09)" {
    const head = ".{ .version = 1, .name = \"x\", .command = .{\"/a\"}, " ++
        ".exec = .{ .{ .path = \"/a\", .sha256 = \"" ++ sha ++ "\", .args = .any } }";
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expect(!(try p.parse(a, a, head ++ " }")).memfd_exec);
    try testing.expect((try p.parse(a, a, head ++ ", .memfd_exec = true }")).memfd_exec);
    try expectRefusedAt(head ++ ", .memfd_exec = 1 }", 1);
}

test "invalid ZON is refused at its line" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = = "x",
        \\}
    ;
    try expectRefusedAt(src, 3);
}

test "a missing required field is refused" {
    try expectRefusedAt(".{ .version = 1, .name = \"x\" }", 1);
}

test "a well-formed net capability validates (06-network sec. 2)" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "netcell",
        \\    .command = .{"/usr/bin/curl"},
        \\    .exec = .{ .{ .path = "/usr/bin/curl", .sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", .args = .any } },
        \\    .net = .{
        \\        .{ .hosts = .{ "api.example.com", "*.npmjs.org", "192.0.2.0/24", "2001:db8::/32" }, .ports = .{ 443, 8080 }, .protocols = .{"tls"}, .rights = .{"connect"} },
        \\    },
        \\}
    ;
    try expectOk(src);
}

test "a net host with an nft metacharacter is refused (NF-05 injection guard)" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .net = .{
        \\        .{ .hosts = .{ "192.0.2.0/24}; add rule inet zcore filter accept" }, .ports = .{443}, .protocols = .{"tcp"}, .rights = .{"connect"} },
        \\    },
        \\}
    ;
    try expectRefusedAt(src, 6);
}

test "a net host with host bits set is refused (not a canonical prefix)" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .net = .{ .{ .hosts = .{"192.0.2.5/24"}, .ports = .{443}, .protocols = .{"tcp"}, .rights = .{"connect"} } },
        \\}
    ;
    try expectRefusedAt(src, 5);
}

test "an unknown net protocol is refused" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .net = .{ .{ .hosts = .{"192.0.2.0/24"}, .ports = .{443}, .protocols = .{"udp"}, .rights = .{"connect"} } },
        \\}
    ;
    try expectRefusedAt(src, 5);
}

test "a port out of range is refused" {
    const src =
        \\.{
        \\    .version = 1,
        \\    .name = "x",
        \\    .command = .{"/a"},
        \\    .net = .{ .{ .hosts = .{"192.0.2.0/24"}, .ports = .{0}, .protocols = .{"tcp"}, .rights = .{"connect"} } },
        \\}
    ;
    try expectRefusedAt(src, 5);
}

test "the validator never crashes on arbitrary bytes (fuzz, fixed seed)" {
    var prng = std.Random.DefaultPrng.init(0x7a37_c0de_1234_5678);
    const rand = prng.random();
    const valid = ".{ .version = 1, .name = \"x\", .command = .{\"/a\"}, .exec = .{ .{ .path = \"/a\", .sha256 = \"" ++ sha ++ "\", .args = .any } } }";

    var round: usize = 0;
    while (round < 2000) : (round += 1) {
        const len = rand.intRangeAtMost(usize, 0, 512);
        const buf = try testing.allocator.allocSentinel(u8, len, 0);
        defer testing.allocator.free(buf);
        if (round % 2 == 0) {
            for (buf) |*b| b.* = rand.int(u8);
        } else {
            for (buf, 0..) |*b, i| b.* = if (i < valid.len) valid[i] else rand.int(u8);
            var flips: usize = rand.intRangeAtMost(usize, 1, 8);
            while (flips > 0 and buf.len > 0) : (flips -= 1) buf[rand.intRangeLessThan(usize, 0, buf.len)] = rand.int(u8);
        }
        _ = p.validate(testing.allocator, buf) catch |err| switch (err) {
            error.OutOfMemory => return err,
        };
    }
}

test "write_mib is read, null when absent, 1 to 1,048,576 (FV-09)" {
    const head = ".{ .version = 1, .name = \"x\", .command = .{\"/a\"}, " ++
        ".exec = .{ .{ .path = \"/a\", .sha256 = \"" ++ sha ++ "\", .args = .any } }";
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(@as(?u32, null), (try p.parse(a, a, head ++ " }")).write_mib);
    const set = try p.parse(a, a, head ++ ", .write_mib = 64 }");
    try testing.expectEqual(@as(?u32, 64), set.write_mib);
    for ([_][:0]const u8{ ", .write_mib = 0 }", ", .write_mib = 1048577 }" }) |tail| {
        var buf: [512]u8 = undefined;
        const src = try std.fmt.bufPrintSentinel(&buf, "{s}{s}", .{ head, tail }, 0);
        const got = try p.validate(a, src);
        try testing.expect(got == .refused);
    }
}

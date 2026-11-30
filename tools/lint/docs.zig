//! Document checks of form: 1 ASCII, 2 table columns, 7 line length, 12 size letters
//! (evidence/C01.1.md sec. 4, made part of the lint tool by 11-packaging DR-03).

const std = @import("std");
const lint = @import("repo.zig");
const Repo = lint.Repo;
const Report = lint.Report;
const Error = lint.Error;

/// Check 1: every own file is plain ASCII (PROCESS rule 9).
pub fn ascii(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            for (line) |c| {
                if (c < 0x80) continue;
                try r.add(f.path, lines.n, "check 1", "byte 0x{x:0>2} is not ASCII", .{c});
                break;
            }
        }
    }
}

/// Check 2: every row of a table in a chapter has its table's column count.
pub fn tables(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!lint.isChapter(f.path)) continue;
        var lines: lint.Lines = .init(f.text);
        var columns: ?usize = null;
        while (lines.next()) |line| {
            if (line.len == 0 or line[0] != '|') {
                columns = null;
                continue;
            }
            const n = std.mem.countScalar(u8, line, '|');
            const want = columns orelse n;
            columns = want;
            if (n != want) try r.add(f.path, lines.n, "check 2", "{d} bars, the table has {d}", .{ n, want });
        }
    }
}

/// Check 7: prose lines of a chapter are at most 92 characters; table rows are exempt.
pub fn lineLength(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!lint.isChapter(f.path)) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            if (line.len <= 92 or line[0] == '|') continue;
            try r.add(f.path, lines.n, "check 7", "{d} characters, at most 92", .{line.len});
        }
    }
}

/// Check 12: no size letter or size column in the chapters or the evidence (PROCESS rule
/// 14: sizes are reported in the session only).
pub fn sizes(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!lint.isChapter(f.path) and !std.mem.startsWith(u8, f.path, "evidence/")) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            if (try hasSize(r.arena, line)) try r.add(f.path, lines.n, "check 12", "size letter or size column", .{});
        }
    }
}

fn hasSize(arena: std.mem.Allocator, line: []const u8) Error!bool {
    if (line.len >= 6 and std.mem.startsWith(u8, line, "Size ") and isSizeLetter(line[5..6])) return true;
    if (std.mem.indexOf(u8, line, "| Size |") != null) return true;
    const c = try lint.cells(arena, line);
    return c.len >= 3 and isIncrement(c[0]) and isSizeLetter(c[2]);
}

fn isSizeLetter(s: []const u8) bool {
    return s.len == 1 and std.mem.indexOfScalar(u8, "SML", s[0]) != null;
}

/// `Cnn.n`: an increment of the plan (PL-01).
pub fn isIncrement(s: []const u8) bool {
    if (s.len < 5 or s[0] != 'C' or s[3] != '.') return false;
    if (!std.ascii.isDigit(s[1]) or !std.ascii.isDigit(s[2])) return false;
    for (s[4..]) |c| {
        if (!std.ascii.isDigit(c)) return false;
    }
    return true;
}

const count = lint.countFindings;

test "check 1 finds a non-ASCII byte" {
    try std.testing.expectEqual(@as(usize, 1), try count(ascii, &.{
        .{ .path = "src/a.zig", .text = "// caf\xc3\xa9\n" },
    }, "check 1"));
    try std.testing.expectEqual(@as(usize, 0), try count(ascii, &.{
        .{ .path = "src/a.zig", .text = "// cafe\n" },
    }, "check 1"));
}

test "check 2 finds a row with a wrong column count" {
    const seeded = "| a | b |\n|---|---|\n| 1 | 2 | 3 |\n\n| x |\n|---|\n";
    try std.testing.expectEqual(@as(usize, 1), try count(tables, &.{
        .{ .path = "docs/spec/01-x.md", .text = seeded },
    }, "check 2"));
    try std.testing.expectEqual(@as(usize, 0), try count(tables, &.{
        .{ .path = "docs/spec/01-x.md", .text = "| a | b |\n|---|---|\n| 1 | 2 |\n" },
    }, "check 2"));
}

test "check 7 finds a long prose line in a chapter only" {
    const long = lint.repeat("x", 93) ++ "\n";
    try std.testing.expectEqual(@as(usize, 1), try count(lineLength, &.{
        .{ .path = "docs/execution_plan.md", .text = long },
    }, "check 7"));
    try std.testing.expectEqual(@as(usize, 0), try count(lineLength, &.{
        .{ .path = "docs/spec/01-x.md", .text = "| " ++ lint.repeat("x", 200) ++ " |\n" ++ lint.repeat("x", 92) },
        .{ .path = "README.md", .text = long },
    }, "check 7"));
}

test "check 12 finds size letters and size columns" {
    const seeded =
        \\| C02.1 | Build skeleton | M | planned |
        \\Size L.
        \\| Increment | Size |
        \\
    ;
    try std.testing.expectEqual(@as(usize, 3), try count(sizes, &.{
        .{ .path = "evidence/C02.1.md", .text = seeded },
    }, "check 12"));
    try std.testing.expectEqual(@as(usize, 0), try count(sizes, &.{
        .{ .path = "docs/execution_plan.md", .text = "| C02.1 | Build | 0.1 | planned |\n" },
        .{ .path = "docs/REQUIREMENTS.md", .text = "| R-PIPE-01 | Text | M | 0.1 |\n" },
    }, "check 12"));
}

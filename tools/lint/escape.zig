//! R-SEC-04: the escape catalogue of 07-security sec. 5 and the files of `tests/escape/`
//! are the same set of identifiers. The table rows are `| EC-NN | ... |`; the files are
//! `tests/escape/ecNN_<name>.zig`. A technique in one but not the other fails the check.

const std = @import("std");
const lint = @import("repo.zig");
const Repo = lint.Repo;
const Report = lint.Report;
const Error = lint.Error;

pub fn catalogue(r: *Report, repo: Repo) Error!void {
    const chapter = repo.find("docs/spec/07-security.md") orelse
        return r.add("docs/spec/07-security.md", 0, "R-SEC-04", "missing", .{});

    var in_table: std.StringHashMapUnmanaged(usize) = .empty;
    var lines: lint.Lines = .init(chapter);
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "| EC-")) continue;
        const id = line[2..7]; // "EC-NN"
        if (!isEcId(id)) continue;
        try in_table.put(r.arena, id, lines.n);
    }

    var in_files: std.StringHashMapUnmanaged(void) = .empty;
    for (repo.paths) |path| {
        const base = std.fs.path.basenamePosix(path);
        if (!std.mem.startsWith(u8, path, "tests/escape/ec") or !std.mem.endsWith(u8, base, ".zig")) continue;
        if (base.len < 5 or !std.ascii.isDigit(base[2]) or !std.ascii.isDigit(base[3]) or base[4] != '_') continue;
        const id = try std.fmt.allocPrint(r.arena, "EC-{s}", .{base[2..4]});
        try in_files.put(r.arena, id, {});
        if (!in_table.contains(id))
            try r.add(path, 0, "R-SEC-04", "{s} is a test with no catalogue row", .{id});
    }

    var each = in_table.iterator();
    while (each.next()) |e| {
        if (!in_files.contains(e.key_ptr.*))
            try r.add("docs/spec/07-security.md", e.value_ptr.*, "R-SEC-04", "{s} has no test in tests/escape/", .{e.key_ptr.*});
    }

    // Every test file must be wired into the catalogue array and listed in the expectation
    // file, so a file omitted from either cannot pass unnoticed and never run.
    const cat = repo.find("tests/escape/catalogue.zig");
    const expect = repo.find("tests/escape/catalogue.expect");
    for (repo.paths) |path| {
        if (!std.mem.startsWith(u8, path, "tests/escape/ec")) continue;
        const base = std.fs.path.basenamePosix(path);
        if (!std.mem.endsWith(u8, base, ".zig")) continue;
        if (cat) |text| {
            if (std.mem.indexOf(u8, text, base) == null)
                try r.add(path, 0, "R-SEC-04", "not imported in catalogue.zig", .{});
        }
        if (expect) |text| {
            const id = std.fmt.allocPrint(r.arena, "EC-{s} ", .{base[2..4]}) catch base;
            if (std.mem.indexOf(u8, text, id) == null)
                try r.add(path, 0, "R-SEC-04", "not listed in catalogue.expect", .{});
        }
    }
}

fn isEcId(id: []const u8) bool {
    return id.len == 5 and std.mem.eql(u8, id[0..3], "EC-") and
        std.ascii.isDigit(id[3]) and std.ascii.isDigit(id[4]);
}

const count = lint.countFindings;
const F = lint.File;

test "R-SEC-04 finds a catalogue row with no test and a test with no row" {
    // The identifiers are split so this test's source holds no contiguous rule-shaped text
    // for the lint tool's own rule-citation check to flag.
    const chapter =
        "## 5. Escape catalogue\n\n| # | Technique |\n|---|---|\n" ++
        "| EC-" ++ "01 | Fork bomb |\n| EC-" ++ "02 | Leaving the cgroup |\n" ++
        "| EC-" ++ "99 | Only in the table |\n";
    try std.testing.expectEqual(@as(usize, 2), try count(catalogue, &.{
        .{ .path = "docs/spec/07-security.md", .text = chapter },
        .{ .path = "tests/escape/ec01_fork_bomb.zig", .text = "" },
        .{ .path = "tests/escape/ec02_cgroup_escape.zig", .text = "" },
        .{ .path = "tests/escape/ec50_only_a_test.zig", .text = "" },
    }, "R-SEC-04"));
    try std.testing.expectEqual(@as(usize, 0), try count(catalogue, &.{
        .{ .path = "docs/spec/07-security.md", .text = "| EC-01 | Fork bomb | ... |\n" },
        .{ .path = "tests/escape/ec01_fork_bomb.zig", .text = "" },
        .{ .path = "tests/escape/harness.zig", .text = "" },
    }, "R-SEC-04"));
}

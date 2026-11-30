//! Document checks of identifiers: 3 requirement IDs defined, 4 rule IDs defined once,
//! 5 rule IDs cited are defined, 6 requirements closed once, 10 status rows equal entries,
//! 11 heritage chapters exist; and the unreferenced rule IDs of R-DOC-01 (11-packaging
//! DR-02). Checks 3 and 5 also read the code: a cited ID that no document defines fails
//! `zig build check`; a defined ID that nothing cites fails `zig build release`.

const std = @import("std");
const lint = @import("repo.zig");
const Repo = lint.Repo;
const Report = lint.Report;
const Error = lint.Error;
const docs = @import("docs.zig");

/// Check 3: every requirement, decision, source, limit and risk ID cited in a chapter or in
/// code is a row of `docs/REQUIREMENTS.md`.
pub fn reqDefined(r: *Report, repo: Repo) Error!void {
    const req = repo.find("docs/REQUIREMENTS.md") orelse
        return r.add("docs/REQUIREMENTS.md", 0, "check 3", "missing", .{});
    var defs: std.StringHashMapUnmanaged([]const u8) = .empty;
    try requirementRows(r.arena, req, &defs);
    for (repo.files) |f| {
        if (!lint.isChapter(f.path) and !lint.isCode(f.path)) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            for (0..line.len) |i| {
                const id = lint.reqIdAt(line, i) orelse continue;
                if (!defs.contains(id)) try r.add(f.path, lines.n, "check 3", "{s} is not defined", .{id});
            }
        }
    }
}

/// Check 4: no rule ID is defined twice across the chapters and `docs/STANDARD.md`.
pub fn ruleOnce(r: *Report, repo: Repo) Error!void {
    var defs: std.StringHashMapUnmanaged(void) = .empty;
    for (repo.files) |f| {
        if (!definesRules(f.path, true)) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            const id = ruleDefAt(line) orelse continue;
            const seen = try defs.getOrPut(r.arena, id);
            if (seen.found_existing) try r.add(f.path, lines.n, "check 4", "{s} is defined twice", .{id});
        }
    }
}

/// Check 5: every rule ID cited in a chapter or in code is defined; heritage citations,
/// `heritage NN XX-NN`, name the kernel's rules and are exempt.
pub fn ruleDefined(r: *Report, repo: Repo) Error!void {
    const defs = try ruleDefs(r.arena, repo, true);
    for (repo.files) |f| {
        if (!lint.isChapter(f.path) and !lint.isCode(f.path)) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            for (0..line.len) |i| {
                const id = lint.ruleIdAt(line, i) orelse continue;
                if (defs.contains(id) or lint.isHeritageCitation(line, i)) continue;
                try r.add(f.path, lines.n, "check 5", "{s} is not defined", .{id});
            }
        }
    }
}

/// Check 6: every requirement of a release before 2.0 is closed by exactly one increment
/// of the plan (PL-07).
pub fn closedOnce(r: *Report, repo: Repo) Error!void {
    const req = repo.find("docs/REQUIREMENTS.md") orelse
        return r.add("docs/REQUIREMENTS.md", 0, "check 6", "missing", .{});
    const plan = repo.find("docs/execution_plan.md") orelse
        return r.add("docs/execution_plan.md", 0, "check 6", "missing", .{});
    // A **Closes:** list may wrap over lines; it ends at the next bold mark or table bar.
    const flat = try r.arena.dupe(u8, plan);
    std.mem.replaceScalar(u8, flat, '\n', ' ');
    var closed: std.StringHashMapUnmanaged(usize) = .empty;
    var it = std.mem.splitSequence(u8, flat, "**Closes:**");
    _ = it.next();
    while (it.next()) |rest| {
        const list = rest[0 .. std.mem.indexOfAny(u8, rest, "*|") orelse rest.len];
        for (0..list.len) |i| {
            const id = lint.reqIdAt(list, i) orelse continue;
            if (id[0] != 'R') continue;
            const n = try closed.getOrPutValue(r.arena, id, 0);
            n.value_ptr.* += 1;
        }
    }
    var rows: std.StringHashMapUnmanaged([]const u8) = .empty;
    try requirementRows(r.arena, req, &rows);
    var each = rows.iterator();
    while (each.next()) |e| {
        if (e.key_ptr.*[0] != 'R' or std.mem.eql(u8, e.value_ptr.*, "2.0")) continue;
        const n = closed.get(e.key_ptr.*) orelse 0;
        if (n != 1) try r.add("docs/execution_plan.md", 0, "check 6", "{s} closed {d} times", .{ e.key_ptr.*, n });
    }
}

/// Check 10: the status rows of the plan name the increment entries, in order.
pub fn statusRows(r: *Report, repo: Repo) Error!void {
    const plan = repo.find("docs/execution_plan.md") orelse
        return r.add("docs/execution_plan.md", 0, "check 10", "missing", .{});
    var rows: std.ArrayList([]const u8) = .empty;
    var entries: std.ArrayList([]const u8) = .empty;
    var lines: lint.Lines = .init(plan);
    while (lines.next()) |line| {
        const c = try lint.cells(r.arena, line);
        if (c.len > 0 and docs.isIncrement(c[0])) try rows.append(r.arena, c[0]);
        if (!std.mem.startsWith(u8, line, "### ")) continue;
        const word = line[4 .. std.mem.indexOfScalarPos(u8, line, 4, ' ') orelse line.len];
        if (docs.isIncrement(word)) try entries.append(r.arena, word);
    }
    for (0..@max(rows.items.len, entries.items.len)) |i| {
        const a = if (i < rows.items.len) rows.items[i] else "none";
        const b = if (i < entries.items.len) entries.items[i] else "none";
        if (std.mem.eql(u8, a, b)) continue;
        return r.add("docs/execution_plan.md", 0, "check 10", "status row {s}, entry {s}", .{ a, b });
    }
}

/// Check 11: every heritage chapter cited in a chapter exists under `heritage/kernel-spec/`.
pub fn heritage(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        if (!lint.isChapter(f.path)) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            var it = std.mem.splitSequence(u8, line, "heritage ");
            _ = it.next();
            while (it.next()) |rest| {
                if (rest.len < 2 or !std.ascii.isDigit(rest[0]) or !std.ascii.isDigit(rest[1])) continue;
                if (rest.len > 2 and lint.isWordByte(rest[2])) continue;
                const prefix = try std.fmt.allocPrint(r.arena, "heritage/kernel-spec/{s}-", .{rest[0..2]});
                if (!hasPathPrefix(repo, prefix))
                    try r.add(f.path, lines.n, "check 11", "heritage {s} does not exist", .{rest[0..2]});
            }
        }
    }
}

/// R-DOC-01 at release: every rule ID a chapter or the plan defines is cited by a file
/// under `src/`, `tests/`, `tools/`, `profiles/` or `evidence/` (DR-02).
pub fn uncited(r: *Report, repo: Repo) Error!void {
    var cited: std.StringHashMapUnmanaged(void) = .empty;
    for (repo.files) |f| {
        if (!citesRules(f.path)) continue;
        for (0..f.text.len) |i| {
            if (lint.ruleIdAt(f.text, i)) |id| try cited.put(r.arena, id, {});
        }
    }
    for (repo.files) |f| {
        if (!definesRules(f.path, false)) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            const id = ruleDefAt(line) orelse continue;
            if (!cited.contains(id)) try r.add(f.path, lines.n, "R-DOC-01", "{s} is cited nowhere", .{id});
        }
    }
}

/// The rows `| ID | ... |` of the requirements, with the release cell of each.
fn requirementRows(
    arena: std.mem.Allocator,
    text: []const u8,
    rows: *std.StringHashMapUnmanaged([]const u8),
) Error!void {
    var lines: lint.Lines = .init(text);
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "| ")) continue;
        const id = lint.reqIdAt(line, 2) orelse continue;
        const c = try lint.cells(arena, line);
        try rows.put(arena, id, if (c.len > 3) c[3] else "");
    }
}

/// The rule ID a table row `| XX-NN | ...` defines.
fn ruleDefAt(line: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, line, "| ")) return null;
    const id = lint.ruleIdAt(line, 2) orelse return null;
    return if (std.mem.startsWith(u8, line[7..], " |")) id else null;
}

fn ruleDefs(arena: std.mem.Allocator, repo: Repo, standard: bool) Error!std.StringHashMapUnmanaged(void) {
    var defs: std.StringHashMapUnmanaged(void) = .empty;
    for (repo.files) |f| {
        if (!definesRules(f.path, standard)) continue;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            if (ruleDefAt(line)) |id| try defs.put(arena, id, {});
        }
    }
    return defs;
}

fn definesRules(path: []const u8, standard: bool) bool {
    return lint.isChapter(path) or (standard and std.mem.eql(u8, path, "docs/STANDARD.md"));
}

fn citesRules(path: []const u8) bool {
    for ([_][]const u8{ "src/", "tests/", "tools/", "profiles/", "evidence/" }) |dir| {
        if (std.mem.startsWith(u8, path, dir)) return true;
    }
    return false;
}

fn hasPathPrefix(repo: Repo, prefix: []const u8) bool {
    for (repo.paths) |p| {
        if (std.mem.startsWith(u8, p, prefix)) return true;
    }
    return false;
}

const count = lint.countFindings;

const requirements =
    \\| ID | Statement | Pri | Rel |
    \\|---|---|---|---|
    \\| R-PIPE-01 | Builds. | M | 0.1 |
    \\| R-DOC-01 | Current. | M | 0.1 |
    \\| R-MDL-05 | Later. | C | 2.0 |
    \\| D-12 | Zig. | x | x |
    \\
;

test "check 3 finds an undefined requirement ID in a chapter and in code" {
    const undefined_id = "R-" ++ "PIPE-99";
    try std.testing.expectEqual(@as(usize, 2), try count(reqDefined, &.{
        .{ .path = "docs/REQUIREMENTS.md", .text = requirements },
        .{ .path = "docs/spec/01-x.md", .text = "R-PIPE-01, D-12, " ++ undefined_id },
        .{ .path = "src/a.zig", .text = "// " ++ undefined_id ++ "\n" },
        .{ .path = "README.md", .text = undefined_id },
    }, "check 3"));
}

test "check 4 finds a rule ID defined twice" {
    try std.testing.expectEqual(@as(usize, 1), try count(ruleOnce, &.{
        .{ .path = "docs/spec/01-x.md", .text = "| OV-01 | a |\n| OV-02 | b |\n" },
        .{ .path = "docs/STANDARD.md", .text = "| OV-01 | c |\n" },
    }, "check 4"));
}

test "check 5 finds an undefined rule ID cited in a chapter and in code" {
    const undefined_id = "QQ-" ++ "99";
    try std.testing.expectEqual(@as(usize, 2), try count(ruleDefined, &.{
        .{ .path = "docs/spec/01-x.md", .text = "| OV-01 | see " ++ undefined_id ++ " |\n" },
        .{ .path = "docs/STANDARD.md", .text = "| LG-01 | a |\n" },
        .{ .path = "src/a.zig", .text = "// OV-01, LG-01, " ++ undefined_id ++ "\n" },
        .{ .path = "docs/spec/02-x.md", .text = "heritage 09 " ++ undefined_id ++ "\n" },
    }, "check 5"));
}

test "check 6 finds a requirement closed twice and one never closed" {
    const plan =
        \\### C02.1 A
        \\
        \\**Read:** 01. **Closes:**
        \\R-PIPE-01. **Review.**
        \\
        \\### C02.2 B
        \\
        \\**Read:** 01. **Closes:** R-PIPE-01, D-12.
        \\
    ;
    try std.testing.expectEqual(@as(usize, 2), try count(closedOnce, &.{
        .{ .path = "docs/REQUIREMENTS.md", .text = requirements },
        .{ .path = "docs/execution_plan.md", .text = plan },
    }, "check 6"));
}

test "check 10 finds status rows that differ from the entries" {
    const plan =
        \\| C01.1 | Plan | docs | accepted |
        \\| C01.2 | More | docs | planned |
        \\
        \\### C01.1 Plan
        \\### C01.3 Other
        \\
    ;
    try std.testing.expectEqual(@as(usize, 1), try count(statusRows, &.{
        .{ .path = "docs/execution_plan.md", .text = plan },
    }, "check 10"));
}

test "check 11 finds a missing heritage chapter" {
    try std.testing.expectEqual(@as(usize, 1), try count(heritage, &.{
        .{ .path = "heritage/kernel-spec/09-capabilities.md", .text = "" },
        .{ .path = "docs/spec/03-x.md", .text = "heritage 09 sec. 2; heritage 42 sec. 1" },
    }, "check 11"));
}

test "release finds a defined rule ID that nothing cites" {
    try std.testing.expectEqual(@as(usize, 1), try count(uncited, &.{
        .{ .path = "docs/spec/01-x.md", .text = "| OV-01 | a |\n| OV-02 | b |\n" },
        .{ .path = "docs/execution_plan.md", .text = "| PL-01 | c |\n" },
        .{ .path = "src/a.zig", .text = "// OV-01\n" },
        .{ .path = "evidence/C01.1.md", .text = "PL-01 inspected\n" },
        .{ .path = "README.md", .text = "OV-02\n" },
    }, "R-DOC-01"));
}

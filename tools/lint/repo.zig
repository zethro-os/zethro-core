//! The lint tool's view of the repository: the files it read, the findings it reports, and
//! the text helpers the checks share (11-packaging DR-02, DR-03).
//!
//! Invariant: every slice in a Repo or a Finding lives in the arena of the run; nothing is
//! freed before the report is printed.

const std = @import("std");

pub const Error = std.mem.Allocator.Error;

pub const File = struct {
    /// Path relative to the repository root, `/` separated.
    path: []const u8,
    text: []const u8,
};

pub const Finding = struct {
    path: []const u8,
    /// 1-based; 0 when the finding concerns the whole file.
    line: usize,
    rule: []const u8,
    msg: []const u8,
};

pub const Repo = struct {
    /// Own files, with their contents.
    files: []const File,
    /// Every path walked, the read-only heritage included (document check 11).
    paths: []const []const u8,

    pub fn find(repo: Repo, path: []const u8) ?[]const u8 {
        for (repo.files) |f| {
            if (std.mem.eql(u8, f.path, path)) return f.text;
        }
        return null;
    }
};

pub const Report = struct {
    arena: std.mem.Allocator,
    findings: std.ArrayList(Finding) = .empty,

    pub fn add(
        r: *Report,
        path: []const u8,
        line: usize,
        rule: []const u8,
        comptime fmt: []const u8,
        args: anytype,
    ) Error!void {
        const msg = try std.fmt.allocPrint(r.arena, fmt, args);
        try r.findings.append(r.arena, .{ .path = path, .line = line, .rule = rule, .msg = msg });
    }
};

pub const Check = *const fn (r: *Report, repo: Repo) Error!void;

/// Lines of a text with their 1-based numbers.
pub const Lines = struct {
    it: std.mem.SplitIterator(u8, .scalar),
    n: usize = 0,

    pub fn init(text: []const u8) Lines {
        return .{ .it = std.mem.splitScalar(u8, text, '\n') };
    }

    pub fn next(l: *Lines) ?[]const u8 {
        const line = l.it.next() orelse return null;
        l.n += 1;
        return line;
    }
};

/// A word byte as `grep -w` counts it.
pub fn isWordByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

/// Whether `text[start..end]` is bounded by non-word bytes or the ends of the text.
pub fn bounded(text: []const u8, start: usize, end: usize) bool {
    if (start > 0 and isWordByte(text[start - 1])) return false;
    return end == text.len or !isWordByte(text[end]);
}

/// Whether `word` occurs in `line` as a whole word; ASCII case is ignored when `fold`.
pub fn hasWord(line: []const u8, word: []const u8, fold: bool) bool {
    return countWord(line, word, fold) > 0;
}

pub fn countWord(line: []const u8, word: []const u8, fold: bool) usize {
    if (word.len == 0 or line.len < word.len) return 0;
    var count: usize = 0;
    var i: usize = 0;
    while (i + word.len <= line.len) : (i += 1) {
        const part = line[i..][0..word.len];
        const same = if (fold) std.ascii.eqlIgnoreCase(part, word) else std.mem.eql(u8, part, word);
        if (same and bounded(line, i, i + word.len)) count += 1;
    }
    return count;
}

/// A rule ID `XX-NN` starting at `i`, bounded as a word.
pub fn ruleIdAt(text: []const u8, i: usize) ?[]const u8 {
    if (i + 5 > text.len) return null;
    const s = text[i..][0..5];
    if (!std.ascii.isUpper(s[0]) or !std.ascii.isUpper(s[1]) or s[2] != '-') return null;
    if (!std.ascii.isDigit(s[3]) or !std.ascii.isDigit(s[4])) return null;
    return if (bounded(text, i, i + 5)) s else null;
}

/// A requirement, decision, source, limit or risk ID starting at `i`: `R-XXX-N`, `D-N`,
/// `S-N`, `L-N` or `K-N`, bounded as a word.
pub fn reqIdAt(text: []const u8, i: usize) ?[]const u8 {
    if (i + 3 > text.len or text[i + 1] != '-') return null;
    var j = i + 2;
    switch (text[i]) {
        'R' => {
            const letters = j;
            while (j < text.len and std.ascii.isUpper(text[j])) j += 1;
            if (j == letters or j >= text.len or text[j] != '-') return null;
            j += 1;
        },
        'D', 'S', 'L', 'K' => {},
        else => return null,
    }
    const digits = j;
    while (j < text.len and std.ascii.isDigit(text[j])) j += 1;
    if (j == digits) return null;
    return if (bounded(text, i, j)) text[i..j] else null;
}

/// Whether the rule ID at `i` is a heritage citation, `heritage NN XX-NN`.
pub fn isHeritageCitation(text: []const u8, i: usize) bool {
    const prefix = "heritage NN ";
    if (i < prefix.len) return false;
    const p = text[i - prefix.len .. i];
    return std.mem.startsWith(u8, p, "heritage ") and std.ascii.isDigit(p[9]) and
        std.ascii.isDigit(p[10]) and p[11] == ' ';
}

/// The trimmed cells of a table row `| a | b |`; empty when the line is not a row.
pub fn cells(arena: std.mem.Allocator, line: []const u8) Error![]const []const u8 {
    if (line.len == 0 or line[0] != '|') return &.{};
    var list: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, line[1..], '|');
    while (it.next()) |c| try list.append(arena, std.mem.trim(u8, c, " "));
    if (list.items.len > 0 and list.items[list.items.len - 1].len == 0) _ = list.pop();
    return list.items;
}

/// The chapters and the plan: the documents the original document checks ran over.
pub fn isChapter(path: []const u8) bool {
    return std.mem.eql(u8, path, "docs/execution_plan.md") or
        (std.mem.startsWith(u8, path, "docs/spec/") and std.mem.endsWith(u8, path, ".md"));
}

/// Own code and build files: Zig sources, ZON files and the CI workflows.
pub fn isCode(path: []const u8) bool {
    return std.mem.endsWith(u8, path, ".zig") or std.mem.endsWith(u8, path, ".zon") or
        std.mem.startsWith(u8, path, ".github/");
}

pub const Token = struct {
    tag: std.zig.Token.Tag,
    text: []const u8,
    line: usize,
};

/// The tokens of a Zig source; comments are not tokens, so nothing in one is checked.
pub fn tokenize(arena: std.mem.Allocator, text: []const u8) Error![]const Token {
    const source = try arena.dupeSentinel(u8, text, 0);
    var list: std.ArrayList(Token) = .empty;
    var tokenizer: std.zig.Tokenizer = .init(source);
    var line: usize = 1;
    var pos: usize = 0;
    while (true) {
        const t = tokenizer.next();
        if (t.tag == .eof) break;
        line += std.mem.countScalar(u8, source[pos..t.loc.start], '\n');
        pos = t.loc.start;
        try list.append(arena, .{ .tag = t.tag, .text = source[t.loc.start..t.loc.end], .line = line });
    }
    return list.items;
}

/// The string argument of a builtin call `@name("arg")` starting at token `i`.
pub fn builtinArg(tokens: []const Token, i: usize, name: []const u8) ?[]const u8 {
    if (tokens[i].tag != .builtin or !std.mem.eql(u8, tokens[i].text, name)) return null;
    if (i + 2 >= tokens.len or tokens[i + 1].tag != .l_paren) return null;
    const lit = tokens[i + 2];
    if (lit.tag != .string_literal or lit.text.len < 2) return null;
    return lit.text[1 .. lit.text.len - 1];
}

/// `s` repeated `n` times, for the seeded inputs of the tests.
pub fn repeat(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    const out = comptime blk: {
        var buf: [s.len * n]u8 = undefined;
        for (0..n) |i| @memcpy(buf[i * s.len ..][0..s.len], s);
        break :blk buf;
    };
    return &out;
}

/// Runs `check` over `files` and returns how many findings carry `rule`.
pub fn countFindings(check: Check, files: []const File, rule: []const u8) !usize {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var r: Report = .{ .arena = arena.allocator() };
    const paths = try arena.allocator().alloc([]const u8, files.len);
    for (files, paths) |f, *p| p.* = f.path;
    try check(&r, .{ .files = files, .paths = paths });
    var n: usize = 0;
    for (r.findings.items) |f| {
        if (std.mem.eql(u8, f.rule, rule)) n += 1;
    }
    return n;
}

test "word matching follows grep -w" {
    try std.testing.expect(hasWord("the Cell runs", "cell", true));
    try std.testing.expect(!hasWord("the cells run", "cell", true));
    try std.testing.expect(!hasWord("the Cell runs", "cell", false));
    try std.testing.expectEqual(@as(usize, 2), countWord("a_b a b-a", "a", false));
}

test "rule and requirement IDs" {
    try std.testing.expectEqualStrings("CL-03", ruleIdAt("see CL-03.", 4).?);
    try std.testing.expect(ruleIdAt("SHA-256", 1) == null);
    try std.testing.expect(ruleIdAt("XCL-03", 1) == null);
    try std.testing.expectEqualStrings("R-PIPE-01", reqIdAt("(R-PIPE-01)", 1).?);
    try std.testing.expectEqualStrings("D-12", reqIdAt("D-12,", 0).?);
    try std.testing.expect(reqIdAt("x86-64", 0) == null);
    try std.testing.expect(reqIdAt("aD-12", 1) == null);
    try std.testing.expect(isHeritageCitation("heritage 09 CA-01", 12));
    try std.testing.expect(!isHeritageCitation("see 09 CA-01", 7));
}

test "table cells" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const c = try cells(arena.allocator(), "| a | b c |  |");
    try std.testing.expectEqual(@as(usize, 3), c.len);
    try std.testing.expectEqualStrings("b c", c[1]);
    try std.testing.expectEqual(@as(usize, 0), (try cells(arena.allocator(), "text")).len);
}

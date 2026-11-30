//! Document checks of names and leaks: 8 size figures and tool names, 9 private hosts, places
//! and hardware, 13 agent and provider names, 14 email addresses, 15 IPv4 addresses, 16 work
//! durations (PROCESS rule 15, STANDARD CS-02, 11-packaging DR-04). The words are held as
//! lowercase SHA-256 hashes, so that no file of the tree holds them whole, this one included.

const std = @import("std");
const lint = @import("repo.zig");
const Repo = lint.Repo;
const Report = lint.Report;
const Error = lint.Error;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Size figures and tool names.
const figure_words = [_][]const u8{
    "9ac0add475dd38e6ab3a3fb5ab4579c886eb654f57764210a352fd62e9dd9706",
    "404314b1f4bd8fa2ff42a84cd851ddc011c76fb64e12dfe3748101b03ed8ce7c",
    "3329861129bde5cb7d06f91bc1e1ddb21dc7f070812150ed877e1af47dcbfdd7",
    "7e1c8545827366243423904ae6657d43f7bf378ea92589819e9cfd9546949fe6",
    "3a30913e82d8ebdcd38fdae0ccaf4898b3406e462bd3a7a4d20a8f05ce2988e0",
    "ed5ef52f07051375cdced09522cb5acf6eab541f9f732de2471661d832c3f930",
    "9a55f71916703123eb44a7f0b249256897713d282a2e81950e9ffd606f2aff70",
    "a4f12c3895258d0b6e32d9a4d692057c8cfcd5f8efc97dbdf7cefe1c46382b89",
    "a39a7ffad4a3013f29da97b84f264337f234c1cf9b3c40c7c30c677a8a18609a",
    "76dc0ddaccd2ca538f0d3ff7af15d9966f1af70e158bcf983bb4e46d42d3049b",
    "487b91042c7cf27a19e23ea8699f5f354b1a0c3af9e418138dc6150d830f970d",
    "e12ce8285efc67c6d93d3a122e2589ed95089bcbb775ba5634d94e2b8385db07",
    "c9ad8f2cc1294afa0ef22fc2c019ff7243cdd272b2147ddca3f34c5036b05768",
};

/// Private hosts, the two cities they stand in, and the two hardware names.
const host_words = [_][]const u8{
    "422747271a119ce7ece4fc95f2a55e9368be7e804e7c2e49f8925fa7eabf311b",
    "f44a052a0ececd8044386fac3d42cde8bcb4484d13579e7c51c47053fe25fc78",
    "67fc36385bb47db091a4d850d450021a8b7ba3b58615fc918808d4e636d8ad46",
    "a7996bbcd2b449e77e67eec4d2b0ba8872fbd9069dedf52ff2d8d06e12df9cd3",
    "46d37c056327a2437590b3f61879e12eaeea8beabf1dcb4860df6483411d056e",
    "bd7a5e7b2693e48f4762842c846fed3c493efb0ec70b3ef3fd3c9479b99d69b4",
    "4745c6f3c23663212a0c231f7a6a457bb5fdc12e9375d12256f3b92832be1d3b",
};

/// Names of agent products, never written in a committed file.
const agent_words = [_][]const u8{
    "c857d09db23e6822e3600bc06ad8d58f92ed62bc8efd81c753f77048662cb97d",
    "3ea125d0bff386e6754b3782b300016fc79a9cf8f8669c0a5c3db64467ddb681",
};

/// Names of providers, written only as the names of the request formats in 08-models.
const provider_words = [_][]const u8{
    "c70eca6b0f88f44d81a41311647e50fda1ac454ec04ffd442b0eb4743a993131",
    "7d3194f79e645c42e4396dda38be04766810ec6a00d00aced3ffc2a0a1f1a9ef",
};

/// Host names the tree may hold: the development VM of PROCESS sec. 4.
const allowed_hosts = [_][]const u8{"core-dev"};

const allowed_emails = [_][]const u8{ "zethro.nest@gmail.com", "your.email@example.com" };

/// Matched with case kept; the words for these units are check 8's, with case ignored.
const duration_units = [_][]const u8{
    "h", "min", "d", "day", "days", "ho" ++ "ur", "ho" ++ "urs",
};

/// A longer token is no listed word and is not hashed.
const max_token = 40;

/// Check 8: no size or time figure and no tool or model name.
pub fn figures(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| try findListed(r, f, &figure_words, "check 8");
}

/// Check 9: no private host name, city or hardware name (CS-02).
pub fn hosts(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| try findListed(r, f, &host_words, "check 9");
}

/// Check 13: the hosted agent is named only as the reference coding agent; provider names
/// appear only in 08-models, and in `docs/REQUIREMENTS.md` exactly once, in R-MDL-02.
pub fn agents(r: *Report, repo: Repo) Error!void {
    for (repo.files) |f| {
        try findListed(r, f, &agent_words, "check 13");
        if (std.mem.eql(u8, f.path, "docs/spec/08-models.md")) continue;
        if (!std.mem.eql(u8, f.path, "docs/REQUIREMENTS.md")) {
            try findListed(r, f, &provider_words, "check 13");
            continue;
        }
        var named: usize = 0;
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            const n = countListed(line, &provider_words);
            if (n == 0) continue;
            named += n;
            if (!std.mem.startsWith(u8, line, "| R-MDL-02 |"))
                try r.add(f.path, lines.n, "check 13", "provider named outside R-MDL-02", .{});
        }
        if (named != 1)
            try r.add(f.path, 0, "check 13", "R-MDL-02 names the format once; found {d}", .{named});
    }
}

/// Check 14: no email address but the public identity and the placeholder of CONTRIBUTING.
pub fn emails(r: *Report, repo: Repo) Error!void {
    try findLines(r, repo, hasEmail, "check 14", "email address");
}

/// Check 15: no IPv4 address but loopback, unspecified, the documentation ranges, the two
/// public resolvers the tests name, and the cell's own address (06-network NF-04).
pub fn ipv4(r: *Report, repo: Repo) Error!void {
    try findLines(r, repo, hasIp, "check 15", "IPv4 address");
}

/// Check 16: no number followed by a unit of a work duration (`duration_units`).
pub fn durations(r: *Report, repo: Repo) Error!void {
    try findLines(r, repo, hasDuration, "check 16", "duration figure");
}

/// One finding per line for which `has` holds.
fn findLines(
    r: *Report,
    repo: Repo,
    has: *const fn ([]const u8) bool,
    rule: []const u8,
    msg: []const u8,
) Error!void {
    for (repo.files) |f| {
        var lines: lint.Lines = .init(f.text);
        while (lines.next()) |line| {
            if (has(line)) try r.add(f.path, lines.n, rule, "{s}", .{msg});
        }
    }
}

fn hasEmail(line: []const u8) bool {
    var i: usize = 0;
    while (std.mem.indexOfScalarPos(u8, line, i, '@')) |at| {
        i = at + 1;
        const a = emailAt(line, at) orelse continue;
        if (!inList(a, &allowed_emails)) return true;
    }
    return false;
}

fn hasIp(line: []const u8) bool {
    for (0..line.len) |i| {
        if (!std.ascii.isDigit(line[i])) continue;
        if (i > 0 and (lint.isWordByte(line[i - 1]) or line[i - 1] == '.')) continue;
        const o = ipAt(line, i) orelse continue;
        if (!allowedIp(o)) return true;
    }
    return false;
}

fn hasDuration(line: []const u8) bool {
    for (0..line.len) |i| {
        if (numberStart(line, i) and durationAt(line, i)) return true;
    }
    return false;
}

fn findListed(r: *Report, f: lint.File, words: []const []const u8, rule: []const u8) Error!void {
    var lines: lint.Lines = .init(f.text);
    while (lines.next()) |line| {
        // One finding per line, however many of the words it holds.
        if (countListed(line, words) > 0)
            try r.add(f.path, lines.n, rule, "names a listed word", .{});
    }
}

/// How many tokens of `line`, hyphen parts of a token, or runs of two or three tokens hash
/// to one of `words`, case ignored. A token is a run of letters, digits and hyphens.
fn countListed(line: []const u8, words: []const []const u8) usize {
    var n: usize = 0;
    var prev: [2][]const u8 = .{ "", "" };
    var i: usize = 0;
    while (nextToken(line, &i)) |tok| {
        if (tok.len > max_token or inList(tok, &allowed_hosts)) {
            if (tok.len > max_token and partIn(tok, words)) n += 1;
            prev = .{ "", "" };
            continue;
        }
        if (hashIn(&.{tok}, words) or partIn(tok, words)) n += 1;
        if (prev[1].len > 0 and hashIn(&.{ prev[1], tok }, words)) n += 1;
        if (prev[0].len > 0 and hashIn(&.{ prev[0], prev[1], tok }, words)) n += 1;
        prev = .{ prev[1], tok };
    }
    return n;
}

fn isTokenByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-';
}

fn nextToken(line: []const u8, i: *usize) ?[]const u8 {
    while (i.* < line.len and !isTokenByte(line[i.*])) i.* += 1;
    if (i.* == line.len) return null;
    const start = i.*;
    while (i.* < line.len and isTokenByte(line[i.*])) i.* += 1;
    return line[start..i.*];
}

fn partIn(token: []const u8, words: []const []const u8) bool {
    if (std.mem.indexOfScalar(u8, token, '-') == null) return false;
    var it = std.mem.tokenizeScalar(u8, token, '-');
    while (it.next()) |p| if (p.len <= max_token and hashIn(&.{p}, words)) return true;
    return false;
}

/// Whether the parts, lowercased and joined by single spaces, hash to one of `words`.
fn hashIn(parts: []const []const u8, words: []const []const u8) bool {
    var h = Sha256.init(.{});
    var buf: [max_token]u8 = undefined;
    for (parts, 0..) |p, k| {
        if (k > 0) h.update(" ");
        h.update(std.ascii.lowerString(&buf, p));
    }
    const hex = std.fmt.bytesToHex(h.finalResult(), .lower);
    return inList(&hex, words);
}

fn inList(s: []const u8, list: []const []const u8) bool {
    for (list) |w| if (std.ascii.eqlIgnoreCase(s, w)) return true;
    return false;
}

fn isLocalByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "._%+-", c) != null;
}

fn isDomainByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '.' or c == '-';
}

/// The address around the `@` at `at`: a local part, a domain with a dot, and a top-level
/// domain of two letters or more.
fn emailAt(line: []const u8, at: usize) ?[]const u8 {
    var s = at;
    while (s > 0 and isLocalByte(line[s - 1])) s -= 1;
    var e = at + 1;
    while (e < line.len and isDomainByte(line[e])) e += 1;
    while (e > at + 1 and line[e - 1] == '.') e -= 1;
    if (s == at) return null;
    const domain = line[at + 1 .. e];
    const dot = std.mem.lastIndexOfScalar(u8, domain, '.') orelse return null;
    const tld = domain[dot + 1 ..];
    if (dot == 0 or tld.len < 2) return null;
    for (tld) |c| if (!std.ascii.isAlphabetic(c)) return null;
    return line[s..e];
}

/// A number starts at `i`: a digit not inside a word, a dotted number or a colon group.
fn numberStart(line: []const u8, i: usize) bool {
    if (!std.ascii.isDigit(line[i])) return false;
    if (i == 0) return true;
    const c = line[i - 1];
    return !(lint.isWordByte(c) or c == '.' or c == ':');
}

/// Four dotted decimal octets of at most 255 at `i`, not part of a longer dotted number.
fn ipAt(line: []const u8, i: usize) ?[4]u8 {
    var o: [4]u8 = undefined;
    var j = i;
    for (&o, 0..) |*b, k| {
        if (k > 0) {
            if (j >= line.len or line[j] != '.') return null;
            j += 1;
        }
        const start = j;
        var v: u16 = 0;
        while (j < line.len and std.ascii.isDigit(line[j]) and j - start < 3) : (j += 1)
            v = v * 10 + (line[j] - '0');
        if (j == start or v > 255) return null;
        b.* = @intCast(v);
    }
    if (j < line.len and lint.isWordByte(line[j])) return null;
    if (j + 1 < line.len and line[j] == '.' and std.ascii.isDigit(line[j + 1])) return null;
    return o;
}

fn allowedIp(o: [4]u8) bool {
    const allowed = [_][4]u8{
        .{ 0, 0, 0, 0 }, .{ 1, 1, 1, 1 }, .{ 8, 8, 8, 8 }, .{ 10, 255, 255, 1 },
    };
    for (allowed) |a| if (std.mem.eql(u8, &a, &o)) return true;
    const docs = [_][3]u8{ .{ 192, 0, 2 }, .{ 198, 51, 100 }, .{ 203, 0, 113 } };
    for (docs) |d| if (std.mem.eql(u8, &d, o[0..3])) return true;
    return o[0] == 127;
}

/// A number, a decimal part allowed, then at most one space and a unit of `duration_units`.
fn durationAt(line: []const u8, i: usize) bool {
    var j = i;
    while (j < line.len and std.ascii.isDigit(line[j])) j += 1;
    if (j + 1 < line.len and line[j] == '.' and std.ascii.isDigit(line[j + 1])) {
        j += 1;
        while (j < line.len and std.ascii.isDigit(line[j])) j += 1;
    }
    if (j < line.len and line[j] == ' ') j += 1;
    const start = j;
    while (j < line.len and std.ascii.isAlphabetic(line[j])) j += 1;
    if (j == start or (j < line.len and lint.isWordByte(line[j]))) return false;
    for (duration_units) |u| if (std.mem.eql(u8, line[start..j], u)) return true;
    return false;
}

const count = lint.countFindings;
const testing = std.testing;

test "check 8 finds size figures and tool names, case ignored, in every file" {
    const seeded = "took two " ++ "ho" ++ "urs\nan " ++ "LL" ++ "M wrote it\n" ++
        "the pre-" ++ "EFF" ++ "ort\n";
    try testing.expectEqual(@as(usize, 6), try count(figures, &.{
        .{ .path = "docs/PROCESS.md", .text = seeded },
        .{ .path = "evidence/C01.1.md", .text = seeded },
    }, "check 8"));
    try testing.expectEqual(@as(usize, 0), try count(figures, &.{
        .{ .path = "src/b.zig", .text = "the shoursx\n" },
    }, "check 8"));
}

test "a listed word matches as a token, a hyphen part or a run of tokens" {
    const alpha = "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8";
    const alpha_beta = "1a989ea86150171c687b0727f218eedbb94c4665a7da9b0add1bf5de607f2bf1";
    const words = [_][]const u8{ alpha, alpha_beta };
    try testing.expectEqual(@as(usize, 1), countListed("on ALPHA.", &.{alpha}));
    try testing.expectEqual(@as(usize, 1), countListed("x-Alpha-y", &.{alpha}));
    try testing.expectEqual(@as(usize, 1), countListed("the alpha, beta", &.{alpha_beta}));
    try testing.expectEqual(@as(usize, 2), countListed("alpha beta", &words));
    try testing.expectEqual(@as(usize, 0), countListed("alphabet core-dev", &words));
    const abg = "64989ccbf3efa9c84e2afe7cee9bc5828bf0fcb91e44f8c1e591638a2c2e90e3";
    try testing.expectEqual(@as(usize, 1), countListed("alpha, beta gamma", &.{abg}));
    const long = lint.repeat("x", 41) ++ "-alpha";
    try testing.expectEqual(@as(usize, 1), countListed(long, &.{alpha}));
}

test "check 9 allows the development VM" {
    try testing.expectEqual(@as(usize, 7), host_words.len);
    try testing.expectEqual(@as(usize, 0), try count(hosts, &.{
        .{ .path = "evidence/C01.1.md", .text = "run on core-dev" },
    }, "check 9"));
}

test "check 13 finds agent and provider names" {
    const agent = "cl" ++ "aude";
    const provider = "an" ++ "thropic";
    const req = "| R-MDL-01 | x |\n| R-MDL-02 | the " ++ provider ++ " format |\n";
    try testing.expectEqual(@as(usize, 3), try count(agents, &.{
        .{ .path = "docs/REQUIREMENTS.md", .text = req },
        .{ .path = "docs/spec/08-models.md", .text = "the " ++ provider ++ " format\n" },
        .{ .path = "README.md", .text = "Co" ++ "pilot\n" },
        .{ .path = "src/a.zig", .text = "// " ++ agent ++ "\n" },
        .{ .path = "evidence/C01.1.md", .text = "the Open" ++ "AI format\n" },
    }, "check 13"));
    try testing.expectEqual(@as(usize, 1), try count(agents, &.{
        .{ .path = "docs/REQUIREMENTS.md", .text = "| R-MDL-02 | none |\n" },
    }, "check 13"));
}

test "check 14 finds email addresses but the two allowed" {
    const text = "to ops" ++ "@" ++ "example.org.\n" ++
        "by zethro.nest@gmail.com, your.email@example.com\n" ++
        "@import(x) a" ++ "@" ++ "b @ c.d\n";
    try testing.expectEqual(@as(usize, 1), try count(emails, &.{
        .{ .path = "a.md", .text = text },
    }, "check 14"));
}

test "check 15 finds IPv4 addresses outside the allowed" {
    const text = "dst=10.34" ++ ".9.1 port\n" ++ "x 1.2" ++ ".3.4/32\n" ++
        "127.0.0.53 0.0.0.0 192.0.2.7 198.51.100.9 203.0.113.5 1.1.1.1 8.8.8.8 10.255.255.1\n" ++
        "sec. 5.2.12.3.1, 256.1.1.1, v1.2.3\n" ++ "::ffff:10.34" ++ ".9.9\n";
    try testing.expectEqual(@as(usize, 3), try count(ipv4, &.{
        .{ .path = "a.md", .text = text },
    }, "check 15"));
}

test "check 16 finds a number followed by a duration unit" {
    const text = "hung 12" ++ " h\n" ++ "40" ++ "min\n" ++ "3" ++ " days\n" ++ "1.5" ++ "d\n" ++
        "8 s, 0x1d, 3d2feeb, fd42:970d, 64 MiB, 2 hosts, `381745d0`, [0..d.len]\n" ++
        "sec. 5 D" ++ "-4\n";
    try testing.expectEqual(@as(usize, 4), try count(durations, &.{
        .{ .path = "a.md", .text = text },
    }, "check 16"));
}

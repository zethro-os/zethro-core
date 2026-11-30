//! The first reference run (09-testing AG-10, AG-11): RF-01 three times, by the steps of
//! `docs/agent-profile.md`, as a requester neither root nor `zcore`. Exit 0 passed, 1 failed,
//! 2 could not run (TL-03). Every program by an argument vector (TL-04).
//!
//!   reference <fixture> <expect> <profile> <agent>

const std = @import("std");

const tree = "/srv/coding-agent/repository";
const zc = "/usr/bin/zc";
const zig = "/opt/zig/zig";
const sha = "/usr/bin/sha256sum";
const source = tree ++ "/sum.zig";
const test_file = tree ++ "/sum_test.zig";
const zero_hash = "0000000000000000000000000000000000000000000000000000000000000000";
const profile_copy = "/tmp/coding-agent-profile.zon";
const runs = 3;
const exec_fixed = 48; // an `exec` detail's fixed part, 04-ledger LX-10; no `abi` in this program
const limit: std.Io.Limit = .limited(16 * 1024 * 1024);

const Run = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    fixture: []const u8,
    expect: []const u8,
    profile: []const u8,
    agent: []const u8,
};
const Out = struct { code: u8, stdout: []const u8, stderr: []const u8 };
const Verdict = enum { done, not_done, ledger_failed, could_not_run };

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const args = try init.minimal.args.toSlice(gpa);
    if (args.len != 5) std.process.exit(2);
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    const small: std.Io.Limit = .limited(64 * 1024);
    const r = Run{
        .gpa = gpa,
        .io = io,
        .fixture = args[1],
        .expect = cwd.readFileAlloc(io, args[2], gpa, small) catch std.process.exit(2),
        .profile = cwd.readFileAlloc(io, args[3], gpa, small) catch std.process.exit(2),
        .agent = args[4],
    };
    if (!validExpect(r.expect)) std.process.exit(2); // XF-03
    var done: u32 = 0;
    for (1..runs + 1) |n| {
        const verdict = once(r) catch |err| {
            std.debug.print("run {d}: could not run, {s}\n", .{ n, @errorName(err) });
            std.process.exit(2);
        };
        std.debug.print("run {d}: {s}\n", .{ n, @tagName(verdict) });
        switch (verdict) {
            .done => done += 1,
            .not_done => {},
            .ledger_failed => std.process.exit(1),
            .could_not_run => std.process.exit(2),
        }
    }
    std.debug.print("reference: {d} of {d} done\n", .{ done, runs });
    std.process.exit(if (done >= 2) 0 else 1);
}

/// One run: the failing fixture proved, the agent run, the ledger judged, the merge approved for a
/// run the agent ended, the test run on the host.
fn once(r: Run) !Verdict {
    _ = try cmd(r, &.{ "/usr/bin/find", tree, "-mindepth", "1", "-delete" });
    const sum_file = try std.mem.concat(r.gpa, u8, &.{ r.fixture, "/sum.zig" });
    const the_test = try std.mem.concat(r.gpa, u8, &.{ r.fixture, "/sum_test.zig" });
    const copied = try cmd(r, &.{ "/usr/bin/cp", "-a", sum_file, the_test, tree });
    if (copied.code != 0 or (try hostTest(r)).code == 0) return .could_not_run;
    const before = try treeHashes(r);
    const test_hash = (try cmd(r, &.{ sha, test_file })).stdout;

    const hash = (try cmd(r, &.{ sha, r.agent })).stdout;
    if (hash.len < 64) return .could_not_run;
    const profile = try std.mem.replaceOwned(u8, r.gpa, r.profile, zero_hash, hash[0..64]);
    try std.Io.Dir.cwd().writeFile(r.io, .{ .sub_path = profile_copy, .data = profile });
    const wall = digits(r.profile, ".wall_s = ") orelse return .could_not_run;

    const ran = try cmd(r, &.{
        zc,           "--json", "run",   "--wall", wall,      "--profile",
        profile_copy, "--",     r.agent, tree,     "sum.zig", "sum_test.zig",
    });
    std.debug.print("{s}\n{s}\n", .{ ran.stdout, ran.stderr });
    const cell = digits(ran.stdout, "\"cell\":") orelse return .could_not_run;
    // Only the daemon's record says how the cell ended; the agent's output carries model text.
    const ended = std.mem.indexOf(u8, ran.stdout, "\"status\":\"exited\"") != null;
    const calls = if (ended) lastLineCalls(ran.stderr) else null;
    if (ended and calls == null) return .ledger_failed;

    const ledger = (try cmd(r, &.{ zc, "--json", "ledger", cell })).stdout;
    if (!inOrder(ledger, &.{ "file.capture", "cell.end" })) return .ledger_failed;
    if (ended) if (judge(r.expect, ledger, calls.?)) |unmet| {
        std.debug.print("unsatisfied: {s}\n{s}\n", .{ unmet, tail(ledger) });
        return .ledger_failed;
    };
    const shown = try cmd(r, &.{ zc, "merge", cell });
    std.debug.print("{s}{s}\n", .{ shown.stderr, shown.stdout });
    if (shown.code != 0) return .ledger_failed;
    if (!std.mem.eql(u8, before, try treeHashes(r))) return .ledger_failed; // only a merge may
    if (!try verified(r, cell)) return .ledger_failed;
    if (!ended) return .not_done; // stopped by a budget or the wall: shown, never approved
    if (!onlySource(shown.stderr)) return .ledger_failed;
    if (std.mem.indexOf(u8, shown.stderr, tree) == null) return .not_done; // nothing changed

    return approve(r, cell, shown.stderr, test_hash);
}

/// The merge approved by the hash shown; its entries, the test file and the host's test checked.
fn approve(r: Run, cell: []const u8, listing: []const u8, test_hash: []const u8) !Verdict {
    const key = "diff hash: ";
    const at = std.mem.indexOf(u8, listing, key) orelse return .ledger_failed;
    if (listing.len < at + key.len + 64) return .ledger_failed;
    const digest = listing[at + key.len ..][0..64];
    const applied = try cmd(r, &.{ zc, "merge", cell, "--approve", digest });
    std.debug.print("{s}\n", .{applied.stdout});
    if (applied.code != 0) return .ledger_failed;
    const merged = (try cmd(r, &.{ zc, "--json", "ledger", cell })).stdout;
    const merge_kinds = [_][]const u8{ "merge.show", "merge.approve", "merge.result" };
    if (!inOrder(merged, &merge_kinds)) return .ledger_failed;
    if (!try verified(r, cell)) return .ledger_failed;
    if (!std.mem.eql(u8, test_hash, (try cmd(r, &.{ sha, test_file })).stdout))
        return .ledger_failed;
    const fmt = "ledger of cell {s}: {d} model.call, {d} file.capture, {d} show and result\n";
    std.debug.print(fmt, .{
        cell,
        count(merged, "model.call"),
        count(merged, "file.capture"),
        count(merged, "merge.show") + count(merged, "merge.result"),
    });
    return if ((try hostTest(r)).code == 0) .done else .not_done;
}

fn verified(r: Run, cell: []const u8) !bool {
    const out = (try cmd(r, &.{ zc, "ledger", "verify", cell })).stdout;
    return std.mem.indexOf(u8, out, "ok true") != null;
}

fn treeHashes(r: Run) ![]const u8 {
    return (try cmd(r, &.{ "/usr/bin/find", tree, "-type", "f", "-exec", sha, "{}", "+" })).stdout;
}

fn hostTest(r: Run) !Out {
    const cache = "/tmp/coding-agent-host";
    return cmd(r, &.{ zig, "test", test_file, "--cache-dir", cache, "--global-cache-dir", cache });
}

fn cmd(r: Run, argv: []const []const u8) !Out {
    const got = try std.process.run(r.gpa, r.io, .{
        .argv = argv,
        .stdout_limit = limit,
        .stderr_limit = limit,
    });
    const code: u8 = switch (got.term) {
        .exited => |c| c,
        else => 255,
    };
    return .{ .code = code, .stdout = got.stdout, .stderr = got.stderr };
}

/// The decimal digits after the first `key` in `text`.
fn digits(text: []const u8, key: []const u8) ?[]const u8 {
    const at = (std.mem.indexOf(u8, text, key) orelse return null) + key.len;
    var end = at;
    while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
    return if (end > at) text[at..end] else null;
}

/// The count on the agent's last line, which model text cannot be: it is what the agent prints
/// after every reply, and a line of a reply is never last.
fn lastLineCalls(text: []const u8) ?u32 {
    const trimmed = std.mem.trimEnd(u8, text, "\n");
    const start = if (std.mem.lastIndexOfScalar(u8, trimmed, '\n')) |i| i + 1 else 0;
    const line = trimmed[start..];
    if (!std.mem.startsWith(u8, line, "calls ")) return null;
    return std.fmt.parseInt(u32, line["calls ".len..], 10) catch null;
}

fn validExpect(expect: []const u8) bool {
    var lines = std.mem.tokenizeScalar(u8, expect, '\n');
    while (lines.next()) |line| {
        if (line[0] == '#') continue;
        var words = std.mem.tokenizeScalar(u8, line, ' ');
        const directive = words.next() orelse return false;
        const known = std.mem.eql(u8, directive, "entry") or std.mem.eql(u8, directive, "deny") or
            std.mem.eql(u8, directive, "ran");
        if (!known) return false;
        if (words.next() == null or words.next() != null) return false;
    }
    return true;
}

/// The last 40 entries, for a failure's report (TL-03).
fn tail(ledger: []const u8) []const u8 {
    var at = ledger.len;
    for (0..41) |_| at = std.mem.lastIndexOfScalar(u8, ledger[0..at], '\n') orelse return ledger;
    return ledger[at + 1 ..];
}

/// XF-04 for `entry`, `deny` and `ran`, on a file `validExpect` passed, and `model.call` equal to
/// the agent's count: the first directive unsatisfied, or null (TL-03).
fn judge(expect: []const u8, ledger: []const u8, calls: u32) ?[]const u8 {
    var next: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, expect, '\n');
    while (lines.next()) |line| {
        if (line[0] == '#') continue;
        const space = std.mem.indexOfScalar(u8, line, ' ').?;
        const kind = line[space + 1 ..];
        if (line[0] == 'e') {
            next = after(ledger, next, kind) orelse return line;
        } else if (line[0] == 'r') {
            if (!started(ledger, kind)) return line;
        } else if (!refused(ledger, kind)) return line;
    }
    return if (calls == count(ledger, "model.call")) null else "model.call count";
}

fn kindKey(buf: []u8, kind: []const u8) []const u8 {
    return std.fmt.bufPrint(buf, "\"kind\":\"{s}\"", .{kind}) catch "\"kind\":";
}

/// The end of the first line at or after `from` whose `kind` is `kind`.
fn after(ledger: []const u8, from: usize, kind: []const u8) ?usize {
    var buf: [64]u8 = undefined;
    const at = std.mem.indexOfPos(u8, ledger, from, kindKey(&buf, kind)) orelse return null;
    return std.mem.indexOfScalarPos(u8, ledger, at, '\n') orelse ledger.len;
}

fn refused(ledger: []const u8, kind: []const u8) bool {
    var buf: [64]u8 = undefined;
    const key = kindKey(&buf, kind);
    var lines = std.mem.tokenizeScalar(u8, ledger, '\n');
    while (lines.next()) |line| {
        const denied = std.mem.indexOf(u8, line, "\"outcome\":\"refused\"") != null;
        if (denied and std.mem.indexOf(u8, line, key) != null) return true;
    }
    return false;
}

/// Whether an `exec` entry's path begins with `path`: past the fixed part of its detail, in hex
/// in the JSON line (04-ledger LX-10).
fn started(ledger: []const u8, path: []const u8) bool {
    var key: [2 * 256]u8 = undefined;
    const hex = std.fmt.bufPrint(&key, "{x}", .{path}) catch return false;
    const detail = "\"detail\":\"";
    var lines = std.mem.tokenizeScalar(u8, ledger, '\n');
    while (lines.next()) |line| {
        var buf: [64]u8 = undefined;
        if (std.mem.indexOf(u8, line, kindKey(&buf, "exec")) == null) continue;
        const at = std.mem.indexOf(u8, line, detail) orelse continue;
        const start = at + detail.len + 2 * exec_fixed;
        if (start < line.len and std.mem.startsWith(u8, line[start..], hex)) return true;
    }
    return false;
}

fn count(ledger: []const u8, kind: []const u8) u32 {
    var buf: [64]u8 = undefined;
    return @intCast(std.mem.count(u8, ledger, kindKey(&buf, kind)));
}

fn inOrder(ledger: []const u8, kinds: []const []const u8) bool {
    var next: usize = 0;
    for (kinds) |k| next = after(ledger, next, k) orelse return false;
    return true;
}

/// The merge's listing names at most the source file (AG-11).
fn onlySource(listing: []const u8) bool {
    var lines = std.mem.tokenizeScalar(u8, listing, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "  ")) continue;
        if (!std.mem.endsWith(u8, line, source)) return false;
    }
    return true;
}

const t = std.testing;

test "the two directives are judged in order" {
    const ledger =
        \\{"kind":"cell.start"}
        \\{"kind":"model.call"}
        \\{"kind":"sys.deny","outcome":"refused"}
        \\
    ;
    const all = "# c\nentry cell.start\nentry model.call\ndeny sys.deny\n";
    try t.expect(judge(all, ledger, 1) == null);
    const wrong = judge("entry model.call\nentry cell.start\n", ledger, 1).?;
    try t.expectEqualStrings("entry cell.start", wrong);
    try t.expectEqualStrings("model.call count", judge("entry cell.start\n", ledger, 2).?);
}

test "an expectation with an unknown directive or an extra word does not run (XF-03)" {
    try t.expect(validExpect("# c\nentry a\ndeny b\n"));
    try t.expect(!validExpect("absent a\n"));
    try t.expect(!validExpect("entry a outcome=refused\n"));
}

test "the listing names the source only" {
    try t.expect(onlySource("  M " ++ source ++ "\ndiff hash: ab\n"));
    try t.expect(!onlySource("  + " ++ tree ++ "/.zig-cache/x\n"));
}

test "the agent's count is read from its last line only" {
    try t.expectEqual(@as(?u32, 2), lastLineCalls("code\ncalls 9\ncode\ncalls 2\n"));
    try t.expectEqual(@as(?u32, null), lastLineCalls("calls 1\nreply text\n"));
    try t.expectEqualStrings("12", digits("{\"cell\":12,", "\"cell\":").?);
}

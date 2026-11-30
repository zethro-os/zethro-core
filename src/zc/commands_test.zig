//! `zc(1)` and the parser held to the table of `commands.zig` (10-interfaces CM-13).

const std = @import("std");
const commands = @import("commands.zig");
const query = @import("query.zig");
const t = std.testing;

const page = @embedFile("zc.1");
/// The options every command takes, taken out before the command's own are parsed.
const common = [_][]const u8{ "--json", "--sock" };

fn has(names: []const []const u8, name: []const u8) bool {
    for (names) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

/// The next `--name` of `text` from `at.*`, which moves past it; null at the end. A bare
/// `--`, which ends the arguments of `zc run`, is no option.
fn nextOption(text: []const u8, at: *usize) ?[]const u8 {
    while (std.mem.indexOfPos(u8, text, at.*, "--")) |start| {
        var end = start + 2;
        while (end < text.len and (std.ascii.isLower(text[end]) or text[end] == '-')) end += 1;
        at.* = end;
        if (end > start + 2) return text[start..end];
    }
    return null;
}

/// The command a `.B` line of the page names: its first word, two for `ledger verify|keys`.
fn named(head: []const u8) []const u8 {
    for ([_][]const u8{ "ledger verify", "ledger keys", "ledger head" }) |two|
        if (std.mem.startsWith(u8, head, two)) return two;
    return head[0 .. std.mem.indexOfScalar(u8, head, ' ') orelse head.len];
}

test "each option of the table is one the parser reads, and each it reads is a command's" {
    for (commands.table) |c| for (c.options) |o| {
        var buf: [64]u8 = undefined;
        const z = try std.fmt.bufPrintSentinel(&buf, "{s}", .{o}, 0);
        const flag = for (query.flags) |f| {
            if (std.mem.eql(u8, o, f)) break true;
        } else false;
        const argv: []const [:0]const u8 = if (flag) &.{z} else &.{ z, "1" };
        const a = try query.Args.parse(argv);
        try a.only(c.options);
        try t.expectError(error.Usage, a.only(&.{}));
    };
    for (query.valued) |v| {
        for (commands.table) |c| {
            if (has(c.options, v)) break;
        } else return error.OptionOfNoCommand;
    }
}

test "zc(1) lists each command with exactly its options, and no other (CM-13)" {
    const text = try std.mem.replaceOwned(u8, t.allocator, page, "\\-", "-");
    defer t.allocator.free(text);
    const from = std.mem.indexOf(u8, text, ".SH COMMANDS\n") orelse return error.NoCommands;
    const to = std.mem.indexOfPos(u8, text, from + 4, "\n.SH ") orelse text.len;
    var seen: [commands.table.len]bool = @splat(false);
    var listed: [commands.table.len]u32 = @splat(0); // bit i: its option i is listed
    var lines = std.mem.splitScalar(u8, text[from..to], '\n');
    while (lines.next()) |line| {
        if (!std.mem.eql(u8, line, ".TP")) continue;
        const head = lines.next() orelse return error.NoHead;
        try t.expect(std.mem.startsWith(u8, head, ".B "));
        const name = named(head[3..]);
        const i = for (commands.table, 0..) |c, n| {
            if (std.mem.eql(u8, c.name, name)) break n;
        } else {
            std.debug.print("zc.1 lists a command zc has not: {s}\n", .{name});
            return error.UnknownCommand;
        };
        seen[i] = true;
        var at: usize = 0;
        while (nextOption(head, &at)) |o| {
            const k = for (commands.table[i].options, 0..) |own, n| {
                if (std.mem.eql(u8, own, o)) break n;
            } else {
                std.debug.print("zc.1 gives {s} an option it refuses: {s}\n", .{ name, o });
                return error.RefusedOption;
            };
            listed[i] |= @as(u32, 1) << @intCast(k);
        }
    }
    for (commands.table, seen, listed) |c, s, bits| {
        if (!s or @popCount(bits) != c.options.len) {
            std.debug.print("zc.1 lacks {s} or one of its options\n", .{c.name});
            return error.Missing;
        }
    }
}

test "zc(1) names the common options and, anywhere on it, no option zc refuses (CM-13)" {
    const text = try std.mem.replaceOwned(u8, t.allocator, page, "\\-", "-");
    defer t.allocator.free(text);
    for (common) |o| try t.expect(std.mem.indexOf(u8, text, o) != null);
    var at: usize = 0;
    next: while (nextOption(text, &at)) |o| {
        if (has(&common, o)) continue;
        for (commands.table) |c| if (has(c.options, o)) continue :next;
        std.debug.print("zc.1 names an option zc refuses: {s}\n", .{o});
        return error.RefusedOption;
    }
}

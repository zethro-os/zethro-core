//! SF-02 on the whole stack (02-cells sec. 7, 04-ledger LX-07): a cell the daemon runs makes one
//! call its filter refuses; the call fails with `EPERM` as before the listener existed, and the
//! cell's stream holds a `sys.deny` line that names the call and the caller's pid in the cell.
//!
//! It uses the stack of `escape_stack.zig` (the daemon as the `zcore` user in a delegated cgroup,
//! `/usr/bin/python3.13` as the cell's command), so it runs on a build VM only; elsewhere it
//! reports not run (PROCESS rule 11).

const std = @import("std");
const l = std.os.linux;
const stk = @import("escape_stack.zig");

fn profile(buf: []u8, extra: []const u8) ![]const u8 {
    var hex: [64]u8 = undefined;
    try stk.sha256Hex("/usr/bin/python3.13", &hex);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="sf02", .command=.{{"/usr/bin/python3.13"}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}}{s} }}
        \\
    , .{ hex, extra });
}

/// The one cell's id: the stack starts from an empty state directory and runs one cell.
pub fn onlyCell(buf: []u8) ![]const u8 {
    const dir = l.open(stk.base ++ "/ledger/cells", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(dir) != .SUCCESS) return error.NoCellStream;
    defer _ = l.close(@intCast(dir));
    var db: [1024]u8 align(8) = undefined;
    const n = l.getdents64(@intCast(dir), &db, db.len);
    if (l.errno(n) != .SUCCESS) return error.NoCellStream;
    var off: usize = 0;
    while (off < n) {
        const reclen = std.mem.readInt(u16, db[off + 16 ..][0..2], .little);
        const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&db[off + 19])), 0);
        if (name.len > 0 and std.ascii.isDigit(name[0])) return std.fmt.bufPrint(buf, "{s}", .{name});
        off += reclen;
    }
    return error.NoCellStream;
}

fn field(out: []const u8, key: []const u8) []const u8 {
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| if (std.mem.startsWith(u8, line, key)) return std.mem.trim(u8, line[key.len..], " \r");
    return "(absent)";
}

test "SF-02 a refused call in a cell is a sys.deny line and still fails with EPERM" {
    var st: stk.Stack = .{};
    try stk.up(&st);
    defer stk.down(&st);
    var pb: [512]u8 = undefined;
    stk.writeProfile(try profile(&pb, ""));
    const script =
        \\import os
        \\print('pid', os.getpid())
        \\try:
        \\    os.unshare(os.CLONE_NEWUTS); print('unshare ALLOWED')
        \\except OSError as e:
        \\    print('unshare_errno', e.errno)
    ;
    var out: [2048]u8 = undefined;
    const n = stk.zc(&.{ "run", "--sock", stk.sock, "--wall", "20", "--profile", "/tmp/t01-profile.zon", "--", "/usr/bin/python3.13", "-c", script }, &out);
    const o = out[0..n];
    const pid = field(o, "pid ");
    const errno = field(o, "unshare_errno ");
    stk.note("SF-02 [cell] output: pid={s} unshare_errno={s}\n", .{ pid, errno });
    if (!std.mem.eql(u8, errno, "1")) return error.ErrnoChanged; // EPERM, as before (LX-07)

    var ib: [24]u8 = undefined;
    const id = try onlyCell(&ib);
    var idz: [24:0]u8 = undefined;
    const idarg = try std.fmt.bufPrintSentinel(&idz, "{s}", .{id}, 0);
    var lo: [8192]u8 = undefined;
    const ln = stk.zc(&.{ "ledger", idarg, "--kind", "sys.deny", "--ledger-dir", stk.base ++ "/ledger" }, &lo);
    const lines = lo[0..ln];
    var want: [64]u8 = undefined;
    const needle = try std.fmt.bufPrint(&want, "call=unshare class=namespace arch=x86_64 pid={s}", .{pid});
    var it = std.mem.splitScalar(u8, lines, '\n');
    var found: ?[]const u8 = null;
    var count: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        count += 1;
        if (std.mem.indexOf(u8, line, needle) != null) found = line;
    }
    stk.note("SF-02 [ledger] cell {s}: {d} sys.deny lines; the unshare line: {s}\n", .{ id, count, found orelse "(absent)" });
    const line = found orelse return error.NoSysDenyLine;
    if (std.mem.indexOf(u8, line, "outcome=refused") == null) return error.NotRefused;

    var vo: [512]u8 = undefined;
    const at = stk.base ++ "/ledger";
    const keys = stk.base ++ "/keys";
    const check = [_][:0]const u8{ "ledger", "verify", "--ledger-dir", at, "--keys-dir", keys };
    const vn = stk.zc(&check, &vo);
    stk.note("SF-02 [ledger] verify: {s}", .{vo[0..vn]});
    if (std.mem.indexOf(u8, vo[0..vn], "ok true") == null) return error.LedgerDoesNotVerify;
}

test "BU-05 a cell past its quota of refused calls is stopped, its end the one entry" {
    var st: stk.Stack = .{};
    try stk.up(&st);
    defer stk.down(&st);
    var pb: [512]u8 = undefined;
    stk.writeProfile(try profile(&pb, ", .refused_rate=256"));
    const script =
        \\import os, time
        \\n, t = 0, time.time()
        \\while time.time() - t < 10:
        \\    try:
        \\        os.unshare(os.CLONE_NEWUTS)
        \\    except OSError:
        \\        n += 1
        \\print('survived', n)
    ;
    var out: [2048]u8 = undefined;
    const prof = "/tmp/t01-profile.zon";
    const py = "/usr/bin/python3.13";
    const argv = [_][:0]const u8{ "run", "--sock", stk.sock, "--wall", "30", "--profile", prof };
    const n = stk.zc(&(argv ++ [_][:0]const u8{ "--", py, "-c", script }), &out);
    const o = std.mem.trim(u8, out[0..n], "\n");
    stk.note("BU-05 [cell] run printed: {s}\n", .{o});
    if (std.mem.indexOf(u8, o, "survived") != null) return error.NotStopped;
    if (std.mem.indexOf(u8, o, "budget quota cause budget:quota") == null) return error.NotStopped;

    var ib: [24]u8 = undefined;
    var idz: [24:0]u8 = undefined;
    const idarg = try std.fmt.bufPrintSentinel(&idz, "{s}", .{try onlyCell(&ib)}, 0);
    var lo: [64 * 1024]u8 = undefined;
    const dir = stk.base ++ "/ledger";
    const query = [_][:0]const u8{
        "--json", "ledger", idarg, "--kind", "cell.end", "--ledger-dir",
        dir,
    };
    const json = lo[0..stk.zc(&query, &lo)];
    var hb: [24]u8 = undefined;
    const cause = try std.fmt.bufPrint(&hb, "{x}", .{"budget:quota"});
    const ends = std.mem.count(u8, json, "\"kind\":\"cell.end\"");
    const named = std.mem.indexOf(u8, json, cause) != null;
    stk.note("BU-05 [ledger] cell.end entries {d}, cause budget:quota {}\n", .{ ends, named });
    if (ends != 1 or !named) return error.NoQuotaEnd;
    var db: [64 * 1024]u8 = undefined;
    const deny_q = [_][:0]const u8{ "ledger", idarg, "--kind", "sys.deny", "--ledger-dir", dir };
    const denies = db[0..stk.zc(&deny_q, &db)];
    const lines = std.mem.count(u8, denies, "kind=sys.deny");
    stk.note("BU-05 [ledger] sys.deny entries {d}\n", .{lines});
    if (lines > 256 + 2) return error.EntriesPastQuota; // the calls' lines, two summaries
    var vo: [512]u8 = undefined;
    const keys = stk.base ++ "/keys";
    const check = [_][:0]const u8{ "ledger", "verify", "--ledger-dir", dir, "--keys-dir", keys };
    const vn = stk.zc(&check, &vo);
    if (std.mem.indexOf(u8, vo[0..vn], "ok true") == null) return error.LedgerDoesNotVerify;
}

test "BU-05 a cell past its quota by exec calls past its rate is stopped" {
    var st: stk.Stack = .{};
    try stk.up(&st);
    defer stk.down(&st);
    var pb: [512]u8 = undefined;
    stk.writeProfile(try profile(&pb, ", .exec_rate=1, .refused_rate=64"));
    // A missing file: within the rate no entry and no run, past it one refused entry (LX-13).
    const script =
        \\import os
        \\while True:
        \\    try:
        \\        os.execv('/zc-quota-missing', ['x'])
        \\    except OSError:
        \\        pass
    ;
    var out: [2048]u8 = undefined;
    const prof = "/tmp/t01-profile.zon";
    const py = "/usr/bin/python3.13";
    const argv = [_][:0]const u8{ "run", "--sock", stk.sock, "--wall", "30", "--profile", prof };
    const n = stk.zc(&(argv ++ [_][:0]const u8{ "--", py, "-c", script }), &out);
    const o = std.mem.trim(u8, out[0..n], "\n");
    stk.note("BU-05 [cell] exec storm, run printed: {s}\n", .{o});
    if (std.mem.indexOf(u8, o, "budget quota cause budget:quota") == null) return error.NotStopped;
    var ib: [24]u8 = undefined;
    var idz: [24:0]u8 = undefined;
    const idarg = try std.fmt.bufPrintSentinel(&idz, "{s}", .{try onlyCell(&ib)}, 0);
    var lo: [64 * 1024]u8 = undefined;
    const dir = stk.base ++ "/ledger";
    const text = lo[0..stk.zc(&.{ "ledger", idarg, "--kind", "exec", "--ledger-dir", dir }, &lo)];
    const refused = std.mem.count(u8, text, "outcome=refused");
    stk.note("BU-05 [ledger] refused exec entries {d}\n", .{refused});
    if (refused == 0 or refused > 64) return error.EntriesPastQuota;
}

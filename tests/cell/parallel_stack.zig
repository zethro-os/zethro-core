//! Several runs at once (01-overview OV-15, 02-cells DL-22, DL-26, DL-31, 10-interfaces CM-11)
//! against a running daemon: two runs of two users at once, each sees, reads and changes only
//! its own; a merge and a revert in each while the other runs; one run's end leaves the other's
//! cells running; the second run refused at the daemon's cap; a ledger halt freezes every run.
//! It needs the stack of `escape_stack.zig` (a build VM); elsewhere it reports not run (PROCESS
//! rule 11).

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");
const note = stack.note;

const python = "/usr/bin/python3.13";

/// A user of the test: its uid, its tree, a tree it reads only (a bind, so the host's changes
/// show at once, 02-cells sec. 5), and its profile's path.
const User = struct {
    uid: u32,
    tree: [:0]const u8,
    ctl: [:0]const u8,
    profile: [:0]const u8,
};

const ua = User{ .uid = 3001, .tree = "/srv/zc-c215-a", .ctl = "/srv/zc-c215-a-ctl", .profile = "/tmp/c215-a.zon" };
const ub = User{ .uid = 3002, .tree = "/srv/zc-c215-b", .ctl = "/srv/zc-c215-b-ctl", .profile = "/tmp/c215-b.zon" };

fn writeFile(path: [:0]const u8, data: []const u8, uid: u32, mode: u32) void {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, mode);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.write(@intCast(fd), data.ptr, data.len);
    _ = l.close(@intCast(fd));
    _ = l.chown(path, uid, uid);
    _ = l.chmod(path, mode);
}

fn read(path: [:0]const u8, buf: []u8) []const u8 {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return "";
    defer _ = l.close(@intCast(fd));
    const n = l.read(@intCast(fd), buf.ptr, buf.len);
    return if (l.errno(n) == .SUCCESS) buf[0..n] else "";
}

/// Each user's trees, owned by it, and a profile that runs the interpreter in them.
fn fixtures() !void {
    var hex: [64]u8 = undefined;
    try stack.sha256Hex(python, &hex);
    for ([_]User{ ua, ub }) |u| {
        er.hostRun(&.{ "/usr/bin/rm", "-rf", u.tree, u.ctl });
        for ([_][:0]const u8{ u.tree, u.ctl }) |d| {
            _ = l.mkdir(d, 0o700);
            _ = l.chown(d, u.uid, u.uid);
            _ = l.chmod(d, 0o700);
        }
        var pb: [1024]u8 = undefined;
        const text = try std.fmt.bufPrint(&pb,
            \\.{{ .version=1, .name="c215", .command=.{{"{s}"}},
            \\ .paths=.{{.{{.tree="{s}",.rights=.{{.read,.write}}}},.{{.tree="{s}",.rights=.{{.read}}}}}},
            \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}}}} }}
            \\
        , .{ python, u.tree, u.ctl, python, hex });
        writeFile(u.profile, text, u.uid, 0o644);
    }
}

/// A run of `u` in the background: its output and end record are read on the descriptor.
const Run = struct { pid: l.pid_t, out: l.fd_t };

fn start(u: User, script: []const u8, wall: [:0]const u8) !Run {
    var sb: [1024]u8 = undefined;
    const code = try std.fmt.bufPrintSentinel(&sb, "T='{s}'\nC='{s}'\n{s}", .{ u.tree, u.ctl, script }, 0);
    var p: [2]i32 = undefined;
    if (l.errno(l.pipe2(&p, .{})) != .SUCCESS) return error.Setup;
    const argv = [_][:0]const u8{ stack.bin ++ "/zc", "--json", "run", "--sock", stack.sock, "--wall", wall, "--profile", u.profile, "--", python, "-c", code };
    const pid = stack.spawn(&argv, u.uid, p[1], null);
    _ = l.close(p[1]);
    return .{ .pid = pid, .out = p[0] };
}

/// Waits for `needle` on the run's output; what it printed.
fn until(r: Run, needle: []const u8, buf: []u8, ms: u32) []const u8 {
    return buf[0..stack.readUntil(r.out, needle, buf, ms)];
}

fn finish(r: Run, buf: []u8) []const u8 {
    return finishOn(r, "\"cause\"", buf);
}

fn finishOn(r: Run, needle: []const u8, buf: []u8) []const u8 {
    const out = until(r, needle, buf, 30000);
    stack.reap(r.pid);
    _ = l.close(r.out);
    return out;
}

/// Writes in the tree, says it is ready, and ends once `go` shows in the tree it reads only.
const long_script =
    \\import os,time
    \\open(T+'/long','w').write('x')
    \\print('READY',flush=True)
    \\while not os.path.exists(C+'/go'): time.sleep(0.2)
;

const short_script =
    \\open(T+'/made','w').write('made\n')
    \\print([x for x in open('/proc/self/status') if x.startswith('SigBlk')][0].strip())
;

fn zcAs(u: User, args: []const [:0]const u8, buf: []u8) []const u8 {
    var full: [16][:0]const u8 = undefined;
    full[0] = "--json";
    full[1] = "--sock";
    full[2] = stack.sock;
    for (args, 3..) |a, i| full[i] = a;
    return std.mem.trim(u8, buf[0..stack.zcAs(u.uid, full[0 .. 3 + args.len], buf)], " \r\n");
}

/// `zc SUB --sock S ARGS...` as `u`, without `--json`.
fn plain(u: User, args: []const [:0]const u8, buf: []u8) []const u8 {
    var full: [16][:0]const u8 = undefined;
    full[0] = args[0];
    full[1] = "--sock";
    full[2] = stack.sock;
    for (args[1..], 3..) |a, i| full[i] = a;
    return buf[0..stack.zcAs(u.uid, full[0 .. args.len + 2], buf)];
}

fn expect(what: []const u8, text: []const u8, want: []const u8) !void {
    if (std.mem.indexOf(u8, text, want) != null) return;
    note("C02.15 [{s}] lacks {s}: {s}\n", .{ what, want, text });
    return error.ExpectationFailed;
}

fn expectNot(what: []const u8, text: []const u8, not: []const u8) !void {
    if (std.mem.indexOf(u8, text, not) == null) return;
    note("C02.15 [{s}] holds {s}: {s}\n", .{ what, not, text });
    return error.ExpectationFailed;
}

/// The newest cell `zc ls` lists for `u`, as text.
fn newest(u: User, buf: []u8, out: *[20:0]u8) ![:0]const u8 {
    const rec = zcAs(u, &.{"ls"}, buf);
    const at = (std.mem.indexOf(u8, rec, "{\"id\":") orelse return error.NoCell) + 6;
    var end = at;
    while (end < rec.len and std.ascii.isDigit(rec[end])) end += 1;
    return std.fmt.bufPrintSentinel(out, "{s}", .{rec[at..end]}, 0);
}

/// The text after `key` on its line of `out`, up to 64 characters.
fn after(out: []const u8, key: []const u8, z: *[65:0]u8) ?[:0]const u8 {
    const at = (std.mem.indexOf(u8, out, key) orelse return null) + key.len;
    var end = at;
    while (end < out.len and end - at < 64 and std.ascii.isHex(out[end])) end += 1;
    return std.fmt.bufPrintSentinel(z, "{s}", .{out[at..end]}, 0) catch null;
}

/// A merge of `cell` by `u`, shown, approved, then reverted: the host's file made and gone.
fn mergeRevert(u: User, cell: [:0]const u8, buf: []u8) !void {
    var made: [256]u8 = undefined;
    const host = try std.fmt.bufPrintSentinel(&made, "{s}/made", .{u.tree}, 0);
    var hz: [65:0]u8 = undefined;
    const show = plain(u, &.{ "merge", cell }, buf);
    note("C02.15 [merge show {d}] {s}\n", .{ u.uid, show });
    const h = after(show, "diff hash: ", &hz) orelse return error.NoDiffHash;
    var h12: [13:0]u8 = undefined;
    @memcpy(h12[0..12], h[0..12]);
    h12[12] = 0;
    const applied = plain(u, &.{ "merge", cell, "--approve", h12[0..12 :0] }, buf);
    note("C02.15 [merge {d}] {s}\n", .{ u.uid, applied });
    var mz: [65:0]u8 = undefined;
    const m = after(applied, "merge: ", &mz) orelse return error.NoMergeEntry;
    var fb: [64]u8 = undefined;
    if (!std.mem.eql(u8, read(host, &fb), "made\n")) return error.MergeDidNotApply;
    const reverted = plain(u, &.{ "merge", cell, "--revert", m }, buf);
    note("C02.15 [revert {d}] {s}\n", .{ u.uid, reverted });
    try expect("revert", reverted, "revert: ");
    if (l.errno(l.access(host, 0)) == .SUCCESS) return error.RevertDidNotRemove;
}

fn go(u: User) void {
    var b: [256]u8 = undefined;
    const p = std.fmt.bufPrintSentinel(&b, "{s}/go", .{u.ctl}, 0) catch return;
    writeFile(p, "", u.uid, 0o644);
}

test "C02.15 two runs of two users at once, each sees, reads and changes only its own" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", ua.tree, ua.ctl, ub.tree, ub.ctl });
    try fixtures();
    var b: [16384]u8 = undefined;
    var ob: [4096]u8 = undefined;
    var ob2: [4096]u8 = undefined;
    const a1 = try start(ua, long_script, "120");
    const b1 = try start(ub, long_script, "120");
    try expect("a1 started", until(a1, "READY", &ob, 30000), "READY");
    try expect("b1 started", until(b1, "READY", &ob2, 30000), "READY");
    var za: [20:0]u8 = undefined;
    var zb: [20:0]u8 = undefined;
    const ca = try newest(ua, &b, &za);
    const cb = try newest(ub, &b, &zb);
    note("C02.15 [runs] {s} of {d} and {s} of {d}, both running\n", .{ ca, ua.uid, cb, ub.uid });
    if (std.mem.eql(u8, ca, cb)) return error.SameCell;

    // DL-31: each lists its own cells and none of the other's.
    var q: [64]u8 = undefined;
    const ida = try std.fmt.bufPrint(&q, "\"id\":{s},", .{ca});
    const la = zcAs(ua, &.{"ls"}, &b);
    note("C02.15 [ls {d}] {s}\n", .{ ua.uid, la });
    try expect("ls a", la, ida);
    var q2: [64]u8 = undefined;
    const idb = try std.fmt.bufPrint(&q2, "\"id\":{s},", .{cb});
    try expectNot("ls a", la, idb);
    const lb = zcAs(ub, &.{"ls"}, &b);
    note("C02.15 [ls {d}] {s}\n", .{ ub.uid, lb });
    try expect("ls b", lb, idb);
    try expectNot("ls b", lb, ida);

    // DL-29, DL-31, CM-11: a read or a change of the other run's cell is not_found.
    for ([_][]const [:0]const u8{
        &.{ "ledger", cb },
        &.{ "ledger", "verify", cb },
        &.{ "stop", cb },
        &.{ "snap", cb },
    }) |args| {
        const r = zcAs(ua, args, &b);
        note("C02.15 [{s} of the other's run] {s}\n", .{ args[0], r });
        try expect("across runs", r, "\"code\":\"not_found\"");
    }
    const ta = zcAs(ua, &.{ "top", "--once" }, &b);
    note("C02.15 [top {d}] {s}\n", .{ ua.uid, ta });
    try expect("top a", ta, ida);
    try expectNot("top a", ta, idb);

    // Each snaps its own cell while the other runs.
    try expect("snap a", zcAs(ua, &.{ "snap", ca }, &b), "\"snapshot\":");
    try expect("snap b", zcAs(ub, &.{ "snap", cb }, &b), "\"snapshot\":");

    // A short run in each beside the long ones, then its merge and its revert while both run.
    for ([_]User{ ua, ub }) |u| {
        const r = try start(u, short_script, "20");
        const out = finish(r, &ob);
        note("C02.15 [short run {d}] {s}\n", .{ u.uid, out });
        try expect("short run", out, "\"cause\":\"exited 0\"");
        try expect("no signal blocked in the cell", out, "SigBlk:\t0000000000000000");
        var zs: [20:0]u8 = undefined;
        const cs = try newest(u, &b, &zs);
        try mergeRevert(u, cs, &b);
    }
    const lr = zcAs(ub, &.{"ls"}, &b);
    try expect("b1 ran through the merges", lr, "\"state\":\"running\"");

    // One run's end leaves the other's cells running; each ends with its own cause.
    try expect("stop a1", zcAs(ua, &.{ "stop", ca }, &b), "\"state\":\"stopping\"");
    const ea = finish(a1, &ob);
    note("C02.15 [a1 end] {s}\n", .{ea});
    try expect("a1 end", ea, "\"cause\":\"stop:requester\"");
    stack.sleepMs(1500);
    const still = zcAs(ub, &.{"ls"}, &b);
    note("C02.15 [ls {d} after a1 ended] {s}\n", .{ ub.uid, still });
    try expect("b1 still running", still, "\"state\":\"running\"");
    go(ub);
    const eb = finish(b1, &ob2);
    note("C02.15 [b1 end] {s}\n", .{eb});
    try expect("b1 end", eb, "\"cause\":\"exited 0\"");
    try expect("verify a", zcAs(ua, &.{ "ledger", "verify", ca }, &b), "\"ok\":true");
    try expect("verify b", zcAs(ub, &.{ "ledger", "verify", cb }, &b), "\"ok\":true");
    note("C02.15: PASS, two runs at once, each its own, merges and reverts beside, own causes\n", .{});
}

test "C02.15 the second run is refused at the daemon's cap, before it takes an identifier" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", ua.tree, ua.ctl, ub.tree, ub.ctl });
    try fixtures();
    stack.restart(&st, &.{ "--max-cells", "1" });
    var b: [8192]u8 = undefined;
    var ob: [4096]u8 = undefined;
    const a1 = try start(ua, long_script, "60");
    try expect("a1 started", until(a1, "READY", &ob, 30000), "READY");
    const refused = finishOn(try start(ub, short_script, "20"), "cap", &b);
    note("C02.15 [second run at the cap] {s}\n", .{refused});
    try expect("at the cap", refused, "unavailable");
    try expect("at the cap", refused, "cap");
    try expect("no cell for b", zcAs(ub, &.{"ls"}, &b), "\"cells\":[]");
    go(ua);
    try expect("a1 end", finish(a1, &ob), "\"cause\":\"exited 0\"");
    const again = finish(try start(ub, short_script, "20"), &b);
    try expect("below the cap again", again, "\"cause\":\"exited 0\"");
    note("C02.15: PASS, the second run refused at the cap and run once below it\n", .{});
}

const small = stack.base ++ "/small";

fn frozen(path: [:0]const u8) bool {
    var b: [512]u8 = undefined;
    return std.mem.indexOf(u8, read(path, &b), "frozen 1") != null;
}

test "C02.15 a ledger halt freezes the cells of every run (LE-09)" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", ua.tree, ua.ctl, ub.tree, ub.ctl });
    try fixtures();
    _ = l.mkdir(small, 0o700);
    er.hostRun(&.{ "/usr/bin/mount", "-t", "tmpfs", "-o", "size=1m,mode=0700,uid=2001,gid=2001", "tmpfs", small });
    defer er.hostRun(&.{ "/usr/bin/umount", "-l", small });
    stack.restart(&st, &.{ "--ledger-dir", small });
    var b: [8192]u8 = undefined;
    var ob: [4096]u8 = undefined;
    var ob2: [4096]u8 = undefined;
    const a1 = try start(ua, long_script, "120");
    const b1 = try start(ub, long_script, "120");
    try expect("a1 started", until(a1, "READY", &ob, 30000), "READY");
    try expect("b1 started", until(b1, "READY", &ob2, 30000), "READY");
    var za: [20:0]u8 = undefined;
    var zb: [20:0]u8 = undefined;
    const ca = try newest(ua, &b, &za);
    const cb = try newest(ub, &b, &zb);
    er.hostRun(&.{ "/usr/bin/dd", "if=/dev/zero", "of=" ++ small ++ "/fill", "bs=4k", "status=none" });
    var status: u32 = 0;
    var i: usize = 0;
    while (i < 20) : (i += 1) { // each snap appends; the first append that fails halts
        _ = zcAs(ua, &.{ "snap", ca }, &b);
        var ws: i32 = 0;
        const rc = l.waitpid(st.daemon, &ws, l.W.NOHANG);
        if (l.errno(rc) == .SUCCESS and rc == st.daemon) {
            status = @bitCast(ws);
            st.daemon = -1;
            break;
        }
    }
    note("C02.15 [halt] daemon wait status {d} after {d} snaps\n", .{ status, i + 1 });
    if (st.daemon != -1 or !l.W.IFEXITED(status) or l.W.EXITSTATUS(status) != 74) return error.NoHalt;
    var pa: [128]u8 = undefined;
    var pb2: [128]u8 = undefined;
    const ea = try std.fmt.bufPrintSentinel(&pa, "{s}/cells/{s}/cgroup.events", .{ stack.cg_dir, ca }, 0);
    const eb = try std.fmt.bufPrintSentinel(&pb2, "{s}/cells/{s}/cgroup.events", .{ stack.cg_dir, cb }, 0);
    const both = frozen(ea) and frozen(eb);
    note("C02.15 [halt] cell {s} frozen {}, cell {s} frozen {}\n", .{ ca, frozen(ea), cb, frozen(eb) });
    er.writeAbs(stack.cg_dir ++ "/cells/cgroup.kill", "1");
    er.writeAbs(stack.cg_dir ++ "/cells/cgroup.freeze", "0");
    for ([_]Run{ a1, b1 }) |r| {
        _ = l.kill(r.pid, l.SIG.KILL);
        stack.reap(r.pid);
        _ = l.close(r.out);
    }
    stack.sleepMs(500);
    for ([_][]const u8{ ca, cb }) |id| { // no daemon is left to remove them
        var cbuf: [5][128]u8 = undefined;
        var dirs: [5][:0]const u8 = undefined;
        for ([_][]const u8{ "/proc", "/relay", "/capture", "/sub", "" }, 0..) |leaf, k|
            dirs[k] = try std.fmt.bufPrintSentinel(&cbuf[k], "{s}/cells/{s}{s}", .{ stack.cg_dir, id, leaf }, 0);
        for (dirs) |d| _ = l.rmdir(d);
    }
    er.hostRun(&.{ "/usr/bin/umount", "-l", small });
    stack.restart(&st, &.{});
    if (!both) return error.NotEveryRunFrozen;
    note("C02.15: PASS, the halt froze the cells of both runs, status 74\n", .{});
}

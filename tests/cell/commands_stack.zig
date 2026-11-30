//! Every `zc` command against a running daemon (10-interfaces CM-04 to CM-12, C09.3): each prints
//! one JSON object with `--json`, starting with `v`, with the fields its record names; the run's
//! requester changes and reads its cells, another uid is refused or sees none; the ledger
//! commands read through the daemon as the caller and write DEST themselves. It needs the stack
//! of `escape_stack.zig` (a build VM); elsewhere it reports not run (PROCESS rule 11).

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");
const note = stack.note;

const secrets = stack.base ++ "/secrets";
const other: u32 = 65534; // a uid that requested nothing
const dest = "/tmp/zc-cmd-dest";

/// Runs `zc --json --sock S args` as `uid`; the last line of what it printed.
fn json(uid: u32, args: []const [:0]const u8, buf: []u8) []const u8 {
    var full: [16][:0]const u8 = undefined;
    full[0] = "--json";
    full[1] = "--sock";
    full[2] = stack.sock;
    for (args, 3..) |a, i| full[i] = a;
    const n = stack.zcAs(uid, full[0 .. 3 + args.len], buf);
    const out = std.mem.trim(u8, buf[0..n], " \r\n");
    return out[if (std.mem.lastIndexOfScalar(u8, out, '\n')) |i| i + 1 else 0..];
}

/// The record starts with `v` and holds every `want`; the command and its record in the log.
fn check(name: []const u8, rec: []const u8, want: []const []const u8) !void {
    note("C09.3-b [zc {s}] {s}\n", .{ name, rec });
    if (!std.mem.startsWith(u8, rec, "{\"v\":") or !std.mem.endsWith(u8, rec, "}")) return error.NotARecord;
    for (want) |w| if (std.mem.indexOf(u8, rec, w) == null) {
        note("C09.3-b [zc {s}] lacks {s}\n", .{ name, w });
        return error.FieldMissing;
    };
}

/// The value of `"key":"..."` in a record.
fn str(rec: []const u8, key: []const u8, buf: []u8) ![:0]const u8 {
    const q = try std.fmt.bufPrint(buf, "\"{s}\":\"", .{key});
    const at = (std.mem.indexOf(u8, rec, q) orelse return error.FieldMissing) + q.len;
    const end = std.mem.indexOfScalarPos(u8, rec, at, '"') orelse return error.FieldMissing;
    return std.fmt.bufPrintSentinel(buf, "{s}", .{rec[at..end]}, 0);
}

/// The stack's daemon again, with a secret store holding `tok` (CM-09), its socket open to all.
fn restart(st: *stack.Stack) void {
    er.mkdirOwned(secrets, 0o700);
    writeFile(secrets ++ "/tok", "t0k");
    _ = l.chmod(secrets ++ "/tok", 0o600);
    _ = l.chown(secrets ++ "/tok", er.zcore_id, er.zcore_id);
    _ = l.kill(st.daemon, l.SIG.KILL);
    stack.reap(st.daemon);
    _ = l.unlink(stack.sock);
    st.daemon = stack.spawn(&.{ stack.bin ++ "/zcored", "--worker", stack.bin ++ "/zcore-worker", "--sock", stack.sock, "--cgroup-name", stack.cg_name, "--subid-base", "100000", "--zcore-host-id", "2001", "--state-dir", stack.base, "--ledger-dir", stack.base ++ "/ledger", "--keys-dir", stack.base ++ "/keys", "--secrets-dir", secrets }, stack.zid, -1, stack.cg_dir ++ "/daemon/cgroup.procs");
    var i: usize = 0;
    while (i < 60 and l.errno(l.access(stack.sock, 0)) != .SUCCESS) : (i += 1) stack.sleepMs(100);
    _ = l.chmod(stack.sock, 0o666);
}

fn writeFile(path: [:0]const u8, data: []const u8) void {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.write(@intCast(fd), data.ptr, data.len);
    _ = l.close(@intCast(fd));
}

fn freshDir(path: [:0]const u8) void {
    er.hostRun(&.{ "/usr/bin/rm", "-rf", path });
    er.mkdirOwned(path, 0o700);
}

/// `zc trace` (10-interfaces sec. 8): the daemon's user reads it, another uid is refused. The
/// record is longer than a log line, so its length is what is logged.
fn traced(buf: []u8, when: []const u8) !void {
    const rec = json(stack.zid, &.{"trace"}, buf);
    note("[zc trace] {s}: {d} bytes\n", .{ when, rec.len });
    const want = [_][]const u8{ "\"written\":", "\"worker_started\"", "\"ledger_sync\"", "\"request_received\"" };
    for (want) |w| if (std.mem.indexOf(u8, rec, w) == null) return error.ExpectationFailed;
    try check("trace (other)", json(other, &.{"trace"}, buf), &.{"\"code\":\"denied\""});
}

test "C09.3-b every zc command answers one record, as the requester and as another uid" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    restart(&st);
    var hex: [64]u8 = undefined;
    try stack.sha256Hex("/usr/bin/python3.13", &hex);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try std.fmt.bufPrint(&pb,
        \\.{{ .version=1, .name="cmd", .command=.{{"/usr/bin/python3.13"}},
        \\ .paths=.{{.{{.tree="{s}",.rights=.{{.read,.write}}}}}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ stack.proj, hex }));
    const script = "import time\nopen('" ++ stack.proj ++ "/f','w').write('one\\n')\nprint('READY',flush=True)\ntime.sleep(4)\nopen('" ++ stack.proj ++ "/f','w').write('two\\n')\ntime.sleep(40)\n";
    var p: [2]i32 = undefined;
    _ = l.pipe2(&p, .{});
    const run = stack.spawn(&.{ stack.bin ++ "/zc", "--json", "run", "--sock", stack.sock, "--wall", "60", "--profile", "/tmp/t01-profile.zon", "--", "/usr/bin/python3.13", "-c", script }, stack.zid, p[1], null);
    _ = l.close(p[1]);
    var rb: [4096]u8 = undefined;
    if (std.mem.indexOf(u8, rb[0..stack.readUntil(p[0], "READY", &rb, 20000)], "READY") == null) return error.CellDidNotStart;
    var b: [8192]u8 = undefined;
    var sa: [128]u8 = undefined;
    var sb: [128]u8 = undefined;
    const me = stack.zid;
    try check("ls", json(me, &.{"ls"}, &b), &.{ "\"cells\":[{\"id\":1", "\"state\":\"running\"" });
    try check("top --once", json(me, &.{ "top", "--once" }, &b), &.{ "\"id\":1", "\"wall_left_ms\"", "\"last_kind\"" });
    try check("top --once (other)", json(other, &.{ "top", "--once" }, &b), &.{"\"cells\":[]"});
    var tb: [1024 * 1024]u8 = undefined;
    try traced(&tb, "during the run");
    const ra = json(me, &.{ "snap", "1" }, &b);
    try check("snap", ra, &.{ "\"cell\":1", "\"snapshot\":" });
    const snap_a = try str(ra, "snapshot", &sa);
    stack.sleepMs(5000); // the file changed
    const snap_b = try str(json(me, &.{ "snap", "1" }, &b), "snapshot", &sb);
    try check("ledger keys", json(me, &.{ "ledger", "keys" }, &b), &.{ "\"host\":", "\"ed25519\":", "\"ml_dsa_65\":" });
    writeFile("/tmp/zc-cmd-grant.zon", ".{ .secrets = .{ .{ .name = \"tok\", .rights = .{.fd} } } }");
    const g = json(me, &.{ "grant", "1", "/tmp/zc-cmd-grant.zon" }, &b);
    try check("grant", g, &.{ "\"cell\":1", "\"handle\":" });
    var hb: [16]u8 = undefined;
    const at = std.mem.indexOf(u8, g, "\"handle\":").? + 9;
    const handle = try std.fmt.bufPrintSentinel(&hb, "{s}", .{std.mem.trimEnd(u8, g[at..], "}")}, 0);
    try check("revoke", json(me, &.{ "revoke", "1", handle }, &b), &.{ "\"cell\":1", "\"revoked\":[" });
    try check("grant (other)", json(other, &.{ "grant", "1", "/tmp/zc-cmd-grant.zon" }, &b), &.{"\"code\":\"not_found\""});
    try check("stop (other)", json(other, &.{ "stop", "1" }, &b), &.{"\"code\":\"not_found\""});
    try check("rollback", json(me, &.{ "rollback", "1", snap_a }, &b), &.{ "\"cell\":1", "\"snapshot\":" });
    _ = stack.readUntil(p[0], "READY", &rb, 20000); // the cell built again
    try check("stop", json(me, &.{ "stop", "1" }, &b), &.{ "\"cell\":1", "\"state\":\"stopping\"" });
    const rn = stack.readUntil(p[0], "\"cause\"", &rb, 20000);
    stack.reap(run);
    _ = l.close(p[0]);
    try check("run", std.mem.trim(u8, rb[0..rn], " \r\n")[std.mem.lastIndexOf(u8, rb[0..rn], "{\"v\":") orelse 0 ..], &.{ "\"cell\":1", "\"cause\":\"stop:requester\"" });
    try check("ledger", json(me, &.{ "ledger", "1", "--kind", "cell.end" }, &b), &.{ "\"kind\":\"cell.end\"", "\"hash\":", "\"time_utc\":" });
    try check("ledger verify", json(me, &.{ "ledger", "verify", "1" }, &b), &.{ "\"ok\":true", "\"streams\":2" });
    try check("ledger verify (other)", json(other, &.{ "ledger", "verify", "1" }, &b), &.{"\"code\":\"not_found\""});
    try check("diff", json(me, &.{ "diff", "1", snap_a, snap_b }, &b), &.{ "\"changes\":[", "\"change\":\"modified\"" });
    freshDir(dest);
    try check("recover", json(me, &.{ "recover", "1", "--snapshot", snap_a, dest }, &b), &.{ "\"cell\":1", "\"files\":1" });
    freshDir(dest ++ "2");
    try check("replay", json(me, &.{ "replay", "--from", snap_a, "--to", snap_b, "1", dest ++ "2" }, &b), &.{ "\"from\":", "\"files\":1" });
    freshDir(dest ++ "3");
    try check("recover (other)", json(other, &.{ "recover", "1", dest ++ "3" }, &b), &.{"\"code\":\"not_found\""});
    try check("merge", json(me, &.{ "merge", "1", snap_b }, &b), &.{ "\"cell\":1", "\"hash\":", "\"applied\":[]" });
    // The fork's command reads no input: the daemon's standard input is the test runner's.
    const forked = try std.fmt.bufPrint(&pb,
        \\.{{ .version=1, .name="fork", .command=.{{"/usr/bin/python3.13","-c","pass"}},
        \\ .paths=.{{.{{.tree="{s}",.rights=.{{.read,.write}}}}}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ stack.proj, hex });
    writeFile("/tmp/zc-cmd-fork.zon", forked);
    try check("fork", json(me, &.{ "fork", "--wall", "3", "--profile", "/tmp/zc-cmd-fork.zon", "1", snap_a }, &b), &.{ "\"source\":1", "\"status\":\"exited\"" });
    // The same profile with `memfd_exec`, which the source had not, is refused (FK-02, EX-09).
    var wb: [1024]u8 = undefined;
    const wide = try std.fmt.bufPrint(&wb, ".{{ .memfd_exec=true,{s}", .{forked[2..]});
    writeFile("/tmp/zc-cmd-wide.zon", wide);
    const asked = [_][:0]const u8{ "fork", "--profile", "/tmp/zc-cmd-wide.zon", "1", snap_a };
    try check("fork (memfd_exec)", json(me, &asked, &b), &.{"\"code\":\"unavailable\""});
    try check("usage", json(me, &.{ "stop", "x" }, &b), &.{"\"code\":\"usage\""});
    try traced(&tb, "after the run");
}

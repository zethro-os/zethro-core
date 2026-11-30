//! EX-10 and EX-08 on the whole stack: an `exec` entry grants the run of its file alone. The
//! shell listed with its hash runs and its entry carries the hash, and unlisted it is refused; a
//! static position-independent program listed runs as itself; a listed file in a read-only tree
//! without `exec` runs and an unlisted one there does not; a listed file in a tree the cell
//! writes without `exec` gets no rule; a listed file changed in an `exec` tree is refused. And
//! `/dev/null` opens with `O_CREAT`, as a runtime's process start does (02-cells sec. 5).
//! A build VM with the compiler in `/opt/zig` only; elsewhere not run.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");

const note = stack.note;
const requester: u32 = 3001;
const top = "/srv/zc-right";
const ro = top ++ "/ro"; // read, no exec
const rw = top ++ "/rw"; // read and write, no exec
const tree = top ++ "/tree"; // read, write and exec
const python = "/usr/bin/python3.13";
const dash = "/usr/bin/dash"; // what `/bin/sh` resolves to
const sp = "/usr/local/bin/zc-right-sp";

const script =
    \\import os, subprocess
    \\R = "/srv/zc-right/"
    \\def run(*p):
    \\    try:
    \\        return "ok %d" % subprocess.run(p).returncode
    \\    except OSError as e:
    \\        return "errno %d" % e.errno
    \\try:
    \\    os.close(os.open("/dev/null", os.O_RDONLY | os.O_CREAT)); print("devnull ok")
    \\except OSError as e:
    \\    print("devnull errno", e.errno)
    \\print("shell", run("/bin/sh", "-c", "exit 7"))
    \\print("static", run("/usr/local/bin/zc-right-sp"))
    \\print("listed", run(R + "ro/a"))
    \\print("unlisted", run(R + "ro/b"))
    \\print("writable", run(R + "rw/a"))
    \\print("same", run(R + "tree/a"))
    \\with open(R + "tree/a", "ab") as f:
    \\    f.write(b"\0")
    \\print("changed", run(R + "tree/a"))
;

/// The profile: the three trees, and the entries; with `shell` the shell's among them.
fn profile(buf: []u8, shell: bool) ![]const u8 {
    var hp: [64]u8 = undefined;
    var hd: [64]u8 = undefined;
    var hs: [64]u8 = undefined;
    var ht: [64]u8 = undefined;
    try stack.sha256Hex(python, &hp);
    try stack.sha256Hex(dash, &hd);
    try stack.sha256Hex(sp, &hs);
    try stack.sha256Hex("/usr/bin/true", &ht);
    var sb: [128]u8 = undefined;
    const e = ".{{.path=\"{s}\",.sha256=\"{s}\",.args=.any}},";
    const listed = if (shell) try std.fmt.bufPrint(&sb, e, .{ dash, hd }) else "";
    return std.fmt.bufPrint(buf, ".{{ .version=1, .name=\"right\", .command=.{{\"{s}\"}}, " ++
        ".paths=.{{.{{.tree=\"" ++ ro ++ "\",.rights=.{{.read}}}}," ++
        ".{{.tree=\"" ++ rw ++ "\",.rights=.{{.read,.write}}}}," ++
        ".{{.tree=\"" ++ tree ++ "\",.rights=.{{.read,.write,.exec}}}}}}, .exec=.{{" ++
        e ++ e ++ e ++ e ++ e ++ "{s}}} }}\n", .{
        python, python, hp, sp, hs, ro ++ "/a", ht, rw ++ "/a", ht, tree ++ "/a", ht, listed,
    });
}

fn run(out: []u8) []const u8 {
    return out[0..stack.zcAs(requester, &.{
        "run", "--sock", stack.sock, "--wall", "30", "--profile", "/tmp/t01-profile.zon",
        "--",  python,   "-c",       script,
    }, out)];
}

fn want(got: []const u8, lines: []const []const u8) !void {
    for (lines) |line| if (std.mem.indexOf(u8, got, line) == null) {
        note("EX-10 lacks {s}\n", .{line});
        return error.ExpectationFailed;
    };
}

/// The `exec` lines of the one cell's stream.
fn execLines(buf: []u8) ![]const u8 {
    var idb: [32]u8 = undefined;
    var idz: [32:0]u8 = undefined;
    const cell = try @import("sysdeny_stack.zig").onlyCell(&idb);
    const id = try std.fmt.bufPrintSentinel(&idz, "{s}", .{cell}, 0);
    const dir = stack.base ++ "/ledger";
    return buf[0..stack.zc(&.{ "ledger", id, "--kind", "exec", "--ledger-dir", dir }, buf)];
}

test "EX-10 an exec entry grants the run of its file alone; a static program runs as itself" {
    if (l.errno(l.access("/opt/zig/zig", 0)) != .SUCCESS) {
        note("EX-10: not run, /opt/zig is missing\n", .{});
        return error.SkipZigTest;
    }
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", top, sp });
    er.hostRun(&.{ "/usr/bin/rm", "-rf", top, sp });
    _ = l.mkdir(top, 0o755);
    for ([_][:0]const u8{ ro, rw, tree }) |d| _ = l.mkdir(d, 0o755);
    const src = "pub fn main() u8 {\n    return 7;\n}\n";
    const fd = l.open(top ++ "/sp.zig", .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644);
    if (l.errno(fd) != .SUCCESS) return error.ExpectationFailed;
    _ = l.write(@intCast(fd), src.ptr, src.len);
    _ = l.close(@intCast(fd));
    er.hostRun(&.{
        "/opt/zig/zig", "build-exe",          top ++ "/sp.zig", "-target",           "x86_64-linux-musl",
        "-static",      "-fPIE",              "-OReleaseSmall", "-femit-bin=" ++ sp, "--cache-dir",
        top ++ "/c",    "--global-cache-dir", top ++ "/g",
    });
    for ([_][:0]const u8{ ro ++ "/a", ro ++ "/b", rw ++ "/a", tree ++ "/a" }) |f| {
        er.hostRun(&.{ "/usr/bin/cp", "/usr/bin/true", f });
        _ = l.chown(f, requester, requester);
    }
    for ([_][:0]const u8{ ro, rw, tree }) |d| _ = l.chown(d, requester, requester);
    var pb: [2048]u8 = undefined;
    var out: [4096]u8 = undefined;

    stack.writeProfile(try profile(&pb, true));
    const got = run(&out);
    note("EX-10 [cell, the shell listed]\n{s}\n", .{got});
    try want(got, &.{ "devnull ok", "shell ok 7", "static ok 7", "listed ok 0", "unlisted errno 13" });
    try want(got, &.{ "writable errno 13", "same ok 0", "changed errno 13" });
    var lb: [64 * 1024]u8 = undefined;
    const text = try execLines(&lb);
    note("EX-10 [ledger]\n{s}\n", .{text});
    var hd: [64]u8 = undefined;
    try stack.sha256Hex(dash, &hd);
    var shell_line: [96]u8 = undefined;
    const at = "content={s} via=path path=" ++ dash ++ " ";
    const shell = try std.fmt.bufPrint(&shell_line, at, .{hd[0..16]});
    try want(text, &.{ shell, "via=path path=" ++ sp ++ " " });
    var changed: u32 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        const at_a = std.mem.indexOf(u8, line, "path=" ++ tree ++ "/a ") != null;
        if (at_a and std.mem.indexOf(u8, line, "outcome=refused") != null and
            std.mem.endsWith(u8, line, " hash")) changed += 1;
    }
    if (changed != 1) return error.ExpectationFailed;

    stack.writeProfile(try profile(&pb, false));
    const unlisted = run(&out);
    note("EX-10 [cell, the shell not listed]\n{s}\n", .{unlisted});
    try want(unlisted, &.{ "shell errno 13", "static ok 7" });
    note("EX-10: PASS\n", .{});
}

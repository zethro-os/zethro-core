//! EX-06 on the whole stack: a cell holds two granted copies of `true` in its writable tree,
//! changes one in its overlay and runs both; the changed one is refused with `EACCES` and an
//! `exec` entry flagged `hash`, the unchanged one runs. Then EX-07: with `fill_hashes` the daemon
//! hashes the host's file, so the changed copy is refused the same way, and a path the daemon
//! cannot read fails the request. A build VM only; elsewhere not run.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");

const note = stack.note;
const requester: u32 = 3001;
const top = "/srv/zc-pin";
const tree = top ++ "/tree";
const python = "/usr/bin/python3.13";

const script =
    \\import subprocess
    \\R = "/srv/zc-pin/tree/"
    \\def run(p):
    \\    try:
    \\        return "ok %d" % subprocess.run([p]).returncode
    \\    except OSError as e:
    \\        return "errno %d" % e.errno
    \\with open(R + "a", "ab") as f:
    \\    f.write(b"\0")
    \\print("changed", run(R + "a"))
    \\print("same", run(R + "b"))
;

fn profile(buf: []u8) ![]const u8 {
    var hp: [64]u8 = undefined;
    var ht: [64]u8 = undefined;
    try stack.sha256Hex(python, &hp);
    try stack.sha256Hex("/usr/bin/true", &ht);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="pin", .command=.{{"{s}"}},
        \\ .paths=.{{.{{.tree="{s}",.rights=.{{.read,.write,.exec}}}}}},
        \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}},
        \\  .{{.path="{s}/a",.sha256="{s}",.args=.any}},
        \\  .{{.path="{s}/b",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ python, tree, python, hp, tree, ht, tree, ht });
}

fn run(code: [:0]const u8, out: []u8) []const u8 {
    return out[0..stack.zcAs(requester, &.{
        "run", "--sock", stack.sock, "--wall", "30", "--profile", "/tmp/t01-profile.zon",
        "--",  python,   "-c",       code,
    }, out)];
}

/// A profile that names `path` without a hash and sets `fill_hashes`; `want` in the cell's output,
/// or with `want` empty the request refused, no line of the script printed (EX-07).
fn fill(comptime want: []const u8, comptime path: []const u8, out: []u8) !void {
    const paths = ".paths=.{.{.tree=\"" ++ tree ++ "\",.rights=.{.read,.write,.exec}}}, ";
    const execs = ".exec=.{.{.path=\"" ++ python ++ "\",.args=.any}," ++
        ".{.path=\"" ++ path ++ "\",.args=.any}} }\n";
    stack.writeProfile(".{ .version=1, .name=\"fill\", .command=.{\"" ++ python ++ "\"}, " ++
        ".fill_hashes=true, " ++ paths ++ execs);
    const got = run(script, out);
    note("EX-07 [cell] {s}: {s}\n", .{ path, got });
    const has = std.mem.indexOf(u8, got, if (want.len > 0) want else "same ") != null;
    const ok = if (want.len > 0) has else !has;
    if (!ok) return error.ExpectationFailed;
}

test "EX-06 a granted program changed in the cell does not run; an unchanged one does" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    _ = l.mkdir(top, 0o755);
    _ = l.mkdir(tree, 0o755); // the daemon's user reads it to fill hashes (EX-07)
    for ([_][:0]const u8{ tree ++ "/a", tree ++ "/b" }) |f| {
        er.hostRun(&.{ "/usr/bin/cp", "/usr/bin/true", f });
        _ = l.chown(f, requester, requester);
    }
    _ = l.chown(tree, requester, requester);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb));
    var out: [4096]u8 = undefined;
    const got = run(script, &out);
    note("EX-06 [cell]\n{s}\n", .{got});
    for ([_][]const u8{ "changed errno 13", "same ok 0" }) |line| {
        if (std.mem.indexOf(u8, got, line) == null) return error.ExpectationFailed;
    }
    var idb: [32]u8 = undefined;
    const id = try @import("sysdeny_stack.zig").onlyCell(&idb);
    var idz: [32:0]u8 = undefined;
    const idarg = try std.fmt.bufPrintSentinel(&idz, "{s}", .{id}, 0);
    var lb: [64 * 1024]u8 = undefined;
    const dir = stack.base ++ "/ledger";
    const query = [_][:0]const u8{ "ledger", idarg, "--kind", "exec", "--ledger-dir", dir };
    const text = lb[0..stack.zc(&query, &lb)];
    note("EX-06 [ledger]\n{s}\n", .{text});
    var refused: u32 = 0;
    var ran: u32 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        const has = struct {
            fn f(s: []const u8, n: []const u8) bool {
                return std.mem.indexOf(u8, s, n) != null;
            }
        }.f;
        if (has(line, "path=" ++ tree ++ "/a ") and has(line, "outcome=refused") and
            std.mem.endsWith(u8, line, " hash")) refused += 1;
        if (has(line, "path=" ++ tree ++ "/b ") and has(line, "outcome=allowed")) ran += 1;
    }
    note("EX-06 refused with hash {d}, unchanged ran {d}\n", .{ refused, ran });
    if (refused != 1 or ran != 1) return error.ExpectationFailed;

    try fill("changed errno 13", tree ++ "/a", &out); // filled from the host's unchanged file
    er.hostRun(&.{ "/usr/bin/cp", "/usr/bin/true", top ++ "/locked" });
    _ = l.chmod(top ++ "/locked", 0o600); // the host's root's: the daemon cannot read it
    try fill("", top ++ "/locked", &out);
    note("EX-06: PASS\n", .{});
}

const ld = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";

const loader_script =
    \\import os, subprocess
    \\L = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
    \\def run(*argv, **kw):
    \\    try:
    \\        return "ok %d" % subprocess.run(argv, **kw).returncode
    \\    except OSError as e:
    \\        return "errno %d" % e.errno
    \\print("loaded", run(L, "/usr/bin/true"))
    \\print("option", run(L, "--version"))
    \\fd = os.memfd_create("zcmem", 0)
    \\os.write(fd, open("/usr/bin/true", "rb").read())
    \\print("memfd", run("/proc/self/fd/%d" % fd, pass_fds=(fd,)))
;

test "EX-08 a granted loader runs its program, named and hashed; memfd_exec lets a memfd run" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    var hp: [64]u8 = undefined;
    var hl: [64]u8 = undefined;
    try stack.sha256Hex(python, &hp);
    try stack.sha256Hex(ld, &hl);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try std.fmt.bufPrint(&pb,
        \\.{{ .version=1, .name="loader", .command=.{{"{s}"}}, .memfd_exec=true,
        \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}},
        \\  .{{.path="{s}",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ python, python, hp, ld, hl }));
    var out: [4096]u8 = undefined;
    const got = out[0..stack.zc(&.{
        "run", "--sock", stack.sock, "--wall",      "30", "--profile", "/tmp/t01-profile.zon",
        "--",  python,   "-c",       loader_script,
    }, &out)];
    note("EX-08 [cell]\n{s}\n", .{got});
    for ([_][]const u8{ "loaded ok 0", "option errno 13", "memfd ok 0" }) |line| {
        if (std.mem.indexOf(u8, got, line) == null) return error.ExpectationFailed;
    }
    var idb: [32]u8 = undefined;
    var idz: [32:0]u8 = undefined;
    const cell = try @import("sysdeny_stack.zig").onlyCell(&idb);
    const id = try std.fmt.bufPrintSentinel(&idz, "{s}", .{cell}, 0);
    var lb: [64 * 1024]u8 = undefined;
    const dir = stack.base ++ "/ledger";
    const query = [_][:0]const u8{ "ledger", id, "--kind", "exec", "--ledger-dir", dir };
    const text = lb[0..stack.zc(&query, &lb)];
    const named = std.mem.indexOf(u8, text, "via=loader path=" ++ ld) != null and
        std.mem.indexOf(u8, text, " loaded=/usr/bin/true") != null;
    note("EX-08 [ledger] the loader and its program named {}\n", .{named});
    if (!named) return error.ExpectationFailed;
    note("EX-08: PASS\n", .{});
}

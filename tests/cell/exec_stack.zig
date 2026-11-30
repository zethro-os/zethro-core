//! `exec` entries on the whole stack (04-ledger LX-05, LX-10 to LX-13): a cell starts programs by
//! every route, the file the daemon's user cannot read among them, and its stream holds an entry
//! for each, with the file's hash, the way it came in, and no argument. Runs on a build VM only;
//! elsewhere it reports not run (PROCESS rule 11).

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");

const note = stack.note;
const requester: u32 = 3001;
const top = "/srv/zc-exec";
const tree = top ++ "/tree";
const python = "/usr/bin/python3.13";
const secret = "zc-exec-argument-text";

const script =
    \\import ctypes, os, shutil, subprocess
    \\R = "/srv/zc-exec/tree/"
    \\P = "/usr/bin/python3.13"
    \\def t(name, f):
    \\    try:
    \\        print(name, "ok", f())
    \\    except OSError as e:
    \\        print(name, "errno", e.errno)
    \\def run(*argv, **kw):
    \\    return subprocess.run(argv, stdout=subprocess.DEVNULL, **kw).returncode
    \\def hidden():
    \\    shutil.copyfile("/usr/bin/true", R + "hidden")
    \\    os.chmod(R + "hidden", 0o111)
    \\    return run(R + "hidden")
    \\def link():
    \\    os.symlink(P, R + "link")
    \\    return run(R + "link", "-c", "pass")
    \\def fexec():
    \\    fd = os.memfd_create("zcmem", 0)
    \\    os.write(fd, open("/usr/bin/true", "rb").read())
    \\    run("/proc/self/fd/%d" % fd, pass_fds=(fd,))
    \\    pid = os.fork()
    \\    if pid == 0:
    \\        os.execve(fd, ["zcmem"], {})
    \\    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    \\def loaderfd():
    \\    fd = os.open("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", os.O_RDONLY)
    \\    return run("/proc/self/fd/%d" % fd, P, "-c", "pass", pass_fds=(fd,))
    \\def alias(path):
    \\    fd = os.memfd_create("zcalias", 0)
    \\    os.write(fd, open("/usr/bin/true", "rb").read())
    \\    try:
    \\        return run(path % fd, pass_fds=(fd,))
    \\    finally:
    \\        os.close(fd)
    \\def linked(path):
    \\    def go():
    \\        os.symlink(path, R + "alias")
    \\        return run(R + "alias")
    \\    return go
    \\def errno_of(nr, *args):
    \\    lib = ctypes.CDLL(None, use_errno=True)
    \\    lib.syscall.argtypes = [ctypes.c_long] + [ctypes.c_ulong] * len(args)
    \\    lib.syscall(nr, *args)
    \\    return ctypes.get_errno()
    \\t("plain", lambda: run(P, "-c", "pass", "zc-exec-argument-text"))
    \\t("relative", lambda: run("./python3.13", "-c", "pass", cwd="/usr/bin"))
    \\t("link", link)
    \\t("hidden", hidden)
    \\t("loader", lambda: run("/lib64/ld-linux-x86-64.so.2", P, "-c", "pass"))
    \\t("memfd", fexec)
    \\t("loader-fd", loaderfd)
    \\t("landlock", lambda: run("/usr/bin/id"))
    \\t("badptr", lambda: errno_of(59, 1, 0, 0))
    \\t("highptr", lambda: errno_of(59, 2**64 - 1, 0, 0))
    \\t("missing", lambda: run("/zc-exec-missing"))
    \\t("dotted", lambda: alias("/proc/./self/fd/%d"))
    \\t("symlinked", lambda: alias(R + "alias") if linked("/proc/self/exe")() else 0)
    \\t("second-listener", lambda: errno_of(317, 1, 8, 0))
    \\shutil.copyfile("/usr/bin/true", R + "quick")
    \\os.chmod(R + "quick", 0o755)
    \\def shm(target, name):
    \\    os.symlink(target, "/dev/shm/" + name)
    \\    return run("/dev/shm/" + name)
    \\t("shm-link", lambda: shm(R + "hidden", "x"))
    \\t("shm-proc", lambda: shm("/proc/self/exe", "y"))
    \\def numbered():
    \\    fd = os.open(R + "quick", os.O_PATH)
    \\    return run("/proc/%d/fd/%d" % (os.getpid(), fd), pass_fds=(fd,))
    \\t("numbered", numbered)
    \\t("unmapped", lambda: run(R + "unmapped"))
    \\t("directory", lambda: run(R))
    \\ran = refused = 0
    \\for _ in range(400):
    \\    try:
    \\        ran += run(R + "quick") == 0
    \\    except PermissionError:
    \\        refused += 1
    \\print("storm", ran, refused)
    \\
;

fn profile(buf: []u8, per_second: u32) ![]const u8 {
    var hex: [64]u8 = undefined;
    try stack.sha256Hex(python, &hex);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="exec", .command=.{{"{s}"}},
        \\ .exec_rate={d},
        \\ .paths=.{{.{{.tree="{s}",.rights=.{{.read,.write,.exec}}}}}},
        \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ python, per_second, tree, python, hex });
}

fn linesWith(text: []const u8, a: []const u8, b: []const u8) u32 {
    var n: u32 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (std.mem.indexOf(u8, line, a) != null and std.mem.indexOf(u8, line, b) != null) n += 1;
    }
    return n;
}

fn need(text: []const u8, a: []const u8, b: []const u8, at_least: u32) !void {
    const n = linesWith(text, a, b);
    note("LX-10 {s} {s}: {d} lines\n", .{ a, b, n });
    if (n < at_least) return error.ExpectationFailed;
}

/// `storm RAN REFUSED` of the cell's output.
fn stormOf(cell: []const u8) ![2]u32 {
    const key = "storm ";
    const at = (std.mem.indexOf(u8, cell, key) orelse return error.ExpectationFailed) + key.len;
    var it = std.mem.tokenizeAny(u8, cell[at..], " \n");
    const ran = it.next() orelse return error.ExpectationFailed;
    const refused = it.next() orelse return error.ExpectationFailed;
    return .{ try std.fmt.parseInt(u32, ran, 10), try std.fmt.parseInt(u32, refused, 10) };
}

/// LX-13: past the limit a start does not run, and each is one refused entry, no summary.
fn rate(text: []const u8, ran: u32, refused: u32) !void {
    const allowed = linesWith(text, "path=" ++ tree ++ "/quick", "outcome=allowed");
    const entries = linesWith(text, "outcome=refused", "via=path path= ");
    note("LX-13 ran {d} refused {d}: {d} + {d} entries\n", .{ ran, refused, allowed, entries });
    if (ran + refused != 400 or refused == 0) return error.ExpectationFailed;
    if (allowed != ran or entries != refused) return error.ExpectationFailed;
}

/// The cell's ledger as text and as JSON, its verification, and every check of the entries.
fn judge(id: []const u8, cell: []const u8) !void {
    const dir = stack.base ++ "/ledger";
    var ids: [32:0]u8 = undefined;
    const idz = try std.fmt.bufPrintSentinel(&ids, "{s}", .{id}, 0);
    var tb: [256 * 1024]u8 = undefined;
    const text = tb[0..stack.zc(&.{ "ledger", idz, "--kind", "exec", "--ledger-dir", dir }, &tb)];
    note("LX-10 [ledger]\n{s}\n", .{text});
    var hex: [64]u8 = undefined;
    try stack.sha256Hex(python, &hex);
    var want: [24]u8 = undefined;
    const py_hash = try std.fmt.bufPrint(&want, "content={s}", .{hex[0..16]});
    try need(text, "via=path path=" ++ python ++ " pid=2 ppid=1", py_hash, 1);
    try need(text, "via=path path=" ++ python, py_hash, 3); // plain, relative, the link
    try need(text, "via=loader path=", "ld-linux-x86-64.so.2", 1);
    try need(text, "via=memfd path=/memfd:zcmem", "ungranted", 1); // EX-09: the first refused
    try need(text, "path=" ++ tree ++ "/hidden", "via=path", 2); // by name, by a `/dev/shm` link
    try need(text, "path=/usr/bin/id", "outcome=allowed", 1);
    try need(text, "outcome=failed", "via=path", 2); // the two bad pointers
    try std.testing.expectEqual(@as(u32, 0), linesWith(text, "zc-exec-missing", "path="));
    try std.testing.expectEqual(@as(u32, 0), linesWith(text, "zcalias", "path="));
    const unread = linesWith(text, "path=" ++ tree ++ "/hidden", "unread");
    try std.testing.expectEqual(@as(u32, 0), unread);
    try need(text, "path=" ++ tree ++ "/unmapped", "outcome=failed", 1);
    try need(text, "path=" ++ tree ++ "/ ", "outcome=failed", 1); // not a regular file
    const unhashed = linesWith(text, "outcome=allowed", "content=0000000000000000");
    try std.testing.expectEqual(@as(u32, 0), unhashed);
    const storm = try stormOf(cell);
    try rate(text, storm[0], storm[1]);
    var jb: [512 * 1024]u8 = undefined;
    const json = jb[0..stack.zc(&.{ "--json", "ledger", idz, "--ledger-dir", dir }, &jb)];
    var sb: [2 * secret.len]u8 = undefined;
    const sec_hex = try std.fmt.bufPrint(&sb, "{x}", .{secret});
    if (std.mem.indexOf(u8, json, sec_hex) != null) return error.ArgumentInLedger;
    if (std.mem.indexOf(u8, json, secret) != null) return error.ArgumentInLedger;
    var vb: [4096]u8 = undefined;
    const keys = stack.base ++ "/keys";
    const check = [_][:0]const u8{ "ledger", "verify", "--ledger-dir", dir, "--keys-dir", keys };
    const verify = vb[0..stack.zc(&check, &vb)];
    note("LX-10 [verify] {s}", .{verify});
    if (std.mem.indexOf(u8, verify, "ok true") == null) return error.ExpectationFailed;
}

test "LX-05 every program a cell starts is an entry before it runs, by every route" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    _ = l.mkdir(top, 0o755);
    _ = l.mkdir(tree, 0o700);
    _ = l.chown(tree, requester, requester);
    const unmapped = tree ++ "/unmapped"; // the host's root's, which no id of the cell maps
    er.hostRun(&.{ "/usr/bin/cp", "/usr/bin/true", unmapped });
    _ = l.chmod(unmapped, 0o111);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb, 64));
    var out: [4096]u8 = undefined;
    const n = stack.zcAs(requester, &.{
        "run",                  "--sock", stack.sock, "--wall", "60",   "--profile",
        "/tmp/t01-profile.zon", "--",     python,     "-c",     script,
    }, &out);
    const got = out[0..n];
    note("LX-05 [cell]\n{s}\n", .{got});
    const expected = [_][]const u8{
        "highptr ok 1",       "missing errno 2",      "dotted errno 2",
        "symlinked errno 2",  "second-listener ok 1", "shm-link ok 0",
        "shm-proc errno 2",   "numbered errno 40",    "unmapped errno 13",
        "directory errno 13", "plain ok 0",           "relative ok 0",
        "link ok 0",          "hidden ok 0",          "loader errno 13",
        "loader-fd errno 13", "memfd errno 13",       "landlock errno 13",
        "badptr ok 1",
    };
    for (expected) |line| if (std.mem.indexOf(u8, got, line) == null) {
        note("LX-05 lacks {s}\n", .{line});
        return error.ExpectationFailed;
    };
    var idb: [32]u8 = undefined;
    try judge(try @import("sysdeny_stack.zig").onlyCell(&idb), got);
    stack.writeProfile(try profile(&pb, 65536));
    const high = stack.zcAs(requester, &.{
        "run",                  "--sock", stack.sock, "--wall", "60",           "--profile",
        "/tmp/t01-profile.zon", "--",     python,     "-c",     "print('ran')",
    }, &out);
    note("LX-13 above the daemon's rate: {s}\n", .{out[0..high]});
    if (std.mem.indexOf(u8, out[0..high], "ran\n") != null) return error.ExpectationFailed;
    note("LX-05: PASS\n", .{});
}

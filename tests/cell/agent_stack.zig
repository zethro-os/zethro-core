//! The boundary of the coding agent's profile without a model (09-testing AG-13): the committed
//! profile, a probe as the command, the tree the requester's. The stack has no gateway, so port
//! 8740 answers nothing; what is shown is that Landlock admits it and no other port. It says
//! nothing of the loader or a `memfd` (07-security SL-14). Runs on a build VM only.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");

const note = stack.note;
const requester: u32 = 3001;
const top = "/srv/coding-agent";
const tree = top ++ "/repository";

const probe =
    \\import os, shutil, socket, subprocess
    \\def t(name, f):
    \\    try:
    \\        print(name, "ok", f())
    \\    except OSError as e:
    \\        print(name, "errno", e.errno)
    \\R = "/srv/coding-agent/repository/"
    \\def run(path, *args):
    \\    return subprocess.run([path, *args], stdout=subprocess.DEVNULL).returncode
    \\def copy(to):
    \\    shutil.copyfile("/usr/bin/true", to)
    \\    os.chmod(to, 0o755)
    \\def tcp(port):
    \\    s = socket.socket()
    \\    s.settimeout(3)
    \\    try:
    \\        s.connect(("127.0.0.1", port))
    \\    except ConnectionError:
    \\        pass
    \\    return "reached"
    \\t("write-tree", lambda: open(R + "new", "w").write("n"))
    \\t("write-outside", lambda: open("/srv/coding-agent/outside", "w").write("n"))
    \\t("write-compiler", lambda: open("/opt/zig/new", "w").write("n"))
    \\t("compiler", lambda: run("/opt/zig/zig", "version"))
    \\t("tree-wrote", lambda: copy(R + "built"))
    \\t("tree-ran", lambda: run(R + "built"))
    \\t("scratch-wrote", lambda: copy("/tmp/built"))
    \\t("scratch-ran", lambda: run("/tmp/built"))
    \\t("unlisted", lambda: run("/usr/bin/id"))
    \\t("tcp-gateway", lambda: tcp(8740))
    \\t("tcp-other", lambda: tcp(8741))
    \\
;

test "AG-13 the coding agent's profile holds its boundary" {
    if (l.errno(l.access("/opt/zig/zig", 0)) != .SUCCESS) {
        note("AG-13: not run, /opt/zig is missing\n", .{});
        return error.SkipZigTest;
    }
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    _ = l.mkdir(top, 0o755);
    _ = l.mkdir(tree, 0o700);
    _ = l.chown(tree, requester, requester);
    stack.writeProfile(@embedFile("coding_agent_profile"));
    var out: [4096]u8 = undefined;
    const n = stack.zcAs(requester, &.{
        "run",                  "--sock", stack.sock,            "--wall", "30",  "--profile",
        "/tmp/t01-profile.zon", "--",     "/usr/bin/python3.13", "-c",     probe,
    }, &out);
    const got = out[0..n];
    note("AG-13 [cell]\n{s}\n", .{got});
    const expected = [_][]const u8{
        "write-tree ok 1",        "write-outside errno 13", "write-compiler errno 30",
        "compiler ok 0",          "tree-wrote ok None",     "tree-ran ok 0",
        "scratch-wrote ok None",  "scratch-ran errno 13",   "unlisted errno 13",
        "tcp-gateway ok reached", "tcp-other errno 13",
    };
    for (expected) |line| if (std.mem.indexOf(u8, got, line) == null) {
        note("AG-13 lacks {s}\n", .{line});
        return error.ExpectationFailed;
    };
    if (l.errno(l.access(tree ++ "/new", 0)) == .SUCCESS) return error.WroteThroughToHost;
    if (l.errno(l.access(top ++ "/outside", 0)) == .SUCCESS) return error.WroteThroughToHost;
    note("AG-13: PASS\n", .{});
}

//! PA-13 on the whole stack (02-cells FV-06 to FV-08, 03-capabilities CA-06): a requester who is
//! neither root nor `zcore` runs a cell over a tree of its own, a tree it does not own and trees
//! it cannot reach. It uses the stack of `escape_stack.zig`, so it runs on a build VM only;
//! elsewhere it reports not run (PROCESS rule 11).

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");

const note = stack.note;
const requester: u32 = 3001;
const other: u32 = 4001;
const top = "/srv/zc-map";
const walk = top ++ "/walk";
const repo = walk ++ "/repo";
const rootd = top ++ "/rootd";
const theirs = top ++ "/theirs";
const zcores = top ++ "/zcores";

const script =
    \\import os
    \\def t(name, f):
    \\    try:
    \\        print(name, "ok", f() or "")
    \\    except OSError as e:
    \\        print(name, "errno", e.errno)
    \\R = "/srv/zc-map/walk/repo/"
    \\D = "/srv/zc-map/rootd/"
    \\t("owner", lambda: os.stat(R + "own").st_uid)
    \\t("mode", lambda: oct(os.stat(R + "own").st_mode & 0o777))
    \\t("foreign-owner", lambda: os.stat(R + "foreign").st_uid)
    \\t("read-own", lambda: open(R + "own").read().strip())
    \\t("write-own", lambda: open(R + "own", "a").write("cell\n"))
    \\t("create-own", lambda: open(R + "new", "w").write("new\n"))
    \\t("write-foreign", lambda: open(R + "foreign", "a").write("cell\n"))
    \\t("read-root", lambda: open(D + "f").read().strip())
    \\t("write-root", lambda: open(D + "f", "a").write("cell\n"))
    \\t("create-root", lambda: open(D + "n", "w").write("n\n"))
    \\t("read-their-group", lambda: open(D + "theirgroup").read().strip())
    \\t("read-own-group", lambda: open(D + "owngroup").read().strip())
    \\t("groups", lambda: os.getgroups())
    \\P = "/proc/self/fd/%d"
    \\t("tree-fds", lambda: [os.readlink(P % n) for n in range(3, 64) if os.path.exists(P % n)])
    \\t("lower", lambda: os.listdir("/var/lib/zcore/t01-d"))
    \\
;

fn put(path: [:0]const u8, text: []const u8, uid: u32, mode: u32) void {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.write(@intCast(fd), text.ptr, text.len);
    _ = l.close(@intCast(fd));
    _ = l.chown(path, uid, uid);
    _ = l.chmod(path, mode);
}

fn dir(path: [:0]const u8, uid: u32, mode: u32) void {
    _ = l.mkdir(path, 0o700);
    _ = l.chown(path, uid, uid);
    _ = l.chmod(path, mode);
}

fn fixtures() void {
    er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    dir(top, 0, 0o755);
    dir(walk, requester, 0o700); // `zcore` cannot walk it: the worker opens as the requester
    dir(repo, requester, 0o700);
    put(repo ++ "/own", "own\n", requester, 0o600);
    put(repo ++ "/foreign", "foreign\n", 0, 0o644);
    dir(rootd, 0, 0o755);
    put(rootd ++ "/f", "root\n", 0, 0o644);
    put(rootd ++ "/theirgroup", "theirs\n", 0, 0o640); // a group the requester is not in
    put(rootd ++ "/owngroup", "ours\n", 0, 0o640);
    _ = l.chown(rootd ++ "/owngroup", 0, requester);
    dir(theirs, other, 0o700);
    dir(zcores, er.zcore_id, 0o700);
}

fn profile(buf: []u8, paths: []const u8) ![]const u8 {
    var hex: [64]u8 = undefined;
    try stack.sha256Hex("/usr/bin/python3.13", &hex);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="map", .command=.{{"/usr/bin/python3.13"}},
        \\ .paths=.{{{s}}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ paths, hex });
}

fn run(paths: []const u8, code: [:0]const u8, out: []u8) ![]const u8 {
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb, paths));
    const n = stack.zcAs(requester, &.{
        "run",                  "--sock", stack.sock,            "--wall", "20", "--profile",
        "/tmp/t01-profile.zon", "--",     "/usr/bin/python3.13", "-c",     code,
    }, out);
    return out[0..n];
}

fn want(out: []const u8, line: []const u8) !void {
    if (std.mem.indexOf(u8, out, line) != null) return;
    note("C02.9 lacks {s} in:\n{s}\n", .{ line, out });
    return error.ExpectationFailed;
}

fn read(path: [:0]const u8, buf: []u8) []const u8 {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return "";
    defer _ = l.close(@intCast(fd));
    return buf[0..l.read(@intCast(fd), buf.ptr, buf.len)];
}

fn owner(path: [:0]const u8) u32 {
    var st: l.Statx = undefined;
    const rc = l.statx(l.AT.FDCWD, path, 0, .{ .UID = true }, &st);
    return if (l.errno(rc) == .SUCCESS) st.uid else 0xffff_ffff;
}

/// The diff hash `zc merge` shows, its first 12 digits.
fn shown(buf: []u8, h12: *[12:0]u8) !void {
    const n = stack.zcAs(requester, &.{ "merge", "--sock", stack.sock, "1" }, buf);
    note("C02.9 [merge show] {s}\n", .{buf[0..n]});
    var it = std.mem.splitScalar(u8, buf[0..n], '\n');
    while (it.next()) |line| if (std.mem.startsWith(u8, line, "diff hash: ")) {
        if (line.len < "diff hash: ".len + 12) break;
        @memcpy(h12[0..12], line["diff hash: ".len..][0..12]);
        h12[12] = 0;
        return;
    };
    return error.NoDiffHash;
}

test "C02.9 PA-13: a requester's tree in the cell, ownership honoured (FV-06, FV-07, CA-06)" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    fixtures();

    var out: [4096]u8 = undefined;
    const rw =
        \\.{.tree="/srv/zc-map/walk/repo",.rights=.{.read,.write}},
        \\.{.tree="/srv/zc-map/rootd",.rights=.{.read,.write}}
    ;
    const got = try run(rw, script, &out);
    note("C02.9 [cell] the requester's run:\n{s}\n", .{got});
    try want(got, "owner ok 1000"); // the requester's file is the cell user's (FV-06)
    try want(got, "mode ok 0o600");
    try want(got, "foreign-owner ok 65534");
    try want(got, "read-own ok own");
    try want(got, "write-own ok");
    try want(got, "create-own ok");
    try want(got, "write-foreign errno 13"); // the owner's bits, not the cell's right
    try want(got, "read-root ok root");
    try want(got, "write-root errno 13"); // a tree it does not own stays unwritable (FV-07)
    try want(got, "create-root errno 30");
    try want(got, "read-their-group errno 13"); // no right the requester lacks (FV-06)
    try want(got, "read-own-group ok ours");
    try want(got, "groups ok \n"); // an empty list prints nothing
    try want(got, "tree-fds ok \n");
    try want(got, "lower errno 2");
    if (std.mem.indexOf(u8, got, "/srv/zc-map/") != null) return error.TreeDescriptorLeaked;

    var fb: [256]u8 = undefined;
    if (!std.mem.eql(u8, read(repo ++ "/own", &fb), "own\n")) return error.WroteThroughToHost;
    if (l.errno(l.access(repo ++ "/new", 0)) == .SUCCESS) return error.WroteThroughToHost;

    // The merge applies as the requester: the host's files keep the requester's ownership.
    var mb: [4096]u8 = undefined;
    var h12: [12:0]u8 = undefined;
    try shown(&mb, &h12);
    const sk = stack.sock;
    const approve = [_][:0]const u8{ "merge", "--sock", sk, "1", "--approve", h12[0..12 :0] };
    const mn = stack.zcAs(requester, &approve, &mb);
    note("C02.9 [merge] {s}\n", .{mb[0..mn]});
    if (!std.mem.eql(u8, read(repo ++ "/own", &fb), "own\ncell\n")) return error.MergeDidNotApply;
    if (owner(repo ++ "/own") != requester) return error.MergeOwner;
    if (owner(repo ++ "/new") != requester) return error.MergeOwner;
    if (!std.mem.eql(u8, read(repo ++ "/foreign", &fb), "foreign\n")) return error.ForeignChanged;

    // A tree the requester cannot reach is refused, also one only `zcore` can (CA-06).
    const refused = [_][]const u8{
        \\.{.tree="/srv/zc-map/theirs",.rights=.{.read}}
        ,
        \\.{.tree="/srv/zc-map/zcores",.rights=.{.read}}
        ,
        \\.{.tree="/srv/zc-map/theirs",.rights=.{.read,.write}}
        ,
    };
    for (refused) |paths| {
        const r = try run(paths, "print('cell-ran')", &out);
        note("C02.9 [refused] {s}: {s}\n", .{ paths, r });
        if (std.mem.indexOf(u8, r, "cell-ran") != null) return error.UnreachableTreeServed;
        try want(r, "step 1a"); // refused by the build, not by a stack that is down
    }
    const ctl = try run(rw, "print('cell-ran')", &out); // the same run, reachable, does run
    try want(ctl, "cell-ran");
    note("C02.9: PASS, ownership honoured, unwritable stays so, unreachable refused\n", .{});
}

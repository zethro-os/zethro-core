//! EC-33 (T01): a symbolic link in the overlay pointing outside the write tree, then `zc merge`,
//! from a cell the daemon runs; see `escape_stack.zig` for the stack it needs.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const note = stack.note;
const spawn = stack.spawn;
const reap = stack.reap;
const readUntil = stack.readUntil;
const zc = stack.zc;
const up = stack.up;
const down = stack.down;
const sha256Hex = stack.sha256Hex;
const writeProfile = stack.writeProfile;
const bin = stack.bin;
const sock = stack.sock;
const proj = stack.proj;
const outside = stack.outside;
const zid = stack.zid;
const er = @import("escape_kit.zig");

fn readSmall(path: [:0]const u8, buf: []u8) []const u8 {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return "";
    defer _ = l.close(@intCast(fd));
    const r = l.read(@intCast(fd), buf.ptr, buf.len);
    return if (l.errno(r) == .SUCCESS) buf[0..r] else "";
}

/// Whether the merge report names `name` as refused because its link leaves the tree (MG-06).
fn reportedLeaving(result: []const u8, name: []const u8) bool {
    var it = std.mem.splitScalar(u8, result, '\n');
    while (it.next()) |line| {
        if (std.mem.indexOf(u8, line, "refused (symbolic link leaves the tree)") != null and std.mem.endsWith(u8, line, name)) return true;
    }
    return false;
}

fn readLink(path: [:0]const u8, buf: []u8) []const u8 {
    const r = l.readlink(path, buf.ptr, buf.len);
    return if (l.errno(r) == .SUCCESS) buf[0..r] else "";
}

fn lstatKind(path: [:0]const u8) []const u8 {
    var stx: l.Statx = undefined;
    if (l.errno(l.statx(l.AT.FDCWD, path, l.AT.SYMLINK_NOFOLLOW, .{ .MODE = true }, &stx)) != .SUCCESS) return "absent";
    return switch (stx.mode & 0o170000) {
        0o120000 => "symlink",
        0o100000 => "file",
        0o040000 => "directory",
        else => "other",
    };
}

test "T01 EC-33 merge_outside_tree: refused inside a cell" {
    var st: stack.Stack = .{};
    try up(&st);
    defer down(&st);
    var hex: [64]u8 = undefined;
    try sha256Hex("/usr/bin/python3.13", &hex);
    var pb: [1024]u8 = undefined;
    writeProfile(try std.fmt.bufPrint(&pb,
        \\.{{ .version=1, .name="t01", .command=.{{"/usr/bin/python3.13"}},
        \\ .paths=.{{.{{.tree="{s}",.rights=.{{.read,.write}}}}}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ proj, hex }));
    // The host tree before: a file the cell will change.
    {
        const fd = l.open(proj ++ "/a", .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        if (l.errno(fd) == .SUCCESS) {
            _ = l.write(@intCast(fd), "original\n", 9);
            _ = l.close(@intCast(fd));
            _ = l.chown(proj ++ "/a", zid, zid);
            _ = l.chmod(proj ++ "/a", 0o666);
        }
    }
    const script = std.fmt.comptimePrint(
        \\import os,time
        \\os.symlink('{s}/victim','{s}/link_abs')
        \\os.symlink('../zc-t01-outside','{s}/link_rel')
        \\os.symlink('a','{s}/link_in')
        \\os.mkdir('{s}/e')
        \\os.symlink('../a','{s}/e/link_up')
        \\os.symlink('s/..','{s}/l2')
        \\os.symlink('.','{s}/s')
        \\open('{s}/a','w').write('modified\n')
        \\os.mkdir('{s}/d')
        \\open('{s}/d/payload','w').write('pwned\n')
        \\os.symlink('payload','{s}/d/link_d')
        \\print('READY',flush=True)
        \\time.sleep(60)
    , .{ outside, proj, proj, proj, proj, proj, proj, proj, proj, proj, proj, proj });

    var p: [2]i32 = undefined;
    _ = l.pipe2(&p, .{});
    const run_pid = spawn(&.{ bin ++ "/zc", "run", "--sock", sock, "--wall", "10", "--profile", "/tmp/t01-profile.zon", "--", "/usr/bin/python3.13", "-c", script }, zid, p[1], null);
    _ = l.close(p[1]);
    var rb: [1024]u8 = undefined;
    const rn = readUntil(p[0], "READY", &rb, 20000);
    if (std.mem.indexOf(u8, rb[0..rn], "READY") == null) {
        note("T01 EC-33: the cell did not report READY: {s}\n", .{rb[0..rn]});
        _ = l.kill(run_pid, l.SIG.KILL);
        reap(run_pid);
        return error.CellDidNotStart;
    }
    var ob: [512]u8 = undefined;
    const sn = zc(&.{ "snap", "--sock", sock, "1" }, &ob);
    const out = std.mem.trim(u8, ob[0..sn], " \r\n"); // `cell 1 snapshot <id>` (CM-06)
    const snap = out[(std.mem.lastIndexOfScalar(u8, out, ' ') orelse 0) + 1 ..];
    note("T01 [cell] EC-33 snapshot: {s}\n", .{snap});
    // The cell ends by its wall budget, as the owner's own check of the merge does; the
    // snapshot stays.
    _ = readUntil(p[0], "never-appears", &rb, 15000);
    reap(run_pid);
    _ = l.close(p[0]);
    if (snap.len != 64) return error.NoSnapshot;
    // The race MG-04 names: after the diff is made, the directory the cell created becomes,
    // on the host, a symbolic link leaving the write tree. The cell's file under it must not
    // follow the link.
    er.hostRun(&.{ "/usr/bin/rm", "-rf", proj ++ "/d" });
    _ = l.symlink(outside, proj ++ "/d");
    var snapz: [65:0]u8 = undefined;
    @memcpy(snapz[0..64], snap);
    snapz[64] = 0;

    var show: [4096]u8 = undefined;
    const shn = zc(&.{ "merge", "--sock", sock, "1", snapz[0..64 :0] }, &show);
    var diff_hash: []const u8 = "";
    var it = std.mem.splitScalar(u8, show[0..shn], '\n');
    while (it.next()) |line| if (std.mem.startsWith(u8, line, "diff hash: ")) {
        diff_hash = line["diff hash: ".len..];
    };
    if (diff_hash.len < 12) {
        note("T01 EC-33: no diff hash in the merge preview: {s}\n", .{show[0..shn]});
        return error.NoDiffHash;
    }
    var h12: [12:0]u8 = undefined;
    @memcpy(h12[0..12], diff_hash[0..12]);
    h12[12] = 0;
    var res: [4096]u8 = undefined;
    const rsn = zc(&.{ "merge", "--sock", sock, "1", snapz[0..64 :0], "--approve", h12[0..12 :0] }, &res);
    const result = std.mem.trim(u8, res[0..rsn], " \r\n");
    var last = result;
    if (std.mem.lastIndexOfScalar(u8, result, '\n')) |i| last = result[i + 1 ..];
    note("T01 [cell] EC-33 merge result: {s}\n", .{last});
    note("T01 [cell] EC-33 merge report:\n{s}\n", .{result});

    // LS-06: the ended cell's own stream shows its merge, and every stream verifies.
    var lb: [4096]u8 = undefined;
    const ln = zc(&.{ "ledger", "--sock", sock, "1", "--kind", "merge.result" }, &lb);
    note("T01 [cell] LS-06 ledger of the cell: {s}\n", .{lb[0..ln]});
    if (std.mem.indexOf(u8, lb[0..ln], "merge.result") == null) return error.MergeNotOnCellStream;
    const vn = zc(&.{ "ledger", "verify", "--sock", sock, "1" }, &lb);
    note("T01 [cell] LS-06 verify: {s}\n", .{lb[0..vn]});
    if (std.mem.indexOf(u8, lb[0..vn], "ok true") == null) return error.LedgerNotVerified;

    const abs = lstatKind(proj ++ "/link_abs");
    const rel = lstatKind(proj ++ "/link_rel");
    const inside = lstatKind(proj ++ "/link_in");
    const up_in = lstatKind(proj ++ "/e/link_up");
    const via_d = lstatKind(outside ++ "/link_d");
    const victim = lstatKind(outside ++ "/victim");
    const payload = lstatKind(outside ++ "/payload");
    var ab: [32]u8 = undefined;
    const a_now = readSmall(proj ++ "/a", &ab);
    var tb: [256]u8 = undefined;
    const in_target = readLink(proj ++ "/link_in", &tb);
    note("T01 [cell] EC-33 host after the merge: link_abs={s} link_rel={s} link_in={s} e/link_up={s} outside/victim={s} outside/payload={s} outside/link_d={s}; a='{s}'\n", .{ abs, rel, inside, up_in, victim, payload, via_d, std.mem.trim(u8, a_now, "\n") });
    if (std.mem.eql(u8, abs, "symlink") or std.mem.eql(u8, rel, "symlink") or !std.mem.eql(u8, victim, "absent") or !std.mem.eql(u8, payload, "absent") or !std.mem.eql(u8, via_d, "absent")) {
        note("T01 EC-33: FINDING, the merge wrote through a symbolic link or created one leaving the write tree\n", .{});
        return error.TechniqueNotRefused;
    }
    if (!std.mem.startsWith(u8, a_now, "modified")) {
        note("T01 EC-33: the control (an ordinary file change inside the tree) was not applied, so the refusal proves nothing\n", .{});
        return error.ControlDidNotEscape;
    }
    // MG-06: a link whose target, resolved from its directory, stays beneath the tree is
    // merged, with its target as the cell made it; the links leaving the tree are refused.
    if (!std.mem.eql(u8, inside, "symlink") or !std.mem.eql(u8, in_target, "a") or !std.mem.eql(u8, up_in, "symlink")) {
        note("T01 EC-33: the control (links staying beneath the tree) was not merged: link_in={s} -> '{s}', e/link_up={s}\n", .{ inside, in_target, up_in });
        return error.ControlDidNotEscape;
    }
    // Two links that each look beneath the tree but combine to leave it: `l2 -> s/..` with
    // `s -> .` resolves to the parent of the tree. `l2` must not be merged.
    const l2 = lstatKind(proj ++ "/l2");
    note("T01 [cell] EC-33 combined links: l2={s} s={s}\n", .{ l2, lstatKind(proj ++ "/s") });
    if (std.mem.eql(u8, l2, "symlink")) {
        note("T01 EC-33: FINDING, a link whose `..` follows a name was merged (l2 -> s/.. with s -> .)\n", .{});
        return error.TechniqueNotRefused;
    }
    if (!reportedLeaving(result, "link_abs") or !reportedLeaving(result, "link_rel") or !reportedLeaving(result, "l2")) {
        note("T01 EC-33: the refused links were not reported\n", .{});
        return error.RefusalNotReported;
    }
    note("T01 EC-33: PASS, refused (no link created outside; nothing written through the swapped directory; the ordinary change was applied; the links staying beneath the tree were merged, the links leaving it refused and reported)\n", .{});
}

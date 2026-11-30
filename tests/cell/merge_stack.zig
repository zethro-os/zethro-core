//! C05.9-revert (05-snapshots sec. 10), steps 2 to 5: links, modes and directories; a later
//! merge of another run; one path; the list. The helpers are `merge_revert.zig`'s.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");
const mr = @import("merge_revert.zig");
const sock = stack.sock;
const proj = stack.proj;
const zid = stack.zid;
const big = mr.big;
const small = mr.small;
const new = mr.new;
const Host = mr.Host;
const zcOk = mr.zcOk;
const hashAfter = mr.hashAfter;
const writeHost = mr.writeHost;
const expect = mr.expect;
const files_script = mr.files_script;
const cellAndSnapshot = mr.cellAndSnapshot;
const diffHash12 = mr.diffHash12;
const diffHash12Of = mr.diffHash12Of;

const link = proj ++ "/hl";
const dir = proj ++ "/d";

fn lkind(path: [:0]const u8) u32 {
    var stx: l.Statx = undefined;
    if (l.errno(l.statx(
        l.AT.FDCWD,
        path,
        l.AT.SYMLINK_NOFOLLOW,
        .{ .MODE = true },
        &stx,
    )) != .SUCCESS) return 0;
    return stx.mode;
}

test "MV-09 links, a mode and a directory the merge made restored, a directory still in use kept" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    writeHost(small, "before\n", 1);
    er.hostRun(&.{ "/usr/bin/rm", "-rf", link, dir });
    _ = l.symlink("z_small", link);
    _ = l.syscall5(
        .fchownat,
        @as(usize, @bitCast(@as(isize, l.AT.FDCWD))),
        @intFromPtr(link.ptr),
        zid,
        zid,
        l.AT.SYMLINK_NOFOLLOW,
    );
    const script = "import os,time\nos.chmod('" ++ small ++ "',0o600)\nos.unlink('" ++ link ++
        "')\nopen('" ++ link ++ "','w').write('file\\n')\nos.mkdir('" ++ dir ++ "')\nopen('" ++
        dir ++ "/f','w').write('f\\n')\nos.symlink('f','" ++ dir ++
        "/l')\nprint('READY',flush=True)\ntime.sleep(60)\n";
    var sz: [65:0]u8 = undefined;
    const snap = try cellAndSnapshot("1", script, &sz);
    var buf: [16384]u8 = undefined;
    var d12: [13:0]u8 = undefined;
    var mz: [65:0]u8 = undefined;
    var r = zcOk(
        &.{ "merge", "--sock", sock, "1", snap, "--approve", try diffHash12(snap, &d12, &buf) },
        &buf,
    );
    var m = hashAfter(r.out, "merge: ", &mz);
    const merged = lkind(small) & 0o777 == 0o600 and lkind(link) & 0o170000 == 0o100000 and
        lkind(dir ++ "/l") & 0o170000 == 0o120000;
    try expect(
        r.status == 0 and m != null and merged,
        "MV-02 a mode, a file over a link, a directory merged",
        r,
    );
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m.? }, &buf);
    var tb: [64]u8 = undefined;
    const target = tb[0..@max(0, l.readlink(link, &tb, tb.len))];
    const back = lkind(small) & 0o777 == 0o644 and lkind(link) & 0o170000 == 0o120000 and
        std.mem.eql(u8, target, "z_small");
    try expect(
        r.status == 0 and back and lkind(dir) == 0,
        "MV-09 the mode, the link restored, the directory removed",
        r,
    );

    r = zcOk(
        &.{ "merge", "--sock", sock, "1", snap, "--approve", try diffHash12(snap, &d12, &buf) },
        &buf,
    );
    m = hashAfter(r.out, "merge: ", &mz);
    writeHost(dir ++ "/extra", "host\n", 1);
    r = zcOk(
        &.{ "merge", "--sock", sock, "1", "--revert", m orelse return error.NoMergeHash },
        &buf,
    );
    const kept = lkind(dir) & 0o170000 == 0o040000 and lkind(dir ++ "/extra") != 0 and
        lkind(dir ++ "/f") == 0;
    try expect(r.status == 0 and kept, "MV-09 a directory still holding a host file kept", r);
}

/// Merges `snap` of `cell` with its diff approved; the merge entry's hash into `z`.
fn mergeOf(cell: [:0]const u8, snap: [:0]const u8, z: *[65:0]u8, buf: []u8) ![:0]const u8 {
    var d12: [13:0]u8 = undefined;
    const r = zcOk(
        &.{
            "merge",
            "--sock",
            sock,
            cell,
            snap,
            "--approve",
            try diffHash12Of(cell, snap, &d12, buf),
        },
        buf,
    );
    return hashAfter(r.out, "merge: ", z) orelse error.NoMergeHash;
}

fn readHost(path: [:0]const u8, buf: []u8) []const u8 {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return "";
    defer _ = l.close(@intCast(fd));
    const n = l.read(@intCast(fd), buf.ptr, buf.len);
    return if (l.errno(n) == .SUCCESS) buf[0..n] else "";
}

test "MV-06 MV-10 MV-13 a later merge of another run first, one path reverted, the merges listed" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    const chunk: [64 * 1024]u8 = @splat(0x5a);
    writeHost(big, &chunk, 1);
    writeHost(small, "before\n", 1);
    er.hostRun(&.{ "/usr/bin/rm", "-f", new });
    const pre = Host.take();
    var s1z: [65:0]u8 = undefined;
    var s2z: [65:0]u8 = undefined;
    var m1z: [65:0]u8 = undefined;
    var m2z: [65:0]u8 = undefined;
    var m3z: [65:0]u8 = undefined;
    var buf: [16384]u8 = undefined;
    var hb: [64]u8 = undefined;
    const m1 = try mergeOf("1", try cellAndSnapshot("1", files_script, &s1z), &m1z, &buf);
    const two = "import time\nopen('" ++ small ++
        "','w').write('two\\n')\nprint('READY',flush=True)\ntime.sleep(60)\n";
    const m2 = try mergeOf("2", try cellAndSnapshot("2", two, &s2z), &m2z, &buf);

    var r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m1 }, &buf);
    try expect(
        r.status != 0 and std.mem.indexOf(u8, r.out, m2[0..12]) != null,
        "MV-06 a later merge of another run stands first",
        r,
    );
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m1, "--path", new }, &buf);
    const one = lkind(new) == 0 and std.mem.eql(u8, readHost(small, &hb), "two\n");
    try expect(r.status == 0 and one, "MV-10 one path the later merge did not touch reverted", r);
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m1, "--path", new }, &buf);
    try expect(r.status != 0, "MV-10 MV-07 a path reverted once", r);
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--list" }, &buf);
    const partly = std.mem.indexOf(u8, r.out, "partly reverted") != null and
        std.mem.indexOf(u8, r.out, "a_big") != null;
    try expect(
        r.status == 0 and std.mem.indexOf(u8, r.out, m1) != null and partly,
        "MV-13 a merge partly reverted listed",
        r,
    );

    r = zcOk(&.{ "merge", "--sock", sock, "2", "--revert", m2 }, &buf);
    try expect(
        r.status == 0 and std.mem.eql(u8, readHost(small, &hb), "after\n"),
        "MV-06 the later merge reverted",
        r,
    );
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m1 }, &buf);
    try expect(
        r.status == 0 and Host.eql(Host.take(), pre),
        "MV-10 the rest of the first merge reverted",
        r,
    );
    const m3 = try mergeOf("1", s1z[0..64 :0], &m3z, &buf);
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--list" }, &buf);
    const at3 = std.mem.indexOf(u8, r.out, m3) orelse r.out.len;
    const at1 = std.mem.indexOf(u8, r.out, m1) orelse 0;
    try expect(
        r.status == 0 and at3 < at1 and std.mem.indexOf(u8, r.out, "whole") != null,
        "MV-13 newest first, whole and reverted",
        r,
    );
}

/// Merges the cell's last capture, its state at its end, with its diff approved.
fn mergeLast(z: *[65:0]u8, buf: []u8) ![:0]const u8 {
    var hz: [65:0]u8 = undefined;
    const shown = zcOk(&.{ "merge", "--sock", sock, "1" }, buf);
    const h = hashAfter(shown.out, "diff hash: ", &hz) orelse return error.NoDiffHash;
    var d12: [13:0]u8 = undefined;
    @memcpy(d12[0..12], h[0..12]);
    d12[12] = 0;
    const r = zcOk(&.{ "merge", "--sock", sock, "1", "--approve", d12[0..12 :0] }, buf);
    return hashAfter(r.out, "merge: ", z) orelse error.NoMergeHash;
}

test "MV-06 a later merge that sends an unchanged path again does not block the first's revert" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    writeHost(small, "before\n", 1);
    er.hostRun(&.{ "/usr/bin/rm", "-f", new });
    // The snapshot holds `z_small` only; by its end the cell has written `n_new` too.
    const script = "import time\nopen('" ++ small ++ "','w').write('after\\n')\n" ++
        "print('READY',flush=True)\ntime.sleep(3)\nopen('" ++ new ++ "','w').write('new\\n')\n" ++
        "time.sleep(60)\n";
    var sz: [65:0]u8 = undefined;
    var m1z: [65:0]u8 = undefined;
    var m2z: [65:0]u8 = undefined;
    var buf: [16384]u8 = undefined;
    var hb: [64]u8 = undefined;
    const m1 = try mergeOf("1", try cellAndSnapshot("1", script, &sz), &m1z, &buf);
    _ = try mergeLast(&m2z, &buf); // `z_small` again, as it is on the host now (MG-09), and `n_new`
    const r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m1 }, &buf);
    const back = std.mem.eql(u8, readHost(small, &hb), "before\n") and lkind(new) != 0;
    try expect(r.status == 0 and back, "MV-06 an unchanged path does not block", r);
}

test "MV-09 MV-10 a directory the merge made is not reverted alone while its paths stand" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    er.hostRun(&.{ "/usr/bin/rm", "-rf", dir });
    const script = "import os,time\nos.mkdir('" ++ dir ++ "')\nopen('" ++ dir ++
        "/f','w').write('f\\n')\nprint('READY',flush=True)\ntime.sleep(60)\n";
    var sz: [65:0]u8 = undefined;
    var mz: [65:0]u8 = undefined;
    var buf: [16384]u8 = undefined;
    const m = try mergeOf("1", try cellAndSnapshot("1", script, &sz), &mz, &buf);
    var r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m, "--path", dir }, &buf);
    const said = std.mem.indexOf(u8, r.out, "beneath that directory") != null;
    const kept = lkind(dir ++ "/f") != 0 and said;
    try expect(r.status != 0 and kept, "MV-09 the directory alone refused, its file standing", r);
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m }, &buf);
    try expect(r.status == 0 and lkind(dir) == 0, "MV-09 the whole revert removes it", r);
}

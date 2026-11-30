//! C05.9-revert (05-snapshots sec. 10): a merge reverted from the record alone, from a cell the
//! daemon runs; see `escape_stack.zig` for the stack it needs.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");
const note = stack.note;
const bin = stack.bin;
const sock = stack.sock;
const proj = stack.proj;
const zid = stack.zid;
const python = "/usr/bin/python3.13";
pub const big = proj ++ "/a_big";
pub const small = proj ++ "/z_small";
pub const new = proj ++ "/n_new";
const big_bytes = 8 * 1024 * 1024;

pub const Ran = struct { out: []const u8, status: u32 };

/// `zc` as the requester after `prefix` (a program that runs it), its output and exit status.
pub fn zcRun(prefix: []const [:0]const u8, args: []const [:0]const u8, buf: []u8) Ran {
    var argv: [24][:0]const u8 = undefined;
    for (prefix, 0..) |a, i| argv[i] = a;
    argv[prefix.len] = bin ++ "/zc";
    for (args, 0..) |a, i| argv[prefix.len + 1 + i] = a;
    var p: [2]i32 = undefined;
    if (l.errno(l.pipe2(&p, .{})) != .SUCCESS) return .{ .out = "", .status = 255 };
    const pid = stack.spawn(argv[0 .. prefix.len + 1 + args.len], zid, p[1], null);
    _ = l.close(p[1]);
    const n = stack.readUntil(p[0], "", buf, 30000);
    _ = l.close(p[0]);
    var wst: i32 = 0;
    if (pid > 0) _ = l.waitpid(pid, &wst, 0);
    return .{ .out = buf[0..n], .status = @bitCast(wst) };
}

pub fn zcOk(args: []const [:0]const u8, buf: []u8) Ran {
    return zcRun(&.{}, args, buf);
}

/// The 64 hex after `label` on a line of `out`, or null.
pub fn hashAfter(out: []const u8, label: []const u8, z: *[65:0]u8) ?[:0]const u8 {
    var it = std.mem.splitScalar(u8, out, '\n');
    while (it.next()) |line| if (std.mem.startsWith(u8, line, label) and
        line.len >= label.len + 64)
    {
        @memcpy(z[0..64], line[label.len..][0..64]);
        z[64] = 0;
        return z[0..64 :0];
    };
    return null;
}

/// The SHA-256 of a host file in hex, or dashes for none.
fn fileHash(path: [:0]const u8, out: *[64]u8) void {
    stack.sha256Hex(path, out) catch @memset(out, '-');
}

pub fn writeHost(path: [:0]const u8, bytes: []const u8, times: usize) void {
    const fd = l.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (l.errno(fd) != .SUCCESS) return;
    for (0..times) |_| _ = l.write(@intCast(fd), bytes.ptr, bytes.len);
    _ = l.close(@intCast(fd));
    _ = l.chown(path, zid, zid);
    _ = l.chmod(path, 0o644);
}

/// The host as the three files' hashes, for a comparison that is byte for byte.
pub const Host = struct {
    b: [64]u8 = undefined,
    s: [64]u8 = undefined,
    n: [64]u8 = undefined,
    pub fn take() Host {
        var h: Host = .{};
        fileHash(big, &h.b);
        fileHash(small, &h.s);
        fileHash(new, &h.n);
        return h;
    }
    pub fn eql(a: Host, b: Host) bool {
        return std.mem.eql(u8, &a.b, &b.b) and std.mem.eql(u8, &a.s, &b.s) and
            std.mem.eql(u8, &a.n, &b.n);
    }
};

pub fn expect(ok: bool, comptime what: []const u8, r: Ran) !void {
    if (ok) return note("C05.9 [cell] " ++ what ++ ": ok, status {d}\n", .{r.status});
    note("C05.9: FAIL " ++ what ++ ", status {d}:\n{s}\n", .{ r.status, r.out });
    return error.RevertCheckFailed;
}

pub const files_script = "import time\nopen('" ++ big ++ "','w').write('after-big\\n')\nopen('" ++
    small ++ "','w').write('after\\n')\nopen('" ++ new ++
    "','w').write('new\\n')\nprint('READY',flush=True)\ntime.sleep(60)\n";

/// A cell runs `script`, which changes the host tree, a snapshot is taken, and the cell ends.
pub fn cellAndSnapshot(cell: [:0]const u8, script: [:0]const u8, snap: *[65:0]u8) ![:0]const u8 {
    var hex: [64]u8 = undefined;
    try stack.sha256Hex(python, &hex);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try std.fmt.bufPrint(&pb,
        \\.{{ .version=1, .name="c059", .command=.{{"{s}"}},
        \\ .paths=.{{.{{.tree="{s}",.rights=.{{.read,.write}}}}}},
        \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ python, proj, python, hex }));
    var p: [2]i32 = undefined;
    _ = l.pipe2(&p, .{});
    const pid = stack.spawn(
        &.{
            bin ++ "/zc",
            "run",
            "--sock",
            sock,
            "--wall",
            "10",
            "--profile",
            "/tmp/t01-profile.zon",
            "--",
            python,
            "-c",
            script,
        },
        zid,
        p[1],
        null,
    );
    _ = l.close(p[1]);
    defer _ = l.close(p[0]);
    var rb: [1024]u8 = undefined;
    if (std.mem.indexOf(u8, rb[0..stack.readUntil(p[0], "READY", &rb, 20000)], "READY") == null) {
        _ = l.kill(pid, l.SIG.KILL);
        stack.reap(pid);
        return error.CellDidNotStart;
    }
    var ob: [512]u8 = undefined;
    const out = std.mem.trim(u8, ob[0..stack.zc(&.{ "snap", "--sock", sock, cell }, &ob)], " \r\n");
    _ = stack.readUntil(p[0], "never-appears", &rb, 15000); // the cell ends by its wall budget
    stack.reap(pid);
    const id = out[(std.mem.lastIndexOfScalar(u8, out, ' ') orelse 0) + 1 ..];
    if (id.len != 64) return error.NoSnapshot;
    @memcpy(snap[0..64], id);
    snap[64] = 0;
    return snap[0..64 :0];
}

/// Shows the merge and returns its diff hash's first 12 hex digits.
pub fn diffHash12(snap: [:0]const u8, z: *[13:0]u8, buf: []u8) ![:0]const u8 {
    return diffHash12Of("1", snap, z, buf);
}

pub fn diffHash12Of(cell: [:0]const u8, snap: [:0]const u8, z: *[13:0]u8, buf: []u8) ![:0]const u8 {
    const r = zcOk(&.{ "merge", "--sock", sock, cell, snap }, buf);
    var hz: [65:0]u8 = undefined;
    const h = hashAfter(r.out, "diff hash: ", &hz) orelse return error.NoDiffHash;
    @memcpy(z[0..12], h[0..12]);
    z[12] = 0;
    return z[0..12 :0];
}

test "MV-01 to MV-15 a merge reverted from the record, its refusals, and a revert stopped midway" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    const chunk: [64 * 1024]u8 = @splat(0x5a);
    writeHost(big, &chunk, big_bytes / chunk.len);
    writeHost(small, "before\n", 1);
    er.hostRun(&.{ "/usr/bin/rm", "-f", new });
    const pre = Host.take();
    var sz: [65:0]u8 = undefined;
    const snap = try cellAndSnapshot("1", files_script, &sz);
    var buf: [16384]u8 = undefined;
    var d12: [13:0]u8 = undefined;

    // C04.9-mergeexit, MV-15: a wrong and a stale approval each refused, nothing applied.
    var r = zcOk(&.{ "merge", "--sock", sock, "1", snap, "--approve", "000000000000" }, &buf);
    try expect(
        r.status != 0 and Host.eql(Host.take(), pre),
        "MV-15 a wrong --approve hash refused",
        r,
    );
    writeHost(small, "elsewhere\n", 1);
    const stale = try diffHash12(snap, &d12, &buf);
    writeHost(small, "before\n", 1);
    r = zcOk(&.{ "merge", "--sock", sock, "1", snap, "--approve", stale }, &buf);
    try expect(
        r.status != 0 and Host.eql(Host.take(), pre),
        "MV-15 a stale --approve hash refused",
        r,
    );

    // MV-01, MV-02: the merge applied, its entry hash printed.
    var mz: [65:0]u8 = undefined;
    r = zcOk(
        &.{ "merge", "--sock", sock, "1", snap, "--approve", try diffHash12(snap, &d12, &buf) },
        &buf,
    );
    const m = hashAfter(r.out, "merge: ", &mz);
    const post = Host.take();
    try expect(
        r.status == 0 and m != null and !Host.eql(post, pre),
        "MV-02 the merge entry hash printed",
        r,
    );
    const none: [64:0]u8 = @splat('0');
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", &none }, &buf);
    try expect(r.status != 0, "MV-15 a --revert hash that names no entry refused", r);

    // MV-05: a host edit since the merge refuses the whole revert, naming the path.
    writeHost(small, "edited\n", 1);
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m.? }, &buf);
    const edited = std.mem.indexOf(u8, r.out, "z_small") != null;
    try expect(
        r.status != 0 and edited and std.mem.eql(u8, &Host.take().b, &post.b),
        "MV-05 a host edit refuses the revert",
        r,
    );
    writeHost(small, "after\n", 1);

    // MV-09, MV-11: the revert gives the host its pre image byte for byte; MV-07 once.
    var rz: [65:0]u8 = undefined;
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m.? }, &buf);
    const rv = hashAfter(r.out, "revert: ", &rz);
    try expect(
        r.status == 0 and rv != null and Host.eql(Host.take(), pre),
        "MV-09 the revert restores the pre image",
        r,
    );
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", rv.? }, &buf);
    try expect(
        r.status != 0 and Host.eql(Host.take(), pre),
        "MV-07 a revert of a revert refused",
        r,
    );
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m.? }, &buf);
    try expect(r.status != 0 and Host.eql(Host.take(), pre), "MV-07 a second revert refused", r);

    // MV-12: a revert killed while it writes the large file, after the small one, completes on
    // the next command. The paths are restored in reverse order of the apply, `z_small` first.
    var m2z: [65:0]u8 = undefined;
    r = zcOk(
        &.{ "merge", "--sock", sock, "1", snap, "--approve", try diffHash12(snap, &d12, &buf) },
        &buf,
    );
    const m2 = hashAfter(r.out, "merge: ", &m2z) orelse return error.NoMergeHash;
    r = zcRun(
        &.{ "/usr/bin/prlimit", "--fsize=1048576", "--" },
        &.{ "merge", "--sock", sock, "1", "--revert", m2 },
        &buf,
    );
    const mid = Host.take();
    const half = std.mem.eql(u8, &mid.s, &pre.s) and std.mem.eql(u8, &mid.b, &post.b);
    try expect(r.status != 0 and half, "MV-12 a revert killed between two applies", r);
    r = zcOk(&.{ "merge", "--sock", sock, "1", "--revert", m2 }, &buf);
    try expect(r.status == 0 and Host.eql(Host.take(), pre), "MV-12 the next revert completes", r);

    // MV-15: every refusal recorded; the streams verify.
    r = zcOk(&.{ "ledger", "--sock", sock, "1", "--kind", "merge.refuse" }, &buf);
    try expect(std.mem.count(u8, r.out, "merge.refuse") >= 6, "MV-15 the refusals recorded", r);
    r = zcOk(&.{ "ledger", "verify", "--sock", sock, "1" }, &buf);
    try expect(std.mem.indexOf(u8, r.out, "ok true") != null, "the streams verify", r);
}

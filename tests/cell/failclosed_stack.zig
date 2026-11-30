//! What a cell writes is bounded, and a capture that fails stops it (02-cells FV-09,
//! 05-snapshots SN-11, SN-12, RB-04), against a running daemon. It needs the stack of
//! `escape_stack.zig` (a build VM); elsewhere it reports not run (PROCESS rule 11).

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const note = stack.note;

const profile_path = "/tmp/t01-profile.zon";

/// A profile that runs the interpreter under a writable layer of 4 MiB, with `more` fields.
fn writeProfile(more: []const u8) !void {
    var hex: [64]u8 = undefined;
    try stack.sha256Hex("/usr/bin/python3.13", &hex);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try std.fmt.bufPrint(&pb,
        \\.{{ .version=1, .name="bound", .command=.{{"/usr/bin/python3.13"}}, .write_mib=4,{s}
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}} }}
        \\
    , .{ more, hex }));
}

fn zc(args: []const [:0]const u8, buf: []u8) []const u8 {
    var full: [16][:0]const u8 = undefined;
    full[0] = "--json";
    full[1] = "--sock";
    full[2] = stack.sock;
    for (args, 3..) |a, i| full[i] = a;
    return buf[0..stack.zcAs(stack.zid, full[0 .. 3 + args.len], buf)];
}

fn expect(what: []const u8, text: []const u8, want: []const u8) !void {
    if (std.mem.indexOf(u8, text, want) != null) return;
    note("FV-09 [{s}] lacks {s}: {s}\n", .{ what, want, text });
    return error.ExpectationFailed;
}

/// Starts `script` in a cell under the profile; the descriptor its output and record are read on.
fn start(script: [:0]const u8, pid: *l.pid_t) !l.fd_t {
    var p: [2]i32 = undefined;
    if (l.errno(l.pipe2(&p, .{})) != .SUCCESS) return error.Setup;
    const argv = [_][:0]const u8{ stack.bin ++ "/zc", "--json", "run", "--sock", stack.sock, "--wall", "60", "--profile", profile_path, "--", "/usr/bin/python3.13", "-c", script };
    pid.* = stack.spawn(&argv, stack.zid, p[1], null);
    _ = l.close(p[1]);
    return p[0];
}

fn mounted(cell: []const u8, buf: []u8) bool {
    const of = l.open("/proc/self/mountinfo", .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(of) != .SUCCESS) return false;
    defer _ = l.close(@intCast(of));
    var n: usize = 0;
    while (n < buf.len) {
        const got = l.read(@intCast(of), buf[n..].ptr, buf.len - n);
        if (l.errno(got) != .SUCCESS or got == 0) break;
        n += got;
    }
    var path: [256]u8 = undefined;
    const want = std.fmt.bufPrint(&path, " {s}/cells/{s} ", .{ stack.base, cell }) catch return false;
    return std.mem.indexOf(u8, buf[0..n], want) != null;
}

const fill =
    \\import errno
    \\try:
    \\    with open('/tmp/fill','wb') as f:
    \\        for _ in range(64):
    \\            f.write(b'x' * 1048576); f.flush()
    \\    print('UNBOUNDED')
    \\except OSError as e:
    \\    print('ENOSPC' if e.errno == errno.ENOSPC else 'OTHER %d' % e.errno)
;

const sparse = "open('/tmp/holes','wb').truncate(1 << 40)\nprint('READY', flush=True)\n";

test "FV-09 a full layer is ENOSPC to the cell, and the ledger goes on" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    try writeProfile("");
    var pid: l.pid_t = 0;
    const out = try start(fill, &pid);
    var rb: [4096]u8 = undefined;
    const n = stack.readUntil(out, "\"cause\"", &rb, 40000);
    stack.reap(pid);
    _ = l.close(out);
    note("FV-09 [fill] {s}\n", .{rb[0..n]});
    try expect("fill", rb[0..n], "ENOSPC");
    try expect("fill", rb[0..n], "\"cause\":\"exited 0\"");
    var b: [8192]u8 = undefined;
    try expect("verify", zc(&.{ "ledger", "verify", "1" }, &b), "\"ok\":true");
    try expect("capture", zc(&.{ "ledger", "1", "--kind", "file.capture" }, &b), "\"outcome\":\"allowed\"");
    var mb: [64 * 1024]u8 = undefined;
    if (mounted("1", &mb)) return error.LayerNotReleased;
}

test "SN-11 a capture that fails is recorded, stops the cell and keeps its layer" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    try writeProfile("");
    var pid: l.pid_t = 0;
    const out = try start(sparse, &pid);
    var rb: [4096]u8 = undefined;
    const n = stack.readUntil(out, "\"cause\"", &rb, 40000);
    stack.reap(pid);
    _ = l.close(out);
    note("SN-11 [end] {s}\n", .{rb[0..n]});
    try expect("end", rb[0..n], "\"cause\":\"capture\"");
    var b: [8192]u8 = undefined;
    try expect("entry", zc(&.{ "ledger", "1", "--kind", "file.capture" }, &b), "\"outcome\":\"failed\"");
    try expect("verify", zc(&.{ "ledger", "verify", "1" }, &b), "\"ok\":true");
    var mb: [64 * 1024]u8 = undefined;
    if (!mounted("1", &mb)) return error.LayerNotKept;
}

test "RB-04 a snap that fails stops the running cell with cause capture" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    try writeProfile("");
    var pid: l.pid_t = 0;
    const out = try start(sparse ++ "import time\ntime.sleep(40)\n", &pid);
    var rb: [4096]u8 = undefined;
    const ready = stack.readUntil(out, "READY", &rb, 20000);
    try expect("ready", rb[0..ready], "READY");
    var b: [8192]u8 = undefined;
    try expect("snap", zc(&.{ "snap", "1" }, &b), "\"error\"");
    const n = stack.readUntil(out, "\"cause\"", &rb, 20000);
    stack.reap(pid);
    _ = l.close(out);
    try expect("end", rb[0..n], "\"cause\":\"capture\"");
    try expect("entry", zc(&.{ "ledger", "1", "--kind", "file.capture" }, &b), "\"outcome\":\"failed\"");
}

/// As many processes as the ceiling holds, then a wait.
const crowd =
    \\import os, time
    \\made = 0
    \\try:
    \\    while True:
    \\        if os.fork() == 0:
    \\            time.sleep(40); os._exit(0)
    \\        made += 1
    \\except OSError:
    \\    print('READY', flush=True)
    \\time.sleep(40)
;

test "CG-04 a snap of a cell at its process ceiling still captures" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    try writeProfile(" .processes=16,");
    var pid: l.pid_t = 0;
    const out = try start(crowd, &pid);
    var rb: [4096]u8 = undefined;
    const ready = stack.readUntil(out, "READY", &rb, 20000);
    try expect("ready", rb[0..ready], "READY");
    var b: [8192]u8 = undefined;
    try expect("snap at the ceiling", zc(&.{ "snap", "1" }, &b), "\"snapshot\":");
    try expect("stop", zc(&.{ "stop", "1" }, &b), "\"state\":\"stopping\"");
    const n = stack.readUntil(out, "\"cause\"", &rb, 20000);
    stack.reap(pid);
    _ = l.close(out);
    try expect("end", rb[0..n], "\"cause\":\"stop:requester\"");
}

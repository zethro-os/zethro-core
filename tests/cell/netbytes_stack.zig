//! Network bytes charged and bounded (06-network NY-05, NY-10), from inside a cell the daemon
//! runs. A host sink on port 9998 counts what reaches it per connection. A cell with a
//! `net_bytes` of 300 000 sends 2 MiB on one connection: it is stopped with cause
//! `budget:net_bytes`, and the sink got no more than the bound and no less than the bound less
//! one copier read (64 KiB). A cell with 10 MiB sends 1 MiB and ends by itself; while it runs,
//! the relay is in the cell's cgroup leaf `relay/`. The stack is `escape_stack.zig`'s.
//!
//! It needs the built products, python and the nftables modules, so it runs on a build VM only
//! (`zig build held`); elsewhere it reports not run (PROCESS rule 11). The sink and the senders
//! are test fixtures, never part of the product.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const note = stack.note;

const bound: u64 = 300_000;
const read_max: u64 = 64 * 1024;

const sink_py =
    \\import socket,threading
    \\s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',9998)); s.listen(8)
    \\def serve(c):
    \\    n=0
    \\    while True:
    \\        try: d=c.recv(65536)
    \\        except Exception: break
    \\        if not d: break
    \\        n+=len(d)
    \\    print('GOT',n,flush=True); c.close()
    \\while True:
    \\    c,_=s.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
;

fn vmIp(buf: []u8) []const u8 {
    const s = l.socket(l.AF.INET, l.SOCK.DGRAM, 0);
    if (l.errno(s) != .SUCCESS) return "";
    defer _ = l.close(@intCast(s));
    const dst: l.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 9), .addr = std.mem.nativeToBig(u32, 0x01010101) };
    if (l.errno(l.connect(@intCast(s), @ptrCast(&dst), @sizeOf(l.sockaddr.in))) != .SUCCESS) return "";
    var me: l.sockaddr.in = undefined;
    var len: u32 = @sizeOf(l.sockaddr.in);
    if (l.errno(l.getsockname(@intCast(s), @ptrCast(&me), &len)) != .SUCCESS) return "";
    const a: [4]u8 = @bitCast(me.addr);
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }) catch "";
}

fn profile(buf: []u8, ip: []const u8, hex: []const u8, net_bytes: u64) ![]const u8 {
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="nb", .command=.{{"/usr/bin/python3.13"}},
        \\ .exec=.{{.{{.path="/usr/bin/python3.13",.sha256="{s}",.args=.any}}}},
        \\ .net=.{{.{{.hosts=.{{"{s}/32"}},.ports=.{{9998}},.protocols=.{{"tcp"}},.rights=.{{"connect"}}}}}},
        \\ .budget=.{{.net_bytes={d}}} }}
        \\
    , .{ hex, ip, net_bytes });
}

fn script(buf: []u8, ip: []const u8, total: u64) ![]const u8 {
    return std.fmt.bufPrint(buf,
        \\import socket,time
        \\c=socket.create_connection(('{s}',9998),timeout=10); sent=0; chunk=b'x'*16384
        \\print('READY',flush=True); time.sleep(2)
        \\try:
        \\    while sent<{d}: c.sendall(chunk); sent+=len(chunk)
        \\    c.close(); print('SENT_ALL',sent,flush=True)
        \\except Exception as e: print('SENT_ERR',sent,type(e).__name__,flush=True)
        \\time.sleep(3)
    , .{ ip, total });
}

/// The sink's `GOT <n>` lines, read until one arrives or `ms` pass; the last count, or null.
fn got(fd: i32, ms: u32) ?u64 {
    var b: [256]u8 = undefined;
    const n = stack.readUntil(fd, "\n", &b, ms);
    var it = std.mem.splitScalar(u8, b[0..n], '\n');
    var last: ?u64 = null;
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "GOT ")) last = std.fmt.parseInt(u64, std.mem.trim(u8, line[4..], " \r"), 10) catch null;
    }
    return last;
}

/// Whether some `cells/<id>/relay/` leaf holds a process whose command line is the relay's.
/// Cell ids are serial from 1 in the stack's fresh state directory.
fn relayInLeaf() bool {
    for (1..64) |id| {
        var pb: [256]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&pb, stack.cg_dir ++ "/cells/{d}/relay/cgroup.procs", .{id}, 0) catch continue;
        var buf: [512]u8 = undefined;
        var pids = std.mem.tokenizeScalar(u8, readSmall(path, &buf), '\n');
        while (pids.next()) |pid| {
            var cb: [64]u8 = undefined;
            const cp = std.fmt.bufPrintSentinel(&cb, "/proc/{s}/cmdline", .{pid}, 0) catch continue;
            var cmd: [256]u8 = undefined;
            if (std.mem.indexOf(u8, readSmall(cp, &cmd), "--relay") != null) return true;
        }
    }
    return false;
}

fn readSmall(path: [:0]const u8, buf: []u8) []const u8 {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return "";
    defer _ = l.close(@intCast(fd));
    const r = l.read(@intCast(fd), buf.ptr, buf.len);
    return if (l.errno(r) == .SUCCESS) buf[0..r] else "";
}

/// Runs one cell: writes its profile, starts `zc run`, waits for READY, looks for the relay in
/// the cell's leaf, then collects everything the run printed.
fn runCell(ip: []const u8, hex: []const u8, net_bytes: u64, total: u64, out: []u8, in_leaf: *bool) !usize {
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb, ip, hex, net_bytes));
    var sb: [1024]u8 = undefined;
    const s = try script(&sb, ip, total);
    var sz: [1025]u8 = undefined;
    @memcpy(sz[0..s.len], s);
    sz[s.len] = 0;
    var p: [2]i32 = undefined;
    if (l.errno(l.pipe2(&p, .{})) != .SUCCESS) return error.NoPipe;
    const pid = stack.spawn(&.{ stack.bin ++ "/zc", "run", "--sock", stack.sock, "--wall", "40", "--profile", "/tmp/t01-profile.zon", "--", "/usr/bin/python3.13", "-c", sz[0..s.len :0] }, stack.zid, p[1], null);
    _ = l.close(p[1]);
    defer _ = l.close(p[0]);
    if (pid <= 0) return error.NoRun;
    var n = stack.readUntil(p[0], "READY", out, 20000);
    in_leaf.* = relayInLeaf();
    n += stack.readUntil(p[0], "never-appears", out[n..], 30000);
    stack.reap(pid);
    return n;
}

test "NY-10 a cell past its net_bytes is stopped within one read of the bound" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    var ipb: [16]u8 = undefined;
    const ip = vmIp(&ipb);
    if (ip.len == 0) return error.NoVmIp;
    var hex: [64]u8 = undefined;
    try stack.sha256Hex("/usr/bin/python3.13", &hex);
    var sp: [2]i32 = undefined;
    if (l.errno(l.pipe2(&sp, .{})) != .SUCCESS) return error.NoPipe;
    const sink = stack.spawn(&.{ "/usr/bin/python3.13", "-c", sink_py }, null, sp[1], null);
    _ = l.close(sp[1]);
    defer {
        if (sink > 0) {
            _ = l.kill(sink, l.SIG.KILL);
            stack.reap(sink);
        }
        _ = l.close(sp[0]);
    }
    if (sink <= 0) return error.NoSink;
    stack.sleepMs(500);

    var out: [4096]u8 = undefined;
    var leaf_over = false;
    const n1 = try runCell(ip, &hex, bound, 2 * 1024 * 1024, &out, &leaf_over);
    const over = out[0..n1];
    const got_over = got(sp[0], 10000);
    note("NY-10 [cell] over the bound: sink got {?d} of {d}; run printed: {s}\n", .{ got_over, bound, std.mem.trim(u8, over, "\n") });
    if (std.mem.indexOf(u8, over, "budget net_bytes cause budget:net_bytes") == null) return error.NotStopped;
    const g = got_over orelse return error.SinkSilent;
    if (g > bound or g + read_max < bound) return error.OutsideTheBound;

    var leaf_within = false;
    const n2 = try runCell(ip, &hex, 10 * 1024 * 1024, 1024 * 1024, &out, &leaf_within);
    const within = out[0..n2];
    const got_within = got(sp[0], 10000);
    note("NY-10 [cell] within the bound: sink got {?d}; relay in the cell's leaf: {}; run printed: {s}\n", .{ got_within, leaf_within, std.mem.trim(u8, within, "\n") });
    if (std.mem.indexOf(u8, within, "SENT_ALL") == null or std.mem.indexOf(u8, within, "budget") != null) return error.StoppedWithin;
    if (got_within != 1024 * 1024) return error.SinkShort;
    if (!leaf_within) return error.RelayNotInLeaf;
    note("NY-10: PASS, stopped at {d} of {d} bytes with budget net_bytes; 1 MiB within 10 MiB passed; the relay in the cell's leaf\n", .{ g, bound });
}

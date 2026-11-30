//! DL-22 at the cap: a run's tree filled to `--max-cells` 512, a root, sixteen middle cells and
//! idle leaves, each middle cell spawning until the daemon refuses. It records the time to
//! admit the set (until `zc ls` shows every cell running), the daemon's memory at the cap and
//! the epoll set's rebuild after one leaf ends (the `poll_build` and `poll_built` trace events),
//! then stops the root, and every other cell ends with it (DL-25). The descriptor limit is
//! the unit's (11-packaging sec. 4). A build VM only.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");

const note = stack.note;
const python = "/usr/bin/python3.13";
const sleep = "/usr/bin/sleep";
const cap = "512";

const mid =
    \\import array,hashlib,json,os,socket,struct
    \\q=chr(34)
    \\S='/usr/bin/sleep'
    \\H=hashlib.sha256(open(S,'rb').read()).hexdigest()
    \\s=socket.socket(socket.AF_UNIX)
    \\s.connect('/run/zcore/cell.sock')
    \\def send(o):
    \\    b=json.dumps(o).encode()
    \\    s.sendall(struct.pack('<I',len(b))+b)
    \\def take(n):
    \\    g=b''
    \\    while len(g)<n:
    \\        m,anc,_,_=s.recvmsg(n-len(g),socket.CMSG_LEN(16))
    \\        for lv,ty,d in anc:
    \\            for fd in array.array('i',d[:len(d)-len(d)%4]): os.close(fd)
    \\        if not m: raise SystemExit(0)
    \\        g+=m
    \\    return g
    \\def recv():
    \\    return json.loads(take(struct.unpack('<I',take(4))[0]))
    \\send(dict(v=2,id=1,op='hello',version=2)); recv()
    \\send(dict(v=2,id=2,op='caps')); c=recv()
    \\h=[x['handle'] for x in c['ok']['handles'] if x['type']=='spawn'][0]
    \\P=('.{ .version=1, .name=QleafQ, .command=.{QSQ,Q100000Q}, '
    \\   '.exec=.{.{.path=QSQ,.sha256=QHQ,.args=.any}}, .processes=16 }')
    \\P=P.replace('QS','Q'+S).replace('QH','Q'+H).replace('Q',q)
    \\n=0
    \\while True:
    \\    send(dict(v=2,id=10+n,op='spawn',handle=h,profile=P,wall_secs=1700))
    \\    a=recv()
    \\    while 'end' in a: a=recv()
    \\    if 'err' in a: break
    \\    n+=1
    \\print('mid',n,json.dumps(a['err'])[:100],flush=True)
    \\while True: recv()
;

const root =
    \\import array, hashlib, json, os, socket, struct, sys, time
    \\PY, SL = "/usr/bin/python3.13", "/usr/bin/sleep"
    \\HP = hashlib.sha256(open(PY, "rb").read()).hexdigest()
    \\HS = hashlib.sha256(open(SL, "rb").read()).hexdigest()
    \\s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    \\s.connect("/run/zcore/cell.sock")
    \\def send(o):
    \\    b = json.dumps(o).encode()
    \\    s.sendall(struct.pack("<I", len(b)) + b)
    \\def recv():
    \\    fds = array.array("i")
    \\    def take(n):
    \\        got = b""
    \\        while len(got) < n:
    \\            m, anc, _, _ = s.recvmsg(n - len(got), socket.CMSG_LEN(16))
    \\            for lv, ty, d in anc:
    \\                fds.frombytes(d[:len(d) - len(d) % 4])
    \\            got += m
    \\        return got
    \\    n = struct.unpack("<I", take(4))[0]
    \\    return json.loads(take(n)), list(fds)
    \\send({"v": 2, "id": 1, "op": "hello", "version": 2})
    \\recv()
    \\send({"v": 2, "id": 2, "op": "caps"})
    \\caps, _ = recv()
    \\spawn = [c["handle"] for c in caps["ok"]["handles"] if c["type"] == "spawn"][0]
    \\MP = ('.{ .version=1, .name="mid", .command=.{"%s","-c","%s"}, '
    \\      '.exec=.{.{.path="%s",.sha256="%s",.args=.any},'
    \\      '.{.path="%s",.sha256="%s",.args=.any}}, '
    \\      '.spawn=.{.depth=1,.count=32}, .processes=1024 }'
    \\      % (PY, sys.argv[1].replace("\n", "\\n"), PY, HP, SL, HS))
    \\outs = []
    \\for i in range(16):
    \\    req = {"op": "spawn", "handle": spawn, "profile": MP, "wall_secs": 1750}
    \\    send(dict(req, v=2, id=10 + i))
    \\    ans, fds = recv()
    \\    while "end" in ans:
    \\        ans, fds = recv()
    \\    if not fds:
    \\        raise SystemExit("refused " + json.dumps(ans))
    \\    outs += fds
    \\print("spawned", len(outs), flush=True)
    \\time.sleep(1700)
    \\
;

fn profile(buf: []u8) ![]const u8 {
    var hp: [64]u8 = undefined;
    var hs: [64]u8 = undefined;
    try stack.sha256Hex(python, &hp);
    try stack.sha256Hex(sleep, &hs);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="cells", .command=.{{"{s}"}},
        \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}},
        \\  .{{.path="{s}",.sha256="{s}",.args=.any}}}},
        \\ .spawn=.{{.depth=2,.count=32}}, .processes=4096 }}
        \\
    , .{ python, python, hp, sleep, hs });
}

/// A `/proc` status field of `pid` in KiB, or 0.
fn statusKiB(pid: l.pid_t, key: []const u8) u64 {
    var pb: [64]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "/proc/{d}/status", .{pid}, 0) catch return 0;
    var b: [4096]u8 = undefined;
    return fieldKiB(b[0..readFile(path, &b)], key);
}

fn fieldKiB(text: []const u8, key: []const u8) u64 {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| if (std.mem.startsWith(u8, line, key)) {
        var w = std.mem.tokenizeAny(u8, line[key.len..], " \tkB");
        return std.fmt.parseInt(u64, w.next() orelse return 0, 10) catch 0;
    };
    return 0;
}

/// The entries of directory `path`, `.` and `..` excluded.
fn entries(path: [:0]const u8) usize {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(fd) != .SUCCESS) return 0;
    defer _ = l.close(@intCast(fd));
    var db: [32 * 1024]u8 align(8) = undefined;
    var count: usize = 0;
    while (true) {
        const n = l.getdents64(@intCast(fd), &db, db.len);
        if (l.errno(n) != .SUCCESS or n == 0) return count -| 2;
        var off: usize = 0;
        while (off < n) : (count += 1) off += std.mem.readInt(u16, db[off + 16 ..][0..2], .little);
    }
}

fn readFile(path: [:0]const u8, buf: []u8) usize {
    const fd = l.open(path, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return 0;
    defer _ = l.close(@intCast(fd));
    const n = l.read(@intCast(fd), buf.ptr, buf.len);
    return if (l.errno(n) == .SUCCESS) n else 0;
}

/// The time of the last record of `zc trace` text: what follows it came later.
fn lastTime(text: []const u8) u64 {
    const i = std.mem.lastIndexOfScalar(u8, std.mem.trimEnd(u8, text, "\n"), '\n') orelse return 0;
    var w = std.mem.tokenizeScalar(u8, text[i + 1 ..], ' ');
    return std.fmt.parseInt(u64, w.next() orelse return 0, 10) catch 0;
}

/// The descriptors and nanoseconds of the last epoll rebuild after `since` in `zc trace` text.
const Rebuild = struct { n: u64 = 0, ns: u64 = 0 };

fn rebuilt(text: []const u8, since: u64) Rebuild {
    var r = Rebuild{};
    var start: u64 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        var w = std.mem.tokenizeScalar(u8, line, ' ');
        const time = std.fmt.parseInt(u64, w.next() orelse continue, 10) catch continue;
        const event = w.next() orelse continue;
        const n = std.fmt.parseInt(u64, w.next() orelse continue, 10) catch continue;
        if (time <= since) continue;
        if (std.mem.eql(u8, event, "poll_build")) start = time;
        if (!std.mem.eql(u8, event, "poll_built") or start == 0) continue;
        r = .{ .n = n, .ns = time - start };
    }
    return r;
}

/// The highest cell id in `zc ls --json` output: a leaf, spawned last.
fn lastId(text: []const u8) u64 {
    var best: u64 = 0;
    var it = std.mem.splitSequence(u8, text, "\"id\":");
    _ = it.next();
    while (it.next()) |rest| {
        const end = std.mem.indexOfNone(u8, rest, "0123456789") orelse rest.len;
        best = @max(best, std.fmt.parseInt(u64, rest[0..end], 10) catch 0);
    }
    return best;
}

fn nowMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

fn ls(buf: []u8) []const u8 {
    return buf[0..stack.zc(&.{ "--json", "--sock", stack.sock, "ls" }, buf)];
}

fn trace(buf: []u8) []const u8 {
    return buf[0..stack.zc(&.{ "--sock", stack.sock, "trace" }, buf)];
}

/// What the daemon and the tree hold at the cap.
fn atCap(daemon: l.pid_t, idle: u64) void {
    var mb: [64]u8 = undefined;
    const mem = mb[0..readFile(stack.cg_dir ++ "/cells/1/memory.current", &mb)];
    var ib: [4096]u8 = undefined;
    const avail = fieldKiB(ib[0..readFile("/proc/meminfo", &ib)], "MemAvailable:");
    var pb: [64]u8 = undefined;
    const fds = std.fmt.bufPrintSentinel(&pb, "/proc/{d}/fd", .{daemon}, 0) catch "";
    note("DL-22 cap [memory] daemon VmRSS idle {d} KiB, at the cap {d} KiB, RssAnon {d} KiB; " ++
        "descriptors {d}; the tree's memory.current {s}; MemAvailable {d} KiB\n", .{
        idle,         statusKiB(daemon, "VmRSS:"), statusKiB(daemon, "RssAnon:"),
        entries(fds), std.mem.trim(u8, mem, "\n"), avail,
    });
}

/// One leaf stopped at the cap, and the epoll rebuild that follows, smaller than the one before.
fn stopOne(leaf: u64) !void {
    var tb: [512 * 1024]u8 = undefined;
    const before = trace(&tb);
    const full = rebuilt(before, 0);
    const since = lastTime(before);
    var idb: [24:0]u8 = undefined;
    const id = try std.fmt.bufPrintSentinel(&idb, "{d}", .{leaf}, 0);
    var sb: [256]u8 = undefined;
    const stopped = sb[0..stack.zc(&.{ "--sock", stack.sock, "stop", id }, &sb)];
    if (std.mem.indexOf(u8, stopped, "stopping") == null) return error.StopRefused;
    stack.sleepMs(300); // the ring is 4096 records: read it before other events push it out
    const after = rebuilt(trace(&tb), since);
    note("DL-22 cap [rebuild] at the cap {d} descriptors {d} us; after leaf {s} stopped {d} " ++
        "descriptors {d} us\n", .{ full.n, full.ns / 1000, id, after.n, after.ns / 1000 });
    if (after.n == 0 or after.n >= full.n) return error.NoRebuildAfterStop;
}

/// The root stopped: every other cell ends with `parent:1`, none left running (DL-25).
fn endAll(out: i32) !void {
    var sb: [256]u8 = undefined;
    const stopped = sb[0..stack.zc(&.{ "--sock", stack.sock, "stop", "1" }, &sb)];
    note("DL-22 cap [zc stop 1] {s}\n", .{stopped});
    var ob: [8192]u8 = undefined;
    const end = ob[0..stack.readUntil(out, "", &ob, 300_000)];
    if (std.mem.indexOf(u8, end, "stop:requester") == null) return error.TreeDidNotEnd;
    var lb: [512 * 1024]u8 = undefined;
    const after = ls(&lb);
    const running = std.mem.count(u8, after, "\"state\":\"running\"");
    const by_parent = std.mem.count(u8, after, "\"cause\":\"parent:1\"");
    note("DL-22 cap [end] running {d}, ended by the root's stop {d}\n", .{ running, by_parent });
    if (running != 0 or by_parent != 510) return error.TreeDidNotEnd; // 512 less two stopped
}

test "DL-22 a tree at the cap of 512 cells is served whole, its cost measured" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    const lim = l.rlimit{ .cur = 8192, .max = 8192 }; // the unit's `LimitNOFILE`
    if (l.errno(l.setrlimit(.NOFILE, &lim)) != .SUCCESS) return error.NoDescriptorLimit;
    const opts = .{ "--max-cells", cap, "--mem-max", "3221225472", "--pids-max", "4096" };
    stack.restart(&st, &(opts ++ .{ "--trace-records", "4096" }));
    const idle = statusKiB(st.daemon, "VmRSS:");
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb));
    var p: [2]i32 = undefined;
    if (l.errno(l.pipe2(&p, .{})) != .SUCCESS) return error.NoPipe;
    const argv = [_][:0]const u8{
        stack.bin ++ "/zc",     "run", "--sock", stack.sock, "--wall", "1800", "--profile",
        "/tmp/t01-profile.zon", "--",  python,   "-c",       root,     mid,
    };
    const run = stack.spawn(&argv, stack.zid, p[1], null);
    _ = l.close(p[1]);
    defer stack.reap(run);
    var junk: [256]u8 = undefined;
    defer _ = stack.zc(&.{ "--sock", stack.sock, "stop", "1" }, &junk); // on a failure too
    defer _ = l.close(p[0]);
    const t0 = nowMs();
    var lb: [512 * 1024]u8 = undefined;
    var listed: []const u8 = "";
    while (nowMs() - t0 < 900_000) : (stack.sleepMs(2000)) {
        listed = ls(&lb);
        if (std.mem.count(u8, listed, "\"state\":\"running\"") == 512) break;
    } else return error.NotAtCap;
    var nb: [32]u8 = undefined;
    const pids = nb[0..readFile(stack.cg_dir ++ "/cells/1/pids.current", &nb)];
    const procs = std.fmt.parseInt(u32, std.mem.trim(u8, pids, "\n"), 10) catch 0;
    note("DL-22 cap [admit] 512 cells listed running within {d} s, polled every 2 s; " ++
        "{d} processes in the tree\n", .{ @divTrunc(nowMs() - t0, 1000), procs });
    if (procs < 512) return error.NotAllAlive;
    atCap(st.daemon, idle);
    try stopOne(lastId(listed));
    try endAll(p[0]);
    var vo: [512]u8 = undefined;
    const at = stack.base ++ "/ledger";
    const keys = stack.base ++ "/keys";
    const copy = [_][:0]const u8{ "ledger", "verify", "--ledger-dir", at, "--keys-dir", keys };
    const vn = stack.zc(&copy, &vo);
    if (std.mem.indexOf(u8, vo[0..vn], "ok true") == null) return error.LedgerDoesNotVerify;
    // Without the keys it expects it does not take the ledger's own (04-ledger LV-03).
    const bare = vo[0..stack.zc(copy[0..4], &vo)];
    note("LV-03 [verify, no keys] {s}", .{bare});
    if (std.mem.indexOf(u8, bare, "ok true") != null) return error.VerifiedWithTheLedgersKey;
    // With no daemon installed the default directory holds no keys, and the answer says so.
    const none = l.errno(l.access("/var/lib/zcore/keys/public", 0)) != .SUCCESS;
    if (none and std.mem.indexOf(u8, bare, "no public keys") == null) return error.NotRefused;
    note("DL-22 cap: PASS\n", .{});
}

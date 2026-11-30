//! A snapshot taken while a cell is starting a program (05-snapshots sec. 2 step 1, SN-13). The
//! program is large, so the daemon's check of its start runs long enough to be seen: the test
//! waits for that check's process, then snapshots. The task starting the program waits for the
//! daemon's answer, which the kernel's freezer cannot end, so the snapshot is made only if the
//! daemon gives that answer while it waits for the freeze. Once in the top-level cell, once in a
//! sub-cell, which the same freeze takes, and once with the request and the check's end ready in
//! one turn of the daemon's loop, after which the daemon must go on answering. A build VM only;
//! elsewhere not run.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");
const er = @import("escape_kit.zig");

const note = stack.note;
const python = "/usr/bin/python3.13";
const top = "/srv/zc-snapbusy";
const big = top ++ "/big";
/// A program grown with a hole: it still runs, and its check reads every byte (04-ledger LX-05).
const big_bytes = 512 * 1024 * 1024;
/// A check this old is the large program's: the interpreter's own take far less.
const long_check_ms = 100;

const starts =
    "import subprocess, sys, time\n" ++
    "print('READY', flush=True)\n" ++
    "time.sleep(2)\n" ++
    "print('ran', subprocess.run(['" ++ big ++ "']).returncode, flush=True)\n" ++
    "time.sleep(8)\n" ++
    "print('alive', flush=True)\n";

/// The parent spawns one sub-cell, whose only work is to start the program, and prints what the
/// sub-cell printed.
const spawns =
    \\import array, hashlib, json, os, socket, struct, time
    \\PY = "/usr/bin/python3.13"
    \\H = hashlib.sha256(open(PY, "rb").read()).hexdigest()
    \\B = "/srv/zc-snapbusy/big"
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
    \\                if lv == socket.SOL_SOCKET and ty == socket.SCM_RIGHTS:
    \\                    fds.frombytes(d[:len(d) - len(d) % 4])
    \\            got += m
    \\        return got
    \\    n = struct.unpack("<I", take(4))[0]
    \\    return json.loads(take(n)), list(fds)
    \\send({"v": 2, "id": 1, "op": "hello", "version": 2})
    \\recv()
    \\send({"v": 2, "id": 2, "op": "caps"})
    \\caps, _ = recv()
    \\spawn = [c["handle"] for c in caps["ok"]["handles"] if c["type"] == "spawn"][0]
    \\CODE = "import subprocess,time\\nprint('ran',subprocess.run(['%s']).returncode)" % B
    \\P = ('.{ .version=1, .name="leaf", .command=.{"%s","-c","%s"}, '
    \\     '.paths=.{.{.tree="/srv/zc-snapbusy",.rights=.{.read,.exec}}}, '
    \\     '.exec=.{.{.path="%s",.sha256="%s",.args=.any}}, .processes=16 }'
    \\     % (PY, CODE.replace("\n", "\\n"), PY, H))
    \\print("READY", flush=True)
    \\send({"v": 2, "id": 3, "op": "spawn", "handle": spawn, "profile": P, "wall_secs": 40})
    \\ans, fds = recv()
    \\if not fds:
    \\    raise SystemExit("refused " + json.dumps(ans))
    \\print("sub", os.read(fds[0], 64).decode().strip(), flush=True)
    \\recv()
    \\time.sleep(8)
    \\print("alive", flush=True)
    \\
;

/// The first process on this VM that is the daemon's check of a program start, or null.
fn checkPid() ?u32 {
    const dir = l.open("/proc", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (l.errno(dir) != .SUCCESS) return null;
    defer _ = l.close(@intCast(dir));
    var db: [4096]u8 align(8) = undefined;
    while (true) {
        const n = l.getdents64(@intCast(dir), &db, db.len);
        if (l.errno(n) != .SUCCESS or n == 0) return null;
        var off: usize = 0;
        while (off < n) {
            const reclen = std.mem.readInt(u16, db[off + 16 ..][0..2], .little);
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&db[off + 19])), 0);
            off += reclen;
            const pid = std.fmt.parseInt(u32, name, 10) catch continue;
            if (isCheck(name)) return pid;
        }
    }
}

/// Waits, at most 20 s, until one check has been seen for `long_check_ms`.
fn awaitLongCheck() !void {
    var waited: u32 = 0;
    while (waited < 20000) : (waited += 5) {
        const first = checkPid() orelse {
            stack.sleepMs(5);
            continue;
        };
        stack.sleepMs(long_check_ms);
        waited += long_check_ms;
        if (checkPid() == first) return;
    }
    return error.NoCheckSeen;
}

fn isCheck(pid: []const u8) bool {
    var pb: [64]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "/proc/{s}/cmdline", .{pid}, 0) catch return false;
    const fd = l.open(path.ptr, .{ .ACCMODE = .RDONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return false;
    defer _ = l.close(@intCast(fd));
    var buf: [512]u8 = undefined;
    const n = l.read(@intCast(fd), &buf, buf.len);
    if (l.errno(n) != .SUCCESS) return false;
    return std.mem.indexOf(u8, buf[0..n], "\x00execprobe\x00") != null;
}

/// The top-level cell running `code`, its output read as it comes.
const Run = struct {
    pid: l.pid_t,
    out: i32,
    got: usize = 0,
    text: [4096]u8 = undefined,

    fn start(r: *Run, code: [:0]const u8) !void {
        var p: [2]i32 = undefined;
        _ = l.pipe2(&p, .{});
        const pid = stack.spawn(&.{
            stack.bin ++ "/zc",     "run", "--sock", stack.sock, "--wall", "60", "--profile",
            "/tmp/t01-profile.zon", "--",  python,   "-c",       code,
        }, stack.zid, p[1], null);
        _ = l.close(p[1]);
        r.* = .{ .pid = pid, .out = p[0] };
        r.got = stack.readUntil(r.out, "READY", &r.text, 20000);
        if (std.mem.indexOf(u8, r.text[0..r.got], "READY") == null) return error.CellDidNotStart;
    }

    /// The cell went on to its end: `want` and `alive` in its output.
    fn expect(r: *Run, name: []const u8, want: []const u8) !void {
        r.got += stack.readUntil(r.out, "alive", r.text[r.got..], 20000);
        note("SN-13 {s} [cell] {s}\n", .{ name, r.text[0..r.got] });
        for ([_][]const u8{ want, "alive" }) |w| {
            if (std.mem.indexOf(u8, r.text[0..r.got], w) == null) return error.CellDidNotGoOn;
        }
    }

    fn close(r: *Run) void {
        _ = l.close(r.out);
        stack.reap(r.pid);
    }
};

/// Runs `code`, waits for the check of the large program's start, snapshots cell 1 at once, and
/// requires the snapshot, then `want` and `alive` from the cell.
fn snapDuringStart(name: []const u8, code: [:0]const u8, want: []const u8) !void {
    var run: Run = undefined;
    try run.start(code);
    defer run.close();
    try awaitLongCheck();
    var sb: [512]u8 = undefined;
    const said = sb[0..stack.zc(&.{ "snap", "--sock", stack.sock, "1" }, &sb)];
    note("SN-13 {s} [snap] {s}\n", .{ name, said });
    if (std.mem.indexOf(u8, said, "snapshot ") == null) return error.SnapshotFailed;
    if (std.mem.indexOf(u8, said, "failed") != null) return error.SnapshotFailed;
    try run.expect(name, want);
}

/// The large program's `exec` entry was written within the wait: it stands before the
/// snapshot's own on the cell's stream.
fn startBeforeSnapshot() !void {
    var lb: [64 * 1024]u8 = undefined;
    const dir = stack.base ++ "/ledger";
    const text = lb[0..stack.zc(&.{ "ledger", "1", "--ledger-dir", dir }, &lb)];
    const start = std.mem.indexOf(u8, text, "path=" ++ big ++ " ") orelse return error.NoEntry;
    const taken = std.mem.indexOf(u8, text, "kind=snap.create") orelse return error.NoEntry;
    if (start > taken) return error.SnapshotBeforeTheStart;
}

fn setUp(program: [:0]const u8) void {
    er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    _ = l.mkdir(top, 0o755);
    er.hostRun(&.{ "/usr/bin/cp", program, big });
    const fd = l.open(big, .{ .ACCMODE = .WRONLY }, 0);
    if (l.errno(fd) != .SUCCESS) return;
    _ = l.ftruncate(@intCast(fd), big_bytes);
    _ = l.close(@intCast(fd));
    _ = l.chmod(big, 0o755);
}

fn profile(buf: []u8, extra: []const u8) ![]const u8 {
    var hex: [64]u8 = undefined;
    try stack.sha256Hex(python, &hex);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="snapbusy", .command=.{{"{s}"}},
        \\ .paths=.{{.{{.tree="{s}",.rights=.{{.read,.exec}}}}}},
        \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}}}}{s} }}
        \\
    , .{ python, top, python, hex, extra });
}

test "SN-13 a snapshot while a cell starts a program completes, and the cell goes on" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    setUp("/usr/bin/true");
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb, ""));
    try snapDuringStart("cell", starts, "ran 0");
    try startBeforeSnapshot();
    note("SN-13 cell: PASS\n", .{});
}

test "SN-13 a snapshot while a sub-cell starts a program completes, and both cells go on" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    setUp("/usr/bin/true");
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb, ", .spawn=.{.depth=1,.count=1}, .processes=64"));
    try snapDuringStart("sub-cell", spawns, "sub ran 0");
    note("SN-13 sub-cell: PASS\n", .{});
}

/// The large program here is `sleep`, started and waited for, so that after the snapshot the
/// cell makes no call the daemon is asked about until the program ends.
const naps =
    "import subprocess, time\n" ++
    "print('READY', flush=True)\n" ++
    "time.sleep(2)\n" ++
    "child = subprocess.Popen(['" ++ big ++ "', '6'])\n" ++
    "print('started', child.wait(), flush=True)\n" ++
    "print('alive', flush=True)\n";

/// A control client of its own that holds the daemon still while the check ends, so that its
/// `snap` and the check's reply are ready in one turn; then an `ls` that must be answered at once.
const batching =
    \\import json, os, signal, socket, struct, sys, time
    \\def check():
    \\    for p in os.listdir("/proc"):
    \\        try:
    \\            if p.isdigit() and b"\0execprobe\0" in open("/proc/%s/cmdline" % p, "rb").read():
    \\                return p
    \\        except OSError:
    \\            pass
    \\s = socket.socket(socket.AF_UNIX)
    \\s.settimeout(15)
    \\s.connect("/tmp/zcored-t01.sock")
    \\def ask(**o):
    \\    b = json.dumps(dict(v=2, **o)).encode()
    \\    s.sendall(struct.pack("<I", len(b)) + b)
    \\def answer():
    \\    n = struct.unpack("<I", s.recv(4, socket.MSG_WAITALL))[0]
    \\    return s.recv(n, socket.MSG_WAITALL).decode()
    \\ask(id=1, op="hello", version=2)
    \\answer()
    \\while True:
    \\    first = check()
    \\    if first:
    \\        time.sleep(0.1)
    \\        if check() == first:
    \\            break
    \\    time.sleep(0.005)
    \\def state(p):
    \\    return open("/proc/%s/stat" % p).read().rsplit(")", 1)[1].split()[0]
    \\daemon = int(sys.argv[1])
    \\os.kill(daemon, signal.SIGSTOP)
    \\while state(daemon) != "T":  # sent sooner, the `snap` could end the poll before the stop
    \\    time.sleep(0.001)
    \\ask(id=2, op="snap", cell=1)
    \\while state(first) != "Z":
    \\    time.sleep(0.01)
    \\os.kill(daemon, signal.SIGCONT)
    \\print("answered", answer(), flush=True)
    \\time.sleep(0.5)  # past the turn of the `snap`: the `ls` is for a later one
    \\s.settimeout(3)
    \\ask(id=3, op="ls", **{"from": 0, "max": 8})
    \\print("listed", answer()[:120], flush=True)
    \\
;

test "SN-13 a snap and the check's end in one turn leave the daemon answering" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    defer er.hostRun(&.{ "/usr/bin/rm", "-rf", top });
    setUp("/usr/bin/sleep");
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb, ""));
    var run: Run = undefined;
    try run.start(naps);
    defer run.close();
    var db: [16]u8 = undefined;
    const daemon = try std.fmt.bufPrintSentinel(&db, "{d}", .{st.daemon}, 0);
    var p: [2]i32 = undefined;
    _ = l.pipe2(&p, .{});
    const client = stack.spawn(&.{ python, "-c", batching, daemon }, stack.zid, p[1], null);
    _ = l.close(p[1]);
    var cb: [2048]u8 = undefined;
    const said = cb[0..stack.readUntil(p[0], "listed", &cb, 25000)];
    _ = l.close(p[0]);
    _ = l.kill(client, l.SIG.KILL);
    stack.reap(client);
    _ = l.kill(st.daemon, l.SIG.CONT); // never left stopped, whatever the client did
    note("SN-13 one turn [client] {s}\n", .{said});
    for ([_][]const u8{ "\"snapshot\":", "listed {" }) |w| {
        if (std.mem.indexOf(u8, said, w) == null) return error.DaemonStoppedAnswering;
    }
    try run.expect("one turn", "started 0");
    note("SN-13 one turn: PASS\n", .{});
}

//! DL-18 on the whole stack: a cell with 4 s of CPU spawns a child of 1 s that burns a fixed
//! amount of work, then, that amount returned, a child of all 4 s as the control, and times each
//! from its spawn to the end of its output. The first takes about four times as long, and both end
//! by themselves. A build VM only; elsewhere not run.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");

const note = stack.note;
const python = "/usr/bin/python3.13";

const parent =
    \\import array, hashlib, json, os, socket, struct, time
    \\PY = "/usr/bin/python3.13"
    \\H = hashlib.sha256(open(PY, "rb").read()).hexdigest()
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
    \\BURN = "x=0\nfor i in range(30000000): x+=i\n"
    \\def child(cpu):
    \\    p = ('.{ .version=1, .name="burn", .command=.{"%s","-c","%s"}, '
    \\         '.exec=.{.{.path="%s",.sha256="%s",.args=.any}}, .budget=.{.cpu_s=%d}, '
    \\         '.processes=16 }' % (PY, BURN.replace("\n", "\\n"), PY, H, cpu))
    \\    t = time.monotonic()
    \\    req = {"op": "spawn", "handle": spawn, "profile": p, "wall_secs": 50}
    \\    send({"v": 2, "id": 10 + cpu, **req})
    \\    ans, fds = recv()
    \\    print("answer", json.dumps(ans), flush=True)
    \\    os.fdopen(fds[0], "rb").read()
    \\    took = time.monotonic() - t
    \\    end, _ = recv()
    \\    print("took", cpu, round(took, 2), end["end"]["cause"], flush=True)
    \\send({"v": 2, "id": 1, "op": "hello", "version": 2})
    \\recv()
    \\send({"v": 2, "id": 2, "op": "caps"})
    \\caps, _ = recv()
    \\spawn = [c["handle"] for c in caps["ok"]["handles"] if c["type"] == "spawn"][0]
    \\child(1)
    \\child(4)
    \\
;

fn profile(buf: []u8) ![]const u8 {
    var hex: [64]u8 = undefined;
    try stack.sha256Hex(python, &hex);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="cpu", .command=.{{"{s}"}},
        \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}}}},
        \\ .spawn=.{{.depth=1,.count=2}}, .budget=.{{.cpu_s=4}}, .processes=64 }}
        \\
    , .{ python, python, hex });
}

/// The time the parent measured for the child of `cpu` seconds, which must have ended by itself.
fn took(out: []const u8, comptime cpu: []const u8) !f64 {
    const key = "took " ++ cpu ++ " ";
    const at = std.mem.indexOf(u8, out, key) orelse return error.NoTime;
    var it = std.mem.tokenizeAny(u8, out[at + key.len ..], " \n");
    const value = try std.fmt.parseFloat(f64, it.next() orelse return error.NoTime);
    const cause = it.next() orelse return error.NoTime;
    if (!std.mem.eql(u8, cause, "exited")) return error.ChildKilled;
    return value;
}

test "DL-18 a sub-cell above its CPU share is throttled, not killed" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb));
    var out: [4096]u8 = undefined;
    const n = stack.zc(&.{
        "run", "--sock", stack.sock, "--wall", "100", "--profile", "/tmp/t01-profile.zon",
        "--",  python,   "-c",       parent,
    }, &out);
    const got = out[0..n];
    note("DL-18 [cell]\n{s}\n", .{got});
    const held = try took(got, "1");
    const free = try took(got, "4");
    note("DL-18 held {d:.2} s, the control {d:.2} s\n", .{ held, free });
    if (held < 2.5 * free) return error.NotThrottled;
    note("DL-18: PASS\n", .{});
}

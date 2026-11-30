//! DL-22 above the old cap: with `--max-cells 24` a cell spawns twenty children that are all alive
//! at once, none ending before the last has answered on all eight of its connections: 220
//! descriptors of the tree, past the 176 of the old poll array. A build VM only; elsewhere not run.

const std = @import("std");
const l = std.os.linux;
const stack = @import("escape_stack.zig");

const note = stack.note;
const python = "/usr/bin/python3.13";

const parent =
    \\import array, hashlib, json, os, socket, struct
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
    \\send({"v": 2, "id": 1, "op": "hello", "version": 2})
    \\recv()
    \\send({"v": 2, "id": 2, "op": "caps"})
    \\caps, _ = recv()
    \\spawn = [c["handle"] for c in caps["ok"]["handles"] if c["type"] == "spawn"][0]
    \\LEAF = """import json,socket,struct,time
    \\b=json.dumps(dict(v=2,id=1,op='hello',version=2)).encode()
    \\cs=[socket.socket(socket.AF_UNIX) for _ in range(8)]
    \\for c in cs:
    \\    c.connect('/run/zcore/cell.sock')
    \\    c.sendall(struct.pack('<I',len(b))+b)
    \\    c.recv(4096)
    \\print(7,flush=True)
    \\time.sleep(15)
    \\print(8)""".replace("\n", "\\n")
    \\P = ('.{ .version=1, .name="leaf", .command=.{"%s","-c","%s"}, '
    \\     '.exec=.{.{.path="%s",.sha256="%s",.args=.any}}, .processes=16 }'
    \\     % (PY, LEAF, PY, H))
    \\out, ended = [], 0
    \\for i in range(20):
    \\    send({"v": 2, "id": 10 + i, "op": "spawn", "handle": spawn, "profile": P, "wall_secs": 80})
    \\    while True:
    \\        ans, fds = recv()
    \\        if "end" in ans:
    \\            ended += ans["end"].get("code") == 0
    \\            continue
    \\        break
    \\    if not fds:
    \\        raise SystemExit("refused " + json.dumps(ans))
    \\    out += fds
    \\print("spawned", len(out), "early", ended, flush=True)
    \\print("connected", sum(os.read(fd, 2).strip() == b"7" for fd in out), flush=True)
    \\print("early", ended, flush=True)
    \\while ended < 20:
    \\    ans, _ = recv()
    \\    ended += ans["end"].get("code") == 0
    \\print("ended", ended, flush=True)
    \\
;

fn profile(buf: []u8) ![]const u8 {
    var hex: [64]u8 = undefined;
    try stack.sha256Hex(python, &hex);
    return std.fmt.bufPrint(buf,
        \\.{{ .version=1, .name="tree", .command=.{{"{s}"}},
        \\ .exec=.{{.{{.path="{s}",.sha256="{s}",.args=.any}}}},
        \\ .spawn=.{{.depth=1,.count=20}}, .processes=64 }}
        \\
    , .{ python, python, hex });
}

test "DL-22 a tree above sixteen cells is served whole" {
    var st: stack.Stack = .{};
    try stack.up(&st);
    defer stack.down(&st);
    stack.restart(&st, &.{ "--max-cells", "24", "--mem-max", "4294967296" });
    var pb: [1024]u8 = undefined;
    stack.writeProfile(try profile(&pb));
    var out: [4096]u8 = undefined;
    const n = stack.zc(&.{
        "run", "--sock", stack.sock, "--wall", "100", "--profile", "/tmp/t01-profile.zon",
        "--",  python,   "-c",       parent,
    }, &out);
    const got = out[0..n];
    note("DL-22 [cell]\n{s}\n", .{got[0..@min(got.len, 800)]});
    for ([_][]const u8{ "spawned 20 early 0", "connected 20", "\nearly 0", "ended 20" }) |line| {
        if (std.mem.indexOf(u8, got, line) == null) return error.ExpectationFailed;
    }
    note("DL-22: PASS\n", .{});
}

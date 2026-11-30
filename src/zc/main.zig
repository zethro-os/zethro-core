//! zc, the command: a client of libzcore and nothing else (01-overview sec. 2, OV-07). Every
//! command prints its result as text, or with `--json` as one JSON object on standard output
//! (10-interfaces CM-04 to CM-06); a failure is the record `error` with its code. One place
//! maps a failure to the exit status: 1 refused or failed, 2 bad usage, 3 the daemon cannot be
//! reached; `zc run` and `zc fork` exit as their command did.

const std = @import("std");
const lib = @import("lib");
const query = @import("query.zig");
const commands = @import("commands.zig");
const r = lib.results;
const l = std.os.linux;

const default_wall_secs: u32 = 300;

test {
    _ = @import("commands_test.zig");
}

/// A profile or a grant's fragment is at most 64 KiB (PZ-02); one byte more is read so an
/// oversize file is caught here rather than truncated.
const max_profile_bytes = 64 * 1024;

const usage_text =
    \\usage: zc [--json] [--sock P] COMMAND
    \\  run [--wall S] [--profile F] -- ARGV...    fork --profile F [--wall S] CELL SNAPSHOT
    \\  ls    grant CELL FILE    revoke CELL HANDLE    stop CELL    top [--once]    trace
    \\  snap CELL    rollback CELL SNAPSHOT    merge CELL [SNAPSHOT] [--approve HASH]
    \\  merge CELL --revert HASH [--path P]    merge CELL --list
    \\  ledger CELL [--kind K] [--seq-min N] [--seq-max N]    ledger verify CELL [--head H]
    \\  ledger head    ledger keys [--keys-dir D]    diff CELL A B
    \\  recover CELL [--snapshot ID] DEST    replay --from ID --to ID CELL DEST
    \\  with --ledger-dir D [--blobs-dir D], the ledger commands read a copied ledger's files;
    \\  ledger verify and ledger head, with it, take the daemon's public keys from
    \\  K/public (--keys-dir K)
    \\
;

/// The command's options and the answer of a refusal.
pub const Ctx = struct {
    gpa: std.mem.Allocator,
    sock: []const u8 = lib.default_sock,
    json: bool = false,
    refusal: lib.client.Refusal = .{},
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    var c = Ctx{ .gpa = gpa };
    const args = try init.minimal.args.toSlice(gpa);
    const status = dispatch(&c, args) catch |err| fail(&c, err);
    std.process.exit(status);
}

const no_keys = "no public keys: give --keys-dir with a copy of the daemon's `public`";

/// The one map from a failure to its record and exit status (CM-04).
fn fail(c: *Ctx, err: anyerror) u8 {
    const code: []const u8, const detail: []const u8, const status: u8 = switch (err) {
        error.Usage => .{ "usage", "see zc without arguments", 2 },
        error.Connect => .{ "unreachable", c.sock, 3 },
        error.Refused => .{ c.refusal.code, c.refusal.detail, 1 },
        error.NoCapture => .{ "not_found", "no such point in the cell's stream", 1 },
        error.NoPublicKeys => .{ "not_found", no_keys, 1 },
        else => .{ "protocol", @errorName(err), 1 },
    };
    if (err == error.Usage and !c.json) writeAll(2, usage_text);
    const rec = r.Failure{ .@"error" = .{ .code = code, .detail = detail } };
    writeAll(if (c.json) 1 else 2, r.render(c.gpa, rec, c.json) catch "zc: out of memory\n");
    return status;
}

/// Prints `rec` on standard output and returns the status of a command done.
pub fn emit(c: *Ctx, rec: anytype) u8 {
    writeAll(1, r.render(c.gpa, rec, c.json) catch return 1);
    return 0;
}

pub fn writeAll(fd: l.fd_t, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = l.write(fd, bytes[off..].ptr, bytes.len - off);
        if (l.errno(n) != .SUCCESS or n == 0) return;
        off += n;
    }
}

/// The options common to every command, `--json` and `--sock`, taken out of `args`.
fn common(c: *Ctx, args: []const [:0]const u8) ![]const [:0]const u8 {
    var rest: std.ArrayListUnmanaged([:0]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--")) { // a run's command is its own
            try rest.appendSlice(c.gpa, args[i..]);
            break;
        }
        if (std.mem.eql(u8, args[i], "--json")) {
            c.json = true;
        } else if (std.mem.eql(u8, args[i], "--sock")) {
            i += 1;
            if (i == args.len) return error.Usage;
            c.sock = args[i];
        } else try rest.append(c.gpa, args[i]);
    }
    return rest.items;
}

fn dispatch(c: *Ctx, all: []const [:0]const u8) !u8 {
    const args = try common(c, all);
    if (args.len == 0) return error.Usage;
    const cmd = args[0];
    const eql = std.mem.eql;
    if (eql(u8, cmd, "run")) return runCmd(c, args[1..]);
    const known = commands.find(cmd) orelse return error.Usage; // CM-13
    const a = try query.Args.parse(args[1..]);
    if (!eql(u8, cmd, "ledger")) try a.only(known.options); // CM-01; `ledger` by its form
    if (eql(u8, cmd, "fork")) return forkCmd(c, a);
    if (eql(u8, cmd, "ls")) return if (a.np != 0) error.Usage else emit(c, try lib.client.ls(c.gpa, c.sock, &c.refusal));
    if (eql(u8, cmd, "grant")) return emit(c, try lib.client.grant(c.gpa, c.sock, try a.cell(2), try readFile(c.gpa, try a.at(1, 2)), &c.refusal));
    if (eql(u8, cmd, "revoke")) return emit(c, try lib.client.revoke(c.gpa, c.sock, try a.cell(2), try a.num(u32, 1, 2), &c.refusal));
    if (eql(u8, cmd, "stop")) return emit(c, try lib.client.stop(c.gpa, c.sock, try a.cell(1), &c.refusal));
    if (eql(u8, cmd, "snap")) return emit(c, try lib.client.snap(c.gpa, c.sock, try a.cell(1), &c.refusal));
    if (eql(u8, cmd, "rollback")) return emit(c, try lib.client.rollback(c.gpa, c.sock, try a.cell(2), try a.snapshot(1, 2), &c.refusal));
    if (eql(u8, cmd, "top")) return query.top(c, a);
    if (eql(u8, cmd, "trace")) {
        if (a.np != 0) return error.Usage;
        return emit(c, try lib.client.trace(c.gpa, c.sock, &c.refusal));
    }
    if (eql(u8, cmd, "merge")) return mergeCmd(c, a);
    if (eql(u8, cmd, "ledger")) return query.ledger(c, a);
    if (eql(u8, cmd, "diff")) return query.diff(c, a);
    if (eql(u8, cmd, "recover")) return query.recover(c, a);
    if (eql(u8, cmd, "replay")) return query.replay(c, a);
    return error.Usage;
}

/// `zc run [--wall S] [--profile F] -- ARGV...`: the cell's output on standard output, or on
/// standard error with `--json` so the record stays alone (CM-04).
fn runCmd(c: *Ctx, args: []const [:0]const u8) !u8 {
    const dash = for (args, 0..) |x, i| {
        if (std.mem.eql(u8, x, "--")) break i;
    } else return error.Usage;
    const a = try query.Args.parse(args[0..dash]);
    try a.only(commands.optionsOf("run"));
    if (a.np != 0 or dash + 1 == args.len) return error.Usage;
    const ran = try lib.run(c.gpa, c.sock, try wallOf(a), args[dash + 1 ..], try profileOf(c, a), if (c.json) 2 else 1, &c.refusal);
    return report(c, ran, null);
}

/// `zc fork --profile F [--wall S] CELL SNAPSHOT` (05-snapshots sec. 6), output as `run`'s.
fn forkCmd(c: *Ctx, a: query.Args) !u8 {
    const source = try a.cell(2);
    const ran = try lib.fork(c.gpa, c.sock, try wallOf(a), source, try a.snapshot(1, 2), try profileOf(c, a), if (c.json) 2 else 1, &c.refusal);
    return report(c, ran, source);
}

fn wallOf(a: query.Args) !u32 {
    const w = a.opt("--wall") orelse return default_wall_secs;
    return std.fmt.parseInt(u32, w, 10) catch error.Usage;
}

fn profileOf(c: *Ctx, a: query.Args) ![]const u8 {
    return if (a.opt("--profile")) |p| readFile(c.gpa, p) else &.{};
}

/// The record of how the cell ended, on standard output with `--json` and on standard error
/// without, where the command's own output does not mix with it; the command's exit status.
fn report(c: *Ctx, ran: lib.Ran, source: ?u64) u8 {
    var rec = r.Run{ .cell = ran.cell, .status = @tagName(ran.result), .cause = ran.cause, .source = source };
    const status: u8 = switch (ran.result) {
        .exited => |x| blk: {
            rec.code = x;
            break :blk x;
        },
        .signalled => |s| blk: {
            rec.code = s;
            break :blk 128 +% @as(u8, @truncate(s));
        },
        .budget => |b| blk: {
            rec.budget = @tagName(b);
            break :blk 137; // 128 + SIGKILL
        },
        .worker_failed => 1,
    };
    writeAll(if (c.json) 1 else 2, r.render(c.gpa, rec, c.json) catch return status);
    return status;
}

/// `zc merge CELL [SNAPSHOT] [--approve HASH]` (05-snapshots sec. 9): the change set and its
/// hash on the terminal, applied after approval (CM-03); the record names every path.
fn mergeCmd(c: *Ctx, a: query.Args) !u8 {
    if (a.has("--list")) { // MV-13
        if (a.nv != 0) return error.Usage;
        return emit(c, try lib.client.mergeList(c.gpa, c.sock, try a.cell(1), &c.refusal));
    }
    if (a.opt("--revert")) |h| { // 05-snapshots MV-04, MV-10, CM-15
        const p = a.opt("--path") orelse "";
        if (a.opt("--approve") != null or h.len != 64 or !lib.isHex(h)) return error.Usage;
        if (p.len != 0 and (p[0] != '/' or p.len >= std.fs.max_path_bytes)) return error.Usage;
        const cell = try a.cell(1);
        return emit(
            c,
            r.Revert{
                .cell = cell,
                .merge = h,
                .entry = try lib.mergeRevert(c.gpa, c.sock, cell, h, p, &c.refusal),
            },
        );
    }
    if (a.opt("--path") != null) return error.Usage;
    if (a.np < 1 or a.np > 2) return error.Usage;
    const cell = try a.num(u64, 0, a.np);
    const snapshot: []const u8 = if (a.np == 2) try a.snapshot(1, 2) else &.{};
    const out = try lib.mergeRun(c.gpa, c.sock, cell, snapshot, a.opt("--approve"), isatty(2), 2, &c.refusal);
    const done = emit(c, r.Merge{ .cell = cell, .hash = out.hash, .applied = out.applied.items, .conflicts = out.conflicts.items, .refused = out.refused.items });
    return if (out.conflicts.items.len != 0) 1 else done;
}

/// Whether `fd` is a terminal (`TCGETS` succeeds only on one), for the approval (CM-03).
fn isatty(fd: l.fd_t) bool {
    var t: [64]u8 = undefined; // a termios buffer; its contents are not used
    return l.errno(l.syscall3(.ioctl, @as(usize, @bitCast(@as(isize, fd))), 0x5401, @intFromPtr(&t))) == .SUCCESS;
}

/// A profile or fragment file, at most 64 KiB, opened without following a link (PZ-02).
pub fn readFile(gpa: std.mem.Allocator, path: []const u8) ![]const u8 {
    const z = try gpa.dupeSentinel(u8, path, 0);
    const of = l.open(z.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (l.errno(of) != .SUCCESS) return error.Usage;
    const fd: l.fd_t = @intCast(of);
    defer _ = l.close(fd);
    const buf = try gpa.alloc(u8, max_profile_bytes + 1);
    var n: usize = 0;
    while (n < buf.len) {
        const got = l.read(fd, buf[n..].ptr, buf.len - n);
        if (l.errno(got) != .SUCCESS) return error.Usage;
        if (got == 0) break;
        n += got;
    }
    if (n > max_profile_bytes) return error.Usage;
    return buf[0..n];
}

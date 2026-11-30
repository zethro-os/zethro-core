//! The arguments of a `zc` command, validated before any request (10-interfaces CM-01), and the
//! commands that read: `top` (CM-08), `ledger` with `verify`, `head` and `keys` (CM-10, CM-12,
//! CM-14), `diff`, `recover` and `replay` (CM-12). Each reads through the daemon socket as the caller, or a
//! copied ledger's files with `--ledger-dir`.

const std = @import("std");
const lib = @import("lib");
const main = @import("main.zig");
const commands = @import("commands.zig");
const r = lib.results;
const Ctx = main.Ctx;
const l = std.os.linux;

/// The options that take a value, and the one flag.
/// The options that take no value.
pub const flags = [_][]const u8{ "--once", "--list" };

fn flagIndex(x: []const u8) ?usize {
    for (flags, 0..) |f, i| if (std.mem.eql(u8, f, x)) return i;
    return null;
}

pub const valued = [_][]const u8{
    "--wall",
    "--profile",
    "--approve",
    "--revert",
    "--path",
    "--kind",
    "--seq-min",
    "--seq-max",
    "--ledger-dir",
    "--blobs-dir",
    "--snapshot",
    "--from",
    "--to",
    "--keys-dir",
    "--head",
};

pub const Args = struct {
    pos: [4][]const u8 = undefined,
    np: usize = 0,
    names: [valued.len][]const u8 = undefined,
    vals: [valued.len][]const u8 = undefined,
    nv: usize = 0,
    set: [flags.len]bool = @splat(false),

    pub fn parse(args: []const [:0]const u8) !Args {
        var a = Args{};
        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            const x = args[i];
            if (flagIndex(x)) |f| {
                a.set[f] = true;
            } else if (std.mem.startsWith(u8, x, "--")) {
                for (valued) |v| {
                    if (!std.mem.eql(u8, v, x)) continue;
                    if (i + 1 == args.len or a.opt(x) != null) return error.Usage;
                    i += 1;
                    a.names[a.nv] = v;
                    a.vals[a.nv] = args[i];
                    a.nv += 1;
                    break;
                } else return error.Usage;
            } else {
                if (a.np == a.pos.len) return error.Usage;
                a.pos[a.np] = x;
                a.np += 1;
            }
        }
        return a;
    }

    /// Bad usage when an option given, a flag included, is not one of `names`.
    pub fn only(a: Args, names: []const []const u8) !void {
        for (flags, a.set) |f, on| if (on) try among(names, f);
        for (a.names[0..a.nv]) |n| try among(names, n);
    }

    /// Whether the flag `name` (one of `flags`) was given.
    pub fn has(a: Args, name: []const u8) bool {
        return a.set[flagIndex(name).?];
    }

    fn among(names: []const []const u8, name: []const u8) !void {
        for (names) |m| {
            if (std.mem.eql(u8, name, m)) return;
        }
        return error.Usage;
    }

    pub fn opt(a: Args, name: []const u8) ?[]const u8 {
        for (a.names[0..a.nv], a.vals[0..a.nv]) |n, v| if (std.mem.eql(u8, n, name)) return v;
        return null;
    }

    /// Positional `i` of exactly `n`.
    pub fn at(a: Args, i: usize, n: usize) ![]const u8 {
        if (a.np != n) return error.Usage;
        return a.pos[i];
    }

    pub fn num(a: Args, comptime T: type, i: usize, n: usize) !T {
        return std.fmt.parseInt(T, try a.at(i, n), 10) catch error.Usage;
    }

    /// CELL, the first of exactly `n` positionals: a decimal id.
    pub fn cell(a: Args, n: usize) !u64 {
        return a.num(u64, 0, n);
    }

    /// SNAPSHOT: 64 lower- or upper-case hex digits.
    pub fn snapshot(a: Args, i: usize, n: usize) ![]const u8 {
        return hex64(try a.at(i, n));
    }
};

fn hex64(s: []const u8) ![]const u8 {
    var h: [32]u8 = undefined;
    if (s.len != 64) return error.Usage;
    _ = std.fmt.hexToBytes(&h, s) catch return error.Usage;
    return s;
}

/// The daemon as the caller, or a copied ledger's files (CM-12).
fn sourceOf(c: *Ctx, a: Args) !lib.Source {
    const dir = a.opt("--ledger-dir") orelse {
        if (a.opt("--blobs-dir") != null) return error.Usage; // read only with a copied ledger
        return .{ .daemon = c.sock };
    };
    return .{ .files = .{ .ledger_dir = dir, .blobs_dir = a.opt("--blobs-dir") orelse lib.default_blobs_dir } };
}

/// `zc ledger verify CELL [--head H]`, or of a copy with `--ledger-dir` (CM-12, CM-14).
fn verify(c: *Ctx, a: Args) !u8 {
    try a.only(commands.optionsOf("ledger verify"));
    const want: []const u8 = if (a.opt("--head")) |h| try hex64(h) else "";
    const v = if (a.opt("--ledger-dir")) |d| blk: {
        if (a.np != 1) return error.Usage;
        const keys = try keysFile(c, a.opt("--keys-dir") orelse lib.default_keys_dir);
        var seal: [32]u8 = undefined;
        if (want.len != 0) _ = std.fmt.hexToBytes(&seal, want) catch return error.Usage;
        break :blk lib.ledgerVerify(c.gpa, d, keys, if (want.len != 0) seal else null);
    } else blk: {
        if (a.opt("--keys-dir") != null) return error.Usage; // the daemon has its own (LV-03)
        break :blk try lib.client.verify(c.gpa, c.sock, try a.num(u64, 1, 2), want, &c.refusal);
    };
    return if (main.emit(c, v) == 0 and v.ok) 0 else 1;
}

/// `zc ledger head`, or of a copy with `--ledger-dir` (CM-14).
fn head(c: *Ctx, a: Args) !u8 {
    try a.only(commands.optionsOf("ledger head"));
    if (a.np != 1) return error.Usage;
    const d = a.opt("--ledger-dir") orelse {
        if (a.opt("--keys-dir") != null) return error.Usage; // the daemon has its own (LV-03)
        return main.emit(c, try lib.client.head(c.gpa, c.sock, &c.refusal));
    };
    const keys = try keysFile(c, a.opt("--keys-dir") orelse lib.default_keys_dir);
    switch (lib.ledgerHead(c.gpa, d, keys)) {
        .head => |h| return main.emit(c, h),
        .failed => |v| {
            _ = main.emit(c, v);
            return 1;
        },
    }
}

/// `zc ledger CELL [filters]` and the forms `verify`, `head` and `keys` (CM-10, CM-14).
pub fn ledger(c: *Ctx, a: Args) !u8 {
    if (a.np >= 1 and std.mem.eql(u8, a.pos[0], "verify")) return verify(c, a);
    if (a.np >= 1 and std.mem.eql(u8, a.pos[0], "head")) return head(c, a);
    if (a.np >= 1 and std.mem.eql(u8, a.pos[0], "keys")) {
        try a.only(commands.optionsOf("ledger keys"));
        if (a.np != 1) return error.Usage;
        const d = a.opt("--keys-dir") orelse return main.emit(c, try lib.client.keys(c.gpa, c.sock, &c.refusal));
        return main.emit(c, try keysFile(c, d));
    }
    try a.only(commands.optionsOf("ledger"));
    var filter = lib.LedgerFilter{ .kind_name = a.opt("--kind") };
    if (a.opt("--seq-min")) |s| filter.seq_min = std.fmt.parseInt(u64, s, 10) catch return error.Usage;
    if (a.opt("--seq-max")) |s| filter.seq_max = std.fmt.parseInt(u64, s, 10) catch return error.Usage;
    _ = try lib.ledgerDump(try sourceOf(c, a), c.gpa, try a.cell(1), c.json, filter, &c.refusal);
    return 0;
}

/// `DIR/public` as `keys.zig` writes it (04-ledger LK-02): `host`, `ed25519`, `ml-dsa-65` lines.
fn keysFile(c: *Ctx, dir: []const u8) !r.Keys {
    const path = try std.fmt.allocPrint(c.gpa, "{s}/public", .{dir});
    const text = main.readFile(c.gpa, path) catch return error.NoPublicKeys;
    var k = r.Keys{ .host = "", .ed25519 = "", .ml_dsa_65 = "" };
    var it = std.mem.tokenizeScalar(u8, text, '\n');
    while (it.next()) |line| {
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return error.Protocol;
        const val = line[sp + 1 ..];
        for (val) |b| if (!std.ascii.isHex(b)) return error.Protocol;
        const name = line[0..sp];
        if (std.mem.eql(u8, name, "host")) k.host = val else if (std.mem.eql(u8, name, "ed25519")) k.ed25519 = val else if (std.mem.eql(u8, name, "ml-dsa-65")) k.ml_dsa_65 = val else return error.Protocol;
    }
    if (k.host.len == 0 or k.ed25519.len == 0 or k.ml_dsa_65.len == 0) return error.Protocol;
    return k;
}

/// `zc diff CELL A B` (05-snapshots sec. 8): the paths that differ between two points.
pub fn diff(c: *Ctx, a: Args) !u8 {
    const id = try a.cell(3);
    const changes = try lib.mdiff.diffPoints(try sourceOf(c, a), c.gpa, id, a.pos[1], a.pos[2], &c.refusal);
    const out = try c.gpa.alloc(r.Change, changes.len);
    for (changes, out) |x, *o| o.* = .{ .path = x.path, .change = if (x.change == .kind_changed) "kind" else @tagName(x.change) };
    return main.emit(c, r.Diff{ .cell = id, .a = a.pos[1], .b = a.pos[2], .changes = out });
}

/// `zc recover CELL [--snapshot ID] DEST` (R-LED-04, SN-08): the last capture or a snapshot the
/// cell's stream names, written into DEST by `zc` as the caller (RP-04).
pub fn recover(c: *Ctx, a: Args) !u8 {
    const id = try a.cell(2);
    const src = try sourceOf(c, a);
    const snap: ?[]const u8 = if (a.opt("--snapshot")) |s| try hex64(s) else null;
    const h = try lib.recover.resolvePoint(src, c.gpa, id, snap, &c.refusal);
    const s = try lib.recover.materializeManifest(src, c.gpa, id, h, a.pos[1], &c.refusal);
    return main.emit(c, r.Recover{ .cell = id, .snapshot = snap, .files = s.files, .bytes = s.bytes });
}

/// `zc replay --from ID --to ID CELL DEST` (R-SNP-04): the state replay reproduces at `to`.
pub fn replay(c: *Ctx, a: Args) !u8 {
    const id = try a.cell(2);
    const from = try hex64(a.opt("--from") orelse return error.Usage);
    const to = try hex64(a.opt("--to") orelse return error.Usage);
    const src = try sourceOf(c, a);
    const h = try lib.recover.replayManifest(src, c.gpa, id, try lib.recover.parseHash(from), try lib.recover.parseHash(to), &c.refusal);
    const s = try lib.recover.materializeManifest(src, c.gpa, id, h, a.pos[1], &c.refusal);
    return main.emit(c, r.Replay{ .cell = id, .from = from, .to = to, .files = s.files, .bytes = s.bytes });
}

/// `zc top [--once]` (CM-08): one answer, or one a second until interrupted; the screen is
/// redrawn with each cell's token and money rates, the change since the last answer.
pub fn top(c: *Ctx, a: Args) !u8 {
    if (a.np != 0) return error.Usage;
    var last: ?r.Top = null;
    var turns = [2]std.heap.ArenaAllocator{ .init(std.heap.page_allocator), .init(std.heap.page_allocator) };
    var turn: usize = 0;
    while (true) : (turn ^= 1) { // each answer in its own arena, kept one turn for the rates
        _ = turns[turn].reset(.retain_capacity);
        c.gpa = turns[turn].allocator();
        const t = try lib.client.top(c.gpa, c.sock, &c.refusal);
        if (a.has("--once")) return main.emit(c, t);
        if (c.json) _ = main.emit(c, t) else {
            main.writeAll(1, "\x1b[H\x1b[2J"); // the screen redrawn, not a result (CM-04)
            _ = main.emit(c, t);
            if (last) |p| for (t.cells) |x| for (p.cells) |y| if (x.id == y.id)
                main.writeAll(1, std.fmt.allocPrint(c.gpa, "{d} tokens/s {d} money/s {d}\n", .{ x.id, x.tokens_used -| y.tokens_used, x.money_used -| y.money_used }) catch "");
        }
        last = t;
        var ts = l.timespec{ .sec = 1, .nsec = 0 };
        _ = l.nanosleep(&ts, null);
    }
}

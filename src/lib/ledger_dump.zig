//! Printing, filtering and exporting a cell's ledger stream (04-ledger, R-LED-07). `zc ledger`
//! reads the stream (LV-03, `recover.forEachEntry`) and writes one line per entry to standard
//! output: a human line, or a JSON object with `--json` (JSON lines). Entries can be filtered by
//! kind and `seq` range. Bytes that came from a cell (an entry's `detail`) are hex-encoded on
//! output, never written raw (SC-04). The formatting lives here, not in `zc`, because `zc` reaches
//! `abi` only through this library (OV-07).

const std = @import("std");
const abi = @import("abi");
const source = @import("source.zig");
const results = @import("results.zig");
const Refusal = @import("client.zig").Refusal;
const l = std.os.linux;

/// Which entries to print (R-LED-07 filters): an optional kind name (e.g. `cell.start`) and an
/// inclusive `seq` range. The defaults print the whole stream.
pub const Filter = struct {
    kind_name: ?[]const u8 = null,
    seq_min: u64 = 0,
    seq_max: u64 = std.math.maxInt(u64),
};

const Ctx = struct { gpa: std.mem.Allocator, json: bool, filter: Filter, count: u64 = 0 };

/// Prints cell `id`'s stream from `src` (10-interfaces CM-12) to standard output, filtered, as
/// human lines or JSON lines (sec. 6). Returns how many entries were printed.
pub fn dump(src: source.Source, gpa: std.mem.Allocator, id: u64, json: bool, filter: Filter, refusal: *Refusal) anyerror!u64 {
    var ctx = Ctx{ .gpa = gpa, .json = json, .filter = filter };
    try source.entries(src, gpa, id, refusal, &ctx, onEntry);
    return ctx.count;
}

fn onEntry(ctx: *Ctx, e: abi.LedgerEntry) anyerror!void {
    if (e.seq < ctx.filter.seq_min or e.seq > ctx.filter.seq_max) return;
    // The spec names kinds with a dot (`snap.create`); the enum tag has an underscore. Emit and
    // filter on the dotted form (every kind name is a single `prefix_suffix`).
    var kb: [40]u8 = undefined;
    const kind = dotName(std.enums.tagName(abi.LedgerKind, e.kind) orelse "unknown", &kb);
    if (ctx.filter.kind_name) |want| if (!std.mem.eql(u8, want, kind)) return;
    const outcome = std.enums.tagName(abi.LedgerOutcome, e.outcome) orelse "unknown";
    ctx.count += 1;
    if (ctx.json) return writeAll(try results.render(ctx.gpa, try jsonLine(ctx.gpa, e, kind, outcome), true));
    var content: [2 * abi.entry_hash_len]u8 = undefined;
    hex(&e.content, &content);
    var nb: [suffix_max]u8 = undefined; // an `exec` path, escaped
    var buf: [suffix_max + 512]u8 = undefined;
    writeAll(std.fmt.bufPrint(&buf, "seq={d} kind={s} outcome={s} handle={d} content={s}{s}\n", .{ e.seq, kind, outcome, e.handle, content[0..16], netSuffix(e, &nb) }) catch return);
}

/// The entry as its JSON line (10-interfaces sec. 6): the stored fields, hashes and the detail
/// (bytes from a cell, SC-04) in lower-case hex, and the entry's own hash (LE-01).
fn jsonLine(gpa: std.mem.Allocator, e: abi.LedgerEntry, kind: []const u8, outcome: []const u8) !results.LedgerLine {
    const enc = try gpa.alloc(u8, abi.encodedEntryLen(e));
    const own = abi.hashEntry(abi.encodeEntry(enc, e) catch return error.Protocol);
    const secs = std.time.epoch.EpochSeconds{ .secs = e.time / std.time.ns_per_s };
    const yd = secs.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = secs.getDaySeconds();
    const utc = try std.fmt.allocPrint(gpa, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>9}Z", .{ yd.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(), e.time % std.time.ns_per_s });
    const x = struct {
        fn h(a: std.mem.Allocator, b: []const u8) ![]const u8 {
            return std.fmt.allocPrint(a, "{x}", .{b});
        }
    }.h;
    return .{ .v = e.version, .seq = e.seq, .time = e.time, .cell = e.cell, .parent = e.parent, .handle = e.handle, .time_utc = utc, .kind = kind, .host = try x(gpa, &e.host), .profile = try x(gpa, &e.profile), .content = try x(gpa, &e.content), .prev = try x(gpa, &e.prev), .hash = try x(gpa, &own), .outcome = outcome, .detail = try x(gpa, e.detail) };
}

/// A human-readable suffix for a relay entry's detail (06-network NY-04/ND-01): the destination,
/// port, protocol and name for `net.connect`/`net.deny`, or the byte counts for `net.close`. The
/// JSON export keeps the raw hex detail (SC-04); this is the convenience view on the human line.
/// The address and counts are daemon-derived; a name is a validated LDH string (safe to print).
fn netSuffix(e: abi.LedgerEntry, out: []u8) []const u8 {
    return switch (e.kind) {
        .net_connect, .net_deny => blk: {
            const ep = abi.net_wire.decodeEndpoint(e.detail) orelse break :blk "";
            var ab: [48]u8 = undefined;
            const name_tag = if (ep.name.len > 0) " name=" else "";
            break :blk std.fmt.bufPrint(out, " dst={s} port={d} proto={s}{s}{s}", .{ fmtAddr(ep.addr, &ab), ep.port, protoName(ep.proto), name_tag, ep.name }) catch "";
        },
        .net_close => blk: {
            const b = abi.net_wire.decodeClose(e.detail) orelse break :blk "";
            break :blk std.fmt.bufPrint(out, " in={d} out={d}", .{ b.in, b.out }) catch "";
        },
        .net_resolve => blk: {
            const rv = abi.net_wire.decodeResolve(e.detail) orelse break :blk "";
            break :blk std.fmt.bufPrint(out, " name={s} qtype={d}", .{ rv.name, rv.qtype }) catch "";
        },
        .model_call => blk: {
            // The role, model id and backend are host-configured (not cell bytes); the cause is a
            // gateway-set string. The prompt/response hashes stay in the hex detail (ML-01).
            const c = abi.model_wire.decode(e.detail) catch break :blk "";
            const reason_tag = if (c.reason.len > 0) " cause=" else "";
            const short: []const u8 = switch (c.short) {
                1 => " short=tokens",
                2 => " short=money",
                else => "",
            };
            const kept: []const u8 = if (c.content) " content=blobs" else ""; // named by the two hashes (ML-02)
            break :blk std.fmt.bufPrint(out, " role={s} model={s} backend={s} in={d} out={d} cache={d} cost={d} outcome={s}{s}{s}{s}{s}", .{ c.role, c.model_id, c.backend, c.input, c.output, c.cache, c.cost, @tagName(c.outcome), reason_tag, c.reason, short, kept }) catch "";
        },
        .sys_deny => denySuffix(e.detail, out),
        .exec => execSuffix(e.detail, out),
        else => "",
    };
}

/// The `sys.deny` suffix (02-cells SF-02): the call's name and class from the daemon's table
/// (validated `[a-z0-9_]` on decode, safe to print), the architecture, the pid in the cell; or the
/// summary's count, or the listener's end. The argument hash stays in `content`.
fn denySuffix(detail: []const u8, out: []u8) []const u8 {
    const sd = abi.sys_deny;
    const d = sd.decode(detail) orelse return "";
    return switch (d.form) {
        .call => std.fmt.bufPrint(out, " call={s} class={s} arch={s} pid={d}", .{ if (d.name.len > 0) d.name else "?", @tagName(d.class), if (d.arch == sd.arch_x86_64) "x86_64" else "other", d.pid }) catch "",
        .summary => std.fmt.bufPrint(out, " summary={d}", .{d.count}) catch "",
        .listener_end => " listener=ended",
    };
}

const suffix_max = 4 * abi.exec_entry.path_max + 256;

/// The `exec` suffix (04-ledger LX-10): the way in, the path with every byte outside the printable
/// range escaped, as it came from a cell (SC-04), the pids, and the start of the argument hash.
fn execSuffix(detail: []const u8, out: []u8) []const u8 {
    const e = abi.exec_entry.decode(detail) orelse return "";
    var pb: [4 * abi.exec_entry.path_max]u8 = undefined;
    const path = escaped(e.path, &pb) orelse return "";
    var lb: [4 * abi.exec_entry.path_max]u8 = undefined;
    const loaded = if (e.loaded.len == 0) "" else escaped(e.loaded, &lb) orelse return "";
    const unread = if (e.unread) " unread" else "";
    const flags = .{ unread, if (e.cut) " cut" else "", if (e.hash) " hash" else "" };
    const ungranted = if (e.ungranted) " ungranted" else "";
    const tail = .{ if (e.loaded.len > 0) " loaded=" else "", loaded, ungranted };
    const fmt = " via={s} path={s} pid={d} ppid={d} argc={d} args={x}{s}{s}{s}{s}{s}{s}";
    const head = .{ @tagName(e.via), path, e.pid, e.ppid, e.argc, e.args[0..8] };
    return std.fmt.bufPrint(out, fmt, head ++ flags ++ tail) catch "";
}

/// `bytes` from a cell with every byte outside the printable range escaped (SC-04).
fn escaped(bytes: []const u8, out: []u8) ?[]const u8 {
    var n: usize = 0;
    for (bytes) |c| {
        const safe = c > 0x20 and c < 0x7f and c != '\\';
        const rest = out[n..];
        const part = if (safe) std.fmt.bufPrint(rest, "{c}", .{c}) else std.fmt.bufPrint(rest, "\\x{x:0>2}", .{c});
        n += (part catch return null).len;
    }
    return out[0..n];
}

/// Formats a 4-byte address as dotted decimal, a 16-byte one as colon-separated hex groups.
fn fmtAddr(addr: []const u8, out: []u8) []const u8 {
    if (addr.len == 4) return std.fmt.bufPrint(out, "{d}.{d}.{d}.{d}", .{ addr[0], addr[1], addr[2], addr[3] }) catch "?";
    if (addr.len == 16) {
        var off: usize = 0;
        for (0..8) |i| {
            const g = (@as(u16, addr[2 * i]) << 8) | addr[2 * i + 1];
            const part = std.fmt.bufPrint(out[off..], "{s}{x}", .{ if (i == 0) "" else ":", g }) catch return out[0..off];
            off += part.len;
        }
        return out[0..off];
    }
    return "?";
}

fn protoName(code: u8) []const u8 {
    return switch (code) {
        abi.net_wire.Proto.tcp => "tcp",
        abi.net_wire.Proto.tls => "tls",
        abi.net_wire.Proto.http_tls => "http-tls",
        else => "?",
    };
}

/// Copies a kind tag into `out` replacing the single `_` with `.`, giving the spec's dotted name
/// (e.g. `snap_create` -> `snap.create`). Returns the slice; an over-long name is truncated.
fn dotName(tag: []const u8, out: []u8) []const u8 {
    const n = @min(tag.len, out.len);
    for (tag[0..n], 0..) |c, i| out[i] = if (c == '_') '.' else c;
    return out[0..n];
}

/// Hex-encodes `h` into `out` (lower case); `out` must be at least `2*h.len` bytes.
fn hex(h: []const u8, out: []u8) void {
    const digits = "0123456789abcdef";
    for (h, 0..) |b, i| {
        out[2 * i] = digits[b >> 4];
        out[2 * i + 1] = digits[b & 0xf];
    }
}

fn writeAll(bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = l.write(1, bytes[off..].ptr, bytes.len - off);
        if (l.errno(n) != .SUCCESS or n == 0) return;
        off += n;
    }
}

// --- Tests ------------------------------------------------------------------------------

test "the model.call suffix shows role, model, backend, tokens, cost and cause" {
    var fbuf: [512]u8 = undefined;
    var ph: [abi.model_wire.hash_len]u8 = undefined;
    @memset(&ph, 0);
    const ok = abi.model_wire.Call{ .outcome = .allowed, .role = "coder", .model_id = "qwen", .backend = "local-cpu", .prompt_hash = ph, .resp_hash = ph, .input = 11, .output = 22, .cache = 0, .cost = 7 };
    const frame = try abi.model_wire.encode(&fbuf, ok);
    const e = abi.LedgerEntry{ .kind = .model_call, .seq = 1, .time = 0, .cell = 1, .detail = frame };
    var out: [512]u8 = undefined;
    const s = netSuffix(e, &out);
    try std.testing.expect(std.mem.indexOf(u8, s, "role=coder") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "model=qwen") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "backend=local-cpu") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "in=11 out=22") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "cost=7") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "outcome=allowed") != null);

    const ref = abi.model_wire.Call{ .outcome = .refused, .role = "", .model_id = "", .backend = "", .prompt_hash = ph, .resp_hash = ph, .reason = "unknown model name" };
    const rframe = try abi.model_wire.encode(&fbuf, ref);
    const re = abi.LedgerEntry{ .kind = .model_call, .seq = 2, .time = 0, .cell = 1, .detail = rframe };
    const rs = netSuffix(re, &out);
    try std.testing.expect(std.mem.indexOf(u8, rs, "cause=unknown model name") != null);

    // A refused reservation names the short dimension; recorded content says the bodies are blobs,
    // and an entry without content says nothing of it. (`s` and `rs` share `out`: check first.)
    try std.testing.expect(std.mem.indexOf(u8, rs, "content=") == null);
    var out2: [512]u8 = undefined;
    const short = abi.model_wire.Call{ .outcome = .refused, .role = "coder", .model_id = "qwen", .backend = "b", .prompt_hash = ph, .resp_hash = ph, .reason = "budget tokens", .short = 1 };
    const sframe = try abi.model_wire.encode(&fbuf, short);
    const ss = netSuffix(.{ .kind = .model_call, .seq = 3, .time = 0, .cell = 1, .detail = sframe }, &out2);
    try std.testing.expect(std.mem.indexOf(u8, ss, "short=tokens") != null);
    const kept = abi.model_wire.Call{ .outcome = .allowed, .role = "coder", .model_id = "qwen", .backend = "b", .prompt_hash = ph, .resp_hash = ph, .content = true };
    const kframe = try abi.model_wire.encode(&fbuf, kept);
    const ks = netSuffix(.{ .kind = .model_call, .seq = 4, .time = 0, .cell = 1, .detail = kframe }, &out);
    try std.testing.expect(std.mem.indexOf(u8, ks, "content=blobs") != null);
}

test "the exec suffix escapes the cell's bytes and names the way in (LX-10, SC-04)" {
    const xe = abi.exec_entry;
    var db: [xe.detail_max]u8 = undefined;
    const d = xe.encode(&db, .{ .via = .memfd, .unread = true, .pid = 7, .ppid = 1, .argc = 2, .args = @splat(0xab), .path = "/memfd:a\n (x)\\" });
    var out: [512]u8 = undefined;
    try std.testing.expectEqualStrings(" via=memfd path=/memfd:a\\x0a\\x20(x)\\x5c pid=7 ppid=1 argc=2 args=abababababababab unread", execSuffix(d, &out));
    try std.testing.expectEqualStrings("", execSuffix("short", &out));
    const h = xe.encode(&db, .{ .hash = true, .path = "/a" });
    try std.testing.expect(std.mem.endsWith(u8, execSuffix(h, &out), " hash")); // EX-06
    const via_ld = xe.Exec{ .via = .loader, .path = "/ld", .loaded = "/p", .ungranted = true };
    const ld = xe.encode(&db, via_ld);
    const named = execSuffix(ld, &out);
    try std.testing.expect(std.mem.endsWith(u8, named, " loaded=/p ungranted")); // EX-08
}

test "the sys.deny suffix names the call, its class, the architecture and the pid (SF-02)" {
    const sd = abi.sys_deny;
    var db: [sd.detail_max]u8 = undefined;
    var nb: [512]u8 = undefined;
    const e = abi.LedgerEntry{ .kind = .sys_deny, .seq = 3, .time = 0, .cell = 9, .outcome = .refused, .detail = sd.encode(&db, sd.call(@intCast(@backingInt(std.os.linux.syscalls.X64.ptrace)), sd.arch_x86_64, 7)) };
    try std.testing.expectEqualStrings(" call=ptrace class=process_access arch=x86_64 pid=7", netSuffix(e, &nb));
    const s = abi.LedgerEntry{ .kind = .sys_deny, .seq = 4, .time = 0, .cell = 9, .outcome = .refused, .detail = sd.encode(&db, .{ .form = .summary, .count = 12 }) };
    try std.testing.expectEqualStrings(" summary=12", netSuffix(s, &nb));
    const x = abi.LedgerEntry{ .kind = .sys_deny, .seq = 5, .time = 0, .cell = 9, .outcome = .refused, .detail = sd.encode(&db, .{ .form = .listener_end }) };
    try std.testing.expectEqualStrings(" listener=ended", netSuffix(x, &nb));
}

//! The gateway's per-connection request handling (08-models sec. 2, 3, 4, 7): the cell speaks
//! cleartext HTTP/1.1 to the gateway on its loopback socket. The gateway checks the route and the
//! method (MR-01), the body's top-level fields against the format's allow-list (MR-02), maps the
//! request's model name to a role the cell's `model` capability grants and to the configured back
//! end (MM-02/MM-03), checks the pin (MM-04) and the prices (MB-04), and reserves the call's tokens
//! and money from the remainder shared by the gateway's processes (MB-01, GW-03). Only then does it
//! forward the request, relaying the response through a `Hold` that keeps its last bytes back; it
//! settles the reservation to the reported usage (MB-02), reports the `model.call` to the daemon,
//! and passes the held bytes only when the daemon has accepted the entry (GW-04). Every refusal is
//! reported with its reason before its status is sent (ML-03). The cell never holds a key (GW-02).

const std = @import("std");
const l = std.os.linux;
const abi = @import("abi");
const http = abi.http_head;
const mc = abi.models_conf;
const mr = abi.model_req;
const mw = abi.model_wire;
const mb = abi.model_budget;
const mf = abi.model_fields;
const remote = @import("remote.zig");
const local = @import("local.zig");
const report = @import("report.zig");
const holdm = @import("hold.zig");
const Hold = holdm.Hold;
const Sha256 = std.crypto.hash.sha2.Sha256;

const head_max = 16 * 1024; // the request head bound (MR-05 bounds the body separately)

/// A role the cell's `model` capability grants, with the optional model-file hash the profile pins
/// for it (08-models MM-04); `pin` is empty when the profile pins none.
pub const Allowed = struct { role: []const u8, pin: []const u8 };

/// What a connection is served with: the grants, the host configuration, the keys directory, the
/// report socket (GW-04), the shared remainder (GW-03) and whether content is recorded (ML-02).
pub const Ctx = struct {
    allowed: []const Allowed,
    cfg: mc.Config,
    keys_dir: []const u8,
    report_fd: l.fd_t,
    remainder: *mb.Remainder,
    content: bool = false,
};

/// The facts of one call as they become known, for its report.
const Call = struct {
    role: []const u8 = "",
    model_id: []const u8 = "",
    backend: []const u8 = "",
    body: []const u8 = "",
    started: i64 = 0,
};

/// Serves one cell connection (ML-03: every outcome is reported, then the connection closes).
pub fn handle(gpa: std.mem.Allocator, conn: l.fd_t, ctx: *const Ctx) void {
    var call = Call{ .started = nowMs() };
    var hb: [head_max]u8 = undefined;
    const hn = readHead(conn, &hb) orelse return refuse(ctx, conn, &call, "400 Bad Request", "malformed request", .none);
    const req = http.parse(hb[0..hn]) orelse return refuse(ctx, conn, &call, "400 Bad Request", "malformed request", .none);
    const format = mf.formatOf(req.target);
    if (!std.mem.eql(u8, req.method, "POST") or format == null)
        return refuse(ctx, conn, &call, "404 Not Found", "unknown route", .none); // MR-01
    const head = hb[0..req.head_len];
    const body = readBody(gpa, conn, head, hb[req.head_len..hn]) orelse return refuse(ctx, conn, &call, "400 Bad Request", "bad body", .none);
    defer gpa.free(body);
    call.body = body;
    var rbuf: [160]u8 = undefined;
    switch (mf.check(gpa, format.?, body)) { // MR-02
        .ok => {},
        .malformed => return refuse(ctx, conn, &call, "400 Bad Request", "malformed body", .none),
        .unknown => |f| return refuse(ctx, conn, &call, "400 Bad Request", fmtReason(&rbuf, "unknown field {s}", f), .none),
        .unbounded => |f| return refuse(ctx, conn, &call, "400 Bad Request", fmtReason(&rbuf, "unbounded content {s}", f), .none),
    }
    const parsed = mr.parseRequest(gpa, body) orelse return refuse(ctx, conn, &call, "400 Bad Request", "no model", .none);
    if (parsed.n != 1) return refuse(ctx, conn, &call, "400 Bad Request", "n must be 1", .none);
    const role = mc.roleForName(ctx.cfg, parsed.model) orelse
        return refuse(ctx, conn, &call, "404 Not Found", "unknown model name", .none); // MM-03
    call.role = role.role;
    call.model_id = role.model_id;
    call.backend = role.backend;
    const granted = findAllowed(ctx.allowed, role.role) orelse
        return refuse(ctx, conn, &call, "403 Forbidden", "role not granted by a capability", .none);
    const backend = mc.backendFor(ctx.cfg, role.backend) orelse return refuse(ctx, conn, &call, "502 Bad Gateway", "backend missing", .none);
    if (pinRefusal(granted, backend)) |why| return refuse(ctx, conn, &call, "403 Forbidden", why, .none);
    if (backend == .provider and remote.carriesKey(head, backend.provider))
        return refuse(ctx, conn, &call, "403 Forbidden", "key in request", .none); // GW-02
    if (mb.missingPrice(role.price)) |class| return refuse(ctx, conn, &call, "403 Forbidden", fmtReason(&rbuf, "no price for {s}", class), .none); // MB-04

    // MB-01: count_tokens generates nothing and reserves zero; every other call needs its bound.
    const counting = format.? == .count_tokens;
    if (!counting and parsed.max_tokens == 0) return refuse(ctx, conn, &call, "400 Bad Request", "no max_tokens", .none);
    const r = if (counting) mb.Reservation{} else mb.reserve(role.price, body.len, parsed.max_tokens);
    // MB-01 before the back end; MP-09 a local server is waited ready before the take, so one that
    // never readies holds none of the remainder.
    if (budgetRefusal(ctx, conn, &call, if (counting) ctx.remainder.empty() else ctx.remainder.covers(r))) return;
    if (backend == .local) {
        const server = backend.local;
        if (local.awaitReady(server.endpoint, server.peer_uid)) |why|
            return refuse(ctx, conn, &call, "502 Bad Gateway", why, .none);
    }
    if (budgetRefusal(ctx, conn, &call, if (counting) ctx.remainder.empty() else ctx.remainder.take(r))) return;
    var hold = Hold.init(gpa, conn, if (parsed.stream) holdm.stream_window else holdm.body_max); // GW-04
    defer hold.deinit();
    const sent = switch (backend) {
        .local => |s| local.proxy(&hold, req, head, body, s),
        .provider => |p| blk: {
            const rr = remote.proxy(gpa, &hold, req, head, body, p, ctx.keys_dir);
            break :blk local.Result{ .ok = rr.ok, .reason = rr.reason };
        },
    };
    settleAndReport(gpa, ctx, conn, &call, &hold, role.price, r, sent, counting, parsed.stream);
}

/// Settles the reservation and reports the call, then completes the response if accepted. A call
/// the back end failed, or answered with an error status, is `failed` and settles at the reported
/// usage or zero (MB-05); a served call settles at its usage or the full reservation (MB-02).
fn settleAndReport(gpa: std.mem.Allocator, ctx: *const Ctx, conn: l.fd_t, call: *const Call, hold: *Hold, price: mc.Price, r: mb.Reservation, sent: local.Result, counting: bool, stream: bool) void {
    const rbody = hold.body();
    // A response cut at the bound is not trusted for its usage: it settles at the reservation.
    const cut = hold.cut();
    const usage = if (!sent.ok or cut) null else if (stream) mr.parseStreamUsage(gpa, rbody) else mr.parseUsage(gpa, rbody);
    const served = sent.ok and !cut and hold.status() >= 200 and hold.status() < 300;
    const s: mb.Settled = if (counting)
        .{ .usage = .{}, .cost = 0, .reported = true }
    else if (served or cut)
        mb.settle(price, r, usage)
    else
        .{ .usage = usage orelse .{}, .cost = if (usage) |u| mb.cost(price, u) else 0, .reported = usage != null };
    ctx.remainder.give(r, s);
    var rh: [32]u8 = undefined;
    Sha256.hash(rbody, &rh, .{});
    const reason = if (!sent.ok) sent.reason else if (cut) "response over the bound" else if (!served) "backend error status" else if (!s.reported) "no usage reported" else "";
    const outcome: mw.Outcome = if (served) .allowed else .failed;
    const content: ?report.Content = if (ctx.content) .{ .request = call.body, .response = rbody } else null;
    const accepted = sendReport(ctx, call, outcome, &rh, s, reason, .none, content);
    if (!sent.ok and accepted) httpStatus(conn, "502 Bad Gateway");
    hold.finish(accepted);
}

/// Refuses for the short dimension, if any; true when it did (MB-01).
fn budgetRefusal(ctx: *const Ctx, conn: l.fd_t, call: *const Call, short: mb.Short) bool {
    switch (short) {
        .none => return false,
        .tokens => refuse(ctx, conn, call, "429 Too Many Requests", "budget tokens", .tokens),
        .money => refuse(ctx, conn, call, "429 Too Many Requests", "budget money", .money),
    }
    return true;
}

/// Reports a call refused before it left the gateway (ML-03): the names known so far, the prompt
/// hash, zero usage; the status goes to the cell only once the entry is accepted (GW-04).
fn refuse(ctx: *const Ctx, conn: l.fd_t, call: *const Call, status: []const u8, reason: []const u8, short: mb.Short) void {
    const z = std.mem.zeroes([32]u8);
    if (sendReport(ctx, call, .refused, &z, .{ .usage = .{}, .cost = 0, .reported = true }, reason, short, null))
        httpStatus(conn, status);
}

fn sendReport(ctx: *const Ctx, call: *const Call, outcome: mw.Outcome, resp_hash: *const [32]u8, s: mb.Settled, reason: []const u8, short: mb.Short, content: ?report.Content) bool {
    var ph: [32]u8 = undefined;
    Sha256.hash(call.body, &ph, .{});
    var fbuf: [1024]u8 = undefined;
    const frame = mw.encode(&fbuf, .{
        .outcome = outcome,
        .role = call.role,
        .model_id = call.model_id,
        .backend = call.backend,
        .prompt_hash = ph,
        .resp_hash = resp_hash.*,
        .input = s.usage.input,
        .output = s.usage.output,
        .cache = s.usage.cache,
        .cost = s.cost,
        .duration_ms = @intCast(@max(0, nowMs() - call.started)),
        .reason = reason,
        .short = @backingInt(short),
        .content = content != null,
    }) catch return false;
    return report.send(ctx.report_fd, frame, content);
}

/// The refusal a model pin forces (MM-04), or null. A pin names a local model file: a role mapped
/// to a local server with another hash, or to a remote provider (which has no such file), is
/// refused rather than silently sending the cell's prompts to another model.
fn pinRefusal(granted: Allowed, backend: mc.Backend) ?[]const u8 {
    if (granted.pin.len == 0) return null;
    return switch (backend) {
        .local => |s| if (s.model_sha256.len == 64 and std.ascii.eqlIgnoreCase(granted.pin, s.model_sha256)) null else "local model pin mismatch",
        .provider => "model pin set but role maps to a remote backend",
    };
}

/// The granted role matching `name`, or null (the cell holds no model capability for it, MM-03).
fn findAllowed(allowed: []const Allowed, name: []const u8) ?Allowed {
    for (allowed) |a| if (std.mem.eql(u8, a.role, name)) return a;
    return null;
}

/// A reason with a name in it; the name is cell-supplied bytes, kept as given (the dump escapes on
/// output, SC-04) and cut to the buffer.
fn fmtReason(buf: []u8, comptime f: []const u8, arg: []const u8) []const u8 {
    const max_arg = buf.len - f.len;
    return std.fmt.bufPrint(buf, f, .{arg[0..@min(arg.len, max_arg)]}) catch "unknown field";
}

/// Reads the request head from the cell until the terminating CRLFCRLF is parseable or the bound is
/// hit (MR-05). Returns the bytes read (head plus any buffered body).
fn readHead(conn: l.fd_t, hb: []u8) ?usize {
    var n: usize = 0;
    while (n < hb.len) {
        const r = l.read(conn, hb[n..].ptr, hb.len - n);
        if (l.errno(r) != .SUCCESS or r == 0) return null;
        n += @intCast(r);
        if (http.parse(hb[0..n]) != null) return n;
    }
    return null;
}

/// Reads the Content-Length body: the bytes already buffered after the head, then the rest from the
/// cell, up to `body_max` (MR-05). Null on a missing/oversize length, any Transfer-Encoding (MR-06),
/// or a short read.
fn readBody(gpa: std.mem.Allocator, conn: l.fd_t, head: []const u8, buffered: []const u8) ?[]u8 {
    if (http.hasHeader(head, "transfer-encoding")) return null;
    const v = http.headerValue(head, "content-length") orelse return null;
    const len = std.fmt.parseInt(usize, v, 10) catch return null;
    if (len > holdm.body_max) return null;
    const out = gpa.alloc(u8, len) catch return null;
    const pre = @min(buffered.len, len);
    @memcpy(out[0..pre], buffered[0..pre]);
    var got: usize = pre;
    while (got < len) {
        const r = l.read(conn, out[got..].ptr, len - got);
        if (l.errno(r) != .SUCCESS or r == 0) {
            gpa.free(out);
            return null;
        }
        got += @intCast(r);
    }
    return out;
}

fn httpStatus(conn: l.fd_t, status: []const u8) void {
    var b: [128]u8 = undefined;
    const s = std.fmt.bufPrint(&b, "HTTP/1.1 {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{status}) catch return;
    _ = holdm.writeAll(conn, s);
}

fn nowMs() i64 {
    var ts: l.timespec = undefined;
    _ = l.clock_gettime(l.CLOCK.MONOTONIC, &ts);
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

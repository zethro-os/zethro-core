//! The gateway's `model.call` report to the daemon (08-models ML-01): the gateway holds no ledger,
//! so it sends each call's facts over a pipe and the daemon appends the entry (NC-04 analogue). The
//! frame carries the outcome, the role, the configured model id, the backend, the SHA-256 of the
//! request body and of the response body (never the bodies themselves unless `record_model_content`,
//! ML-02), the input/output/cache token counts, the cost, the duration, and a refusal reason (empty
//! unless refused). Little-endian, length-prefixed strings, like the rest of the wire. A frame is
//! well under `PIPE_BUF`, so one write is atomic.

const std = @import("std");

pub const Error = error{ TooLong, Malformed };
pub const hash_len = 32;

/// The outcome of a call (08-models ML-01/ML-03): served, refused before it left the gateway, or
/// attempted and the backend failed.
pub const Outcome = enum(u8) { allowed = 0, refused = 1, failed = 2 };

pub const Call = struct {
    outcome: Outcome,
    role: []const u8,
    model_id: []const u8,
    backend: []const u8,
    prompt_hash: [hash_len]u8,
    resp_hash: [hash_len]u8,
    input: u64 = 0,
    output: u64 = 0,
    cache: u64 = 0,
    cost: u64 = 0,
    duration_ms: u64 = 0,
    reason: []const u8 = "",
    /// The budget dimension a refused reservation found short (MB-01, BU-04): the daemon stops the
    /// cell naming it. 0 none, 1 tokens, 2 money (`model_budget.Short`).
    short: u8 = 0,
    /// Whether the request and response bodies are stored as blobs named by the two hashes (ML-02).
    content: bool = false,
};

/// Encodes a `model.call` report into `buf`.
pub fn encode(buf: []u8, c: Call) Error![]u8 {
    var w = Writer{ .buf = buf, .off = 0 };
    try w.u8v(@backingInt(c.outcome));
    try w.str(c.role);
    try w.str(c.model_id);
    try w.str(c.backend);
    try w.bytes(&c.prompt_hash);
    try w.bytes(&c.resp_hash);
    try w.u64v(c.input);
    try w.u64v(c.output);
    try w.u64v(c.cache);
    try w.u64v(c.cost);
    try w.u64v(c.duration_ms);
    try w.str(c.reason);
    try w.u8v(c.short);
    try w.u8v(@intFromBool(c.content));
    return buf[0..w.off];
}

/// Decodes a report. Strings and hashes borrow `b`; fails closed on truncation.
pub fn decode(b: []const u8) Error!Call {
    var r = Reader{ .b = b, .i = 0 };
    const outcome = std.enums.fromInt(Outcome, try r.u8v()) orelse return error.Malformed;
    const role = try r.str();
    const model_id = try r.str();
    const backend = try r.str();
    var c = Call{ .outcome = outcome, .role = role, .model_id = model_id, .backend = backend, .prompt_hash = undefined, .resp_hash = undefined };
    @memcpy(&c.prompt_hash, try r.bytes(hash_len));
    @memcpy(&c.resp_hash, try r.bytes(hash_len));
    c.input = try r.u64v();
    c.output = try r.u64v();
    c.cache = try r.u64v();
    c.cost = try r.u64v();
    c.duration_ms = try r.u64v();
    c.reason = try r.str();
    // The tail (C07.2): absent in an entry written before it existed, which decodes as zero.
    if (r.i == r.b.len) return c;
    c.short = try r.u8v();
    if (c.short > 2) return error.Malformed;
    c.content = switch (try r.u8v()) {
        0 => false,
        1 => true,
        else => return error.Malformed,
    };
    if (r.i != r.b.len) return error.Malformed;
    return c;
}

const Writer = struct {
    buf: []u8,
    off: usize,
    fn u8v(w: *Writer, v: u8) Error!void {
        if (w.off + 1 > w.buf.len) return error.TooLong;
        w.buf[w.off] = v;
        w.off += 1;
    }
    fn u64v(w: *Writer, v: u64) Error!void {
        if (w.off + 8 > w.buf.len) return error.TooLong;
        std.mem.writeInt(u64, w.buf[w.off..][0..8], v, .little);
        w.off += 8;
    }
    fn bytes(w: *Writer, s: []const u8) Error!void {
        if (w.off + s.len > w.buf.len) return error.TooLong;
        @memcpy(w.buf[w.off .. w.off + s.len], s);
        w.off += s.len;
    }
    fn str(w: *Writer, s: []const u8) Error!void {
        if (s.len > std.math.maxInt(u16) or w.off + 2 > w.buf.len) return error.TooLong;
        std.mem.writeInt(u16, w.buf[w.off..][0..2], @intCast(s.len), .little);
        w.off += 2;
        try w.bytes(s);
    }
};

const Reader = struct {
    b: []const u8,
    i: usize,
    fn u8v(r: *Reader) Error!u8 {
        if (r.i + 1 > r.b.len) return error.Malformed;
        defer r.i += 1;
        return r.b[r.i];
    }
    fn u64v(r: *Reader) Error!u64 {
        if (r.i + 8 > r.b.len) return error.Malformed;
        defer r.i += 8;
        return std.mem.readInt(u64, r.b[r.i..][0..8], .little);
    }
    fn bytes(r: *Reader, n: usize) Error![]const u8 {
        if (r.i + n > r.b.len) return error.Malformed;
        defer r.i += n;
        return r.b[r.i .. r.i + n];
    }
    fn str(r: *Reader) Error![]const u8 {
        const n = blk: {
            if (r.i + 2 > r.b.len) return error.Malformed;
            defer r.i += 2;
            break :blk std.mem.readInt(u16, r.b[r.i..][0..2], .little);
        };
        return r.bytes(n);
    }
};

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "the budget and content tail round-trips, and a frame without it decodes as zero" {
    var buf: [512]u8 = undefined;
    const z = std.mem.zeroes([hash_len]u8);
    const c = Call{ .outcome = .refused, .role = "r", .model_id = "m", .backend = "b", .prompt_hash = z, .resp_hash = z, .reason = "budget", .short = 2, .content = true };
    const enc = try encode(&buf, c);
    const got = try decode(enc);
    try t.expectEqual(@as(u8, 2), got.short);
    try t.expect(got.content);
    // An entry written before the tail existed (C07.1) ends at the reason: it still decodes.
    const old = try decode(enc[0 .. enc.len - 2]);
    try t.expectEqual(@as(u8, 0), old.short);
    try t.expect(!old.content);
    // A content byte other than 0 or 1 is malformed.
    var bad: [512]u8 = undefined;
    @memcpy(bad[0..enc.len], enc);
    bad[enc.len - 1] = 7;
    try t.expectError(error.Malformed, decode(bad[0..enc.len]));
}

test "a model.call report round-trips" {
    var buf: [512]u8 = undefined;
    var ph: [hash_len]u8 = undefined;
    var rh: [hash_len]u8 = undefined;
    @memset(&ph, 0xab);
    @memset(&rh, 0xcd);
    const c = Call{ .outcome = .allowed, .role = "coder", .model_id = "qwen", .backend = "local-cpu", .prompt_hash = ph, .resp_hash = rh, .input = 10, .output = 20, .cache = 3, .cost = 42, .duration_ms = 125 };
    const got = try decode(try encode(&buf, c));
    try t.expectEqual(Outcome.allowed, got.outcome);
    try t.expectEqualStrings("coder", got.role);
    try t.expectEqualStrings("qwen", got.model_id);
    try t.expectEqualStrings("local-cpu", got.backend);
    try t.expectEqual(@as(u64, 10), got.input);
    try t.expectEqual(@as(u64, 20), got.output);
    try t.expectEqual(@as(u64, 42), got.cost);
    try t.expectEqual(ph, got.prompt_hash);
    try t.expectEqual(rh, got.resp_hash);
}

test "a refused report carries a reason and a truncated frame is refused" {
    var buf: [512]u8 = undefined;
    const c = Call{ .outcome = .refused, .role = "", .model_id = "", .backend = "", .prompt_hash = std.mem.zeroes([hash_len]u8), .resp_hash = std.mem.zeroes([hash_len]u8), .reason = "unknown model" };
    const frame = try encode(&buf, c);
    try t.expectEqualStrings("unknown model", (try decode(frame)).reason);
    try t.expectError(error.Malformed, decode(frame[0 .. frame.len - 1]));
}

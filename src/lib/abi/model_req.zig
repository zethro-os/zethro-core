//! Reading the parts of a model request and response the gateway needs (08-models sec. 2, 4): from
//! a request, the `model` name (which selects the role, MM-02), `max_tokens` (part of the budget
//! reservation, MB-01) and `stream` (GW-04); from a response, the token `usage` to settle the
//! reservation (MB-02). The body is attacker-controlled (the cell sends it), so it is walked with
//! `std.json.Scanner`, a bounded tokenizer (not an untyped value), over the already-size-limited
//! body (MR-05); every value the gateway does not read is skipped with `skipValue`, which tracks
//! nesting and strings correctly. The body is forwarded to the backend unchanged (the gateway does
//! not translate, MR-04). A full per-field allow-list across the nested message/tool schemas (MR-02,
//! grown from the ledger) is a later increment; here the gateway reads only these routing fields and
//! lets the host's own backend validate the rest. Both request formats carry
//! `model`/`max_tokens`/`stream`; the two usage shapes differ in field names and both are accepted.

const std = @import("std");
const Scanner = std.json.Scanner;

pub const Request = struct {
    model: []const u8, // borrows the body
    /// The output bound (MB-01): `max_tokens`, or the chat completions format's
    /// `max_completion_tokens`, the larger if both are given; 0 when absent.
    max_tokens: u64,
    stream: bool,
    /// The chat completions format's choice count; 1 when absent (MR-02 refuses any other).
    n: u64 = 1,
};

pub const Usage = struct {
    input: u64 = 0,
    output: u64 = 0,
    cache: u64 = 0,
};

/// The routing fields from a request body, or null if it is not a JSON object, has no string
/// `model`, or uses an escaped key/value where the gateway reads one (fail closed). `max_tokens`
/// defaults to 0 (absent) and `stream` to false. The returned `model` borrows `body`.
pub fn parseRequest(gpa: std.mem.Allocator, body: []const u8) ?Request {
    var sc = Scanner.initCompleteInput(gpa, body);
    defer sc.deinit();
    if ((sc.next() catch return null) != .object_begin) return null;
    var model: ?[]const u8 = null;
    var max_tokens: u64 = 0;
    var stream = false;
    var n: u64 = 1;
    // A repeat is ambiguous: a provider that keeps the first value would not be bound by the last.
    var seen = struct { max: bool = false, max_c: bool = false, n: bool = false, stream: bool = false }{};
    while (true) {
        const key = sc.next() catch return null;
        switch (key) {
            .object_end => break,
            .string => |k| {
                if (std.mem.eql(u8, k, "model")) {
                    if (model != null) return null; // a duplicate top-level model key is ambiguous (fail closed)
                    model = stringValue(&sc) orelse return null;
                } else if (std.mem.eql(u8, k, "max_tokens") or std.mem.eql(u8, k, "max_completion_tokens")) {
                    // Both name the output bound; the larger is the bound (MB-01).
                    const flag = if (k.len == "max_tokens".len) &seen.max else &seen.max_c;
                    if (flag.*) return null;
                    flag.* = true;
                    max_tokens = @max(max_tokens, numberValue(&sc) orelse return null);
                } else if (std.mem.eql(u8, k, "n")) {
                    if (seen.n) return null;
                    seen.n = true;
                    n = numberValue(&sc) orelse return null;
                } else if (std.mem.eql(u8, k, "stream")) {
                    if (seen.stream) return null;
                    seen.stream = true;
                    stream = boolValue(&sc) orelse return null;
                } else {
                    sc.skipValue() catch return null;
                }
            },
            else => return null,
        }
    }
    const m = model orelse return null;
    if (m.len == 0) return null;
    return .{ .model = m, .max_tokens = max_tokens, .stream = stream, .n = n };
}

/// The token usage of a streamed response (MB-02): each `data:` event's usage object, and the
/// `message` object's usage in the messages format's first event, the largest value per class; null
/// when no event carries one (the call then settles at its reservation).
pub fn parseStreamUsage(gpa: std.mem.Allocator, body: []const u8) ?Usage {
    var total = Usage{};
    var final = false; // a usage object at an event's top level: the messages format's
    // `message_delta` or the chat completions format's usage chunk, both after the first event
    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (!std.mem.startsWith(u8, line, "data:")) continue;
        const data = std.mem.trim(u8, line["data:".len..], " ");
        const ev = eventUsage(gpa, data) orelse continue;
        const u = ev.usage;
        total = .{ .input = @max(total.input, u.input), .output = @max(total.output, u.output), .cache = @max(total.cache, u.cache) };
        if (ev.top) final = true;
    }
    return if (final) total else null;
}

/// The usage of one event: its top-level `usage` (`top`), or its `message` object's `usage`.
fn eventUsage(gpa: std.mem.Allocator, data: []const u8) ?struct { usage: Usage, top: bool } {
    if (parseUsage(gpa, data)) |u| return .{ .usage = u, .top = true };
    var sc = Scanner.initCompleteInput(gpa, data);
    defer sc.deinit();
    if ((sc.next() catch return null) != .object_begin) return null;
    while (true) {
        switch (sc.next() catch return null) {
            .string => |k| {
                if (!std.mem.eql(u8, k, "message")) {
                    sc.skipValue() catch return null;
                    continue;
                }
                if ((sc.next() catch return null) != .object_begin) return null;
                return .{ .usage = memberUsage(&sc) orelse return null, .top = false };
            },
            else => return null,
        }
    }
}

/// Inside an object (just past its `{`), the `usage` member's fields, or null.
fn memberUsage(sc: *Scanner) ?Usage {
    while (true) {
        switch (sc.next() catch return null) {
            .string => |k| {
                if (std.mem.eql(u8, k, "usage")) return usageObject(sc);
                sc.skipValue() catch return null;
            },
            else => return null,
        }
    }
}

/// The token usage from a non-streamed response body, or null if absent/unparsable. Accepts both
/// the chat-completions (`prompt_tokens`/`completion_tokens`) and messages (`input_tokens`/
/// `output_tokens` plus cache) field names; cache sums the two messages cache fields.
pub fn parseUsage(gpa: std.mem.Allocator, body: []const u8) ?Usage {
    var sc = Scanner.initCompleteInput(gpa, body);
    defer sc.deinit();
    if ((sc.next() catch return null) != .object_begin) return null;
    return memberUsage(&sc); // the object's end without a usage member is null
}

/// Reads the `usage` object's fields (the scanner is positioned at its value).
fn usageObject(sc: *Scanner) ?Usage {
    if ((sc.next() catch return null) != .object_begin) return null;
    var u = Usage{};
    while (true) {
        const key = sc.next() catch return null;
        switch (key) {
            .object_end => return u,
            .string => |k| {
                // The token fields are flat integers; any other field (a nested `*_details` or
                // `cache_creation` object, a `service_tier` string, ...) is skipped, not treated as
                // a parse failure -- else a real response's usage would settle to zero (MB-02).
                if (std.mem.eql(u8, k, "prompt_tokens") or std.mem.eql(u8, k, "input_tokens")) {
                    u.input = usageValue(sc) orelse return null;
                } else if (std.mem.eql(u8, k, "completion_tokens") or std.mem.eql(u8, k, "output_tokens")) {
                    u.output = usageValue(sc) orelse return null;
                } else if (std.mem.eql(u8, k, "cache_creation_input_tokens") or std.mem.eql(u8, k, "cache_read_input_tokens")) {
                    u.cache += usageValue(sc) orelse return null;
                } else sc.skipValue() catch return null;
            },
            else => return null,
        }
    }
}

/// The next token as an unescaped string slice (borrowing the input), or null.
fn stringValue(sc: *Scanner) ?[]const u8 {
    return switch (sc.next() catch return null) {
        .string => |s| s,
        else => null,
    };
}

/// The next token as a u64, or null (a non-number, or a number the scanner reports; usage fields
/// that are not integers, e.g. null, yield null and refuse the settle, MB-02).
fn numberValue(sc: *Scanner) ?u64 {
    return switch (sc.next() catch return null) {
        .number => |n| std.fmt.parseInt(u64, n, 10) catch null,
        else => null,
    };
}

/// A usage count, range-checked below 2^32 (MB-02): a provider never reports more in one call, so
/// a larger value is a malformed response and the call settles at its reservation.
fn usageValue(sc: *Scanner) ?u64 {
    const v = numberValue(sc) orelse return null;
    return if (v < (1 << 32)) v else null;
}

fn boolValue(sc: *Scanner) ?bool {
    return switch (sc.next() catch return null) {
        .true => true,
        .false => false,
        else => null,
    };
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "parseRequest reads model, max_tokens and stream and skips the rest" {
    const chat = parseRequest(t.allocator, "{\"model\":\"qwen-coder\",\"messages\":[{\"role\":\"user\",\"content\":\"hi {x}\"}],\"max_tokens\":128}") orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings("qwen-coder", chat.model);
    try t.expectEqual(@as(u64, 128), chat.max_tokens);
    try t.expect(!chat.stream);

    const msg = parseRequest(t.allocator, "{\"stream\":true,\"model\":\"big-1\",\"max_tokens\":4096,\"system\":\"be brief\"}") orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings("big-1", msg.model);
    try t.expectEqual(@as(u64, 4096), msg.max_tokens);
    try t.expect(msg.stream);
}

test "parseRequest refuses a body with no model, not an object, or bad JSON" {
    try t.expect(parseRequest(t.allocator, "{\"max_tokens\":1}") == null);
    try t.expect(parseRequest(t.allocator, "[1,2]") == null);
    try t.expect(parseRequest(t.allocator, "not json") == null);
    try t.expect(parseRequest(t.allocator, "{\"model\":\"\"}") == null);
    // A nested object with its own "model" key must not confuse the top-level read.
    const nested = parseRequest(t.allocator, "{\"metadata\":{\"model\":\"inner\"},\"model\":\"outer\"}") orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings("outer", nested.model);
    // A duplicate top-level model key is ambiguous and refused (no first-vs-last divergence).
    try t.expect(parseRequest(t.allocator, "{\"model\":\"a\",\"model\":\"b\"}") == null);
}

test "parseUsage accepts both usage shapes and ignores a nested usage" {
    const chat = parseUsage(t.allocator, "{\"id\":\"x\",\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20,\"total_tokens\":30}}") orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 10), chat.input);
    try t.expectEqual(@as(u64, 20), chat.output);
    const msg = parseUsage(t.allocator, "{\"usage\":{\"input_tokens\":5,\"output_tokens\":7,\"cache_read_input_tokens\":3,\"cache_creation_input_tokens\":2}}") orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 5), msg.input);
    try t.expectEqual(@as(u64, 7), msg.output);
    try t.expectEqual(@as(u64, 5), msg.cache);
    try t.expect(parseUsage(t.allocator, "{\"id\":\"x\"}") == null);
    // Nested detail objects and a string field in usage are skipped, not a parse failure.
    const modern = parseUsage(t.allocator, "{\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":5},\"service_tier\":\"default\"}}") orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 10), modern.input);
    try t.expectEqual(@as(u64, 20), modern.output);
}

test "parseRequest reads the chat output bound and the choice count" {
    const both = parseRequest(t.allocator, "{\"model\":\"m\",\"max_tokens\":10,\"max_completion_tokens\":30,\"n\":2}") orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 30), both.max_tokens);
    try t.expectEqual(@as(u64, 2), both.n);
    const one = parseRequest(t.allocator, "{\"max_completion_tokens\":7,\"model\":\"m\"}") orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 7), one.max_tokens);
    try t.expectEqual(@as(u64, 1), one.n);
}

test "a usage field out of range is refused (MB-02)" {
    try t.expect(parseUsage(t.allocator, "{\"usage\":{\"input_tokens\":4294967296,\"output_tokens\":1}}") == null);
    try t.expect(parseUsage(t.allocator, "{\"usage\":{\"input_tokens\":4294967295,\"output_tokens\":1}}") != null);
}

test "parseStreamUsage reads the usage of both streamed formats" {
    const msgs =
        "event: message_start\n" ++
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"x\",\"usage\":{\"input_tokens\":25,\"output_tokens\":1,\"cache_read_input_tokens\":4}}}\n\n" ++
        "event: content_block_delta\n" ++
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"usage\"}}\n\n" ++
        "event: message_delta\n" ++
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":15}}\n\n";
    const m = parseStreamUsage(t.allocator, msgs) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 25), m.input);
    try t.expectEqual(@as(u64, 15), m.output);
    try t.expectEqual(@as(u64, 4), m.cache);

    const chat =
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" ++
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":3}}\n\n" ++
        "data: [DONE]\n\n";
    const c = parseStreamUsage(t.allocator, chat) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(u64, 9), c.input);
    try t.expectEqual(@as(u64, 3), c.output);

    try t.expect(parseStreamUsage(t.allocator, "data: {\"choices\":[]}\n\ndata: [DONE]\n\n") == null);
    try t.expect(parseStreamUsage(t.allocator, "") == null);
}

test "a repeated output bound, choice count or stream flag is refused as ambiguous" {
    try t.expect(parseRequest(t.allocator, "{\"model\":\"m\",\"n\":5,\"n\":1}") == null);
    try t.expect(parseRequest(t.allocator, "{\"model\":\"m\",\"max_tokens\":1,\"max_tokens\":9}") == null);
    try t.expect(parseRequest(t.allocator, "{\"model\":\"m\",\"stream\":false,\"stream\":true}") == null);
    // Each of the two output-bound names once is not a repeat.
    try t.expect(parseRequest(t.allocator, "{\"model\":\"m\",\"max_tokens\":1,\"max_completion_tokens\":9}") != null);
}

test "a stream whose only usage is in its first event is not a reported usage (MB-02)" {
    try t.expect(parseStreamUsage(t.allocator, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\n") == null);
}

test "the scanners never crash on arbitrary bytes (fuzz, fixed seed)" {
    var prng = std.Random.DefaultPrng.init(0x6d6f_6465_6c72_6571);
    const rand = prng.random();
    var round: usize = 0;
    while (round < 3000) : (round += 1) {
        var buf: [256]u8 = undefined;
        const len = rand.intRangeAtMost(usize, 0, buf.len);
        for (buf[0..len]) |*b| b.* = rand.int(u8);
        _ = parseRequest(t.allocator, buf[0..len]);
        _ = parseUsage(t.allocator, buf[0..len]);
        _ = parseStreamUsage(t.allocator, buf[0..len]);
    }
}

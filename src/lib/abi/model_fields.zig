//! The top-level field allow-list of a model request, per format (08-models MR-02). A request whose
//! body has a top-level field the format's list does not hold is refused with the field's name, so
//! the list is grown from the ledger's refusals, never guessed (TB-02, K-02). The lists hold the
//! top-level fields each format documents; the fields nested inside messages, tools and content
//! blocks are forwarded as given until their own lists are grown. The body is walked with
//! `std.json.Scanner` (bounded, typed tokens), every value skipped with `skipValue`.

const std = @import("std");
const Scanner = std.json.Scanner;

/// The request format of a route (08-models sec. 2).
pub const Format = enum { messages, count_tokens, chat };

/// The format a route serves, or null for a route the gateway does not serve (MR-01).
pub fn formatOf(target: []const u8) ?Format {
    if (std.mem.eql(u8, target, "/v1/messages")) return .messages;
    if (std.mem.eql(u8, target, "/v1/messages/count_tokens")) return .count_tokens;
    if (std.mem.eql(u8, target, "/v1/chat/completions")) return .chat;
    return null;
}

/// The messages format's documented top-level request fields.
const messages_fields = [_][]const u8{
    "model",       "messages", "max_tokens", "system", "metadata",    "stop_sequences", "stream",
    "temperature", "top_p",    "top_k",      "tools",  "tool_choice", "thinking",
};

/// The token-counting route takes the input fields of the messages format and nothing that
/// generates (MB-01: it reserves zero).
const count_tokens_fields = [_][]const u8{ "model", "messages", "system", "tools", "tool_choice", "thinking" };

/// The chat completions format's documented top-level request fields.
const chat_fields = [_][]const u8{
    "model",            "messages",          "max_tokens", "max_completion_tokens", "temperature",
    "top_p",            "n",                 "stream",     "stream_options",        "stop",
    "presence_penalty", "frequency_penalty", "logit_bias", "logprobs",              "top_logprobs",
    "user",             "seed",              "tools",      "tool_choice",           "parallel_tool_calls",
    "response_format",  "metadata",
};

fn listOf(format: Format) []const []const u8 {
    return switch (format) {
        .messages => &messages_fields,
        .count_tokens => &count_tokens_fields,
        .chat => &chat_fields,
    };
}

fn listed(list: []const []const u8, name: []const u8) bool {
    for (list) |f| if (std.mem.eql(u8, f, name)) return true;
    return false;
}

/// The result of checking a body: every field listed, a field not listed (borrowing the body), or
/// a body that is not a JSON object with plain keys.
/// `unbounded` names a nested type the reservation cannot bound (a content block, tool or system
/// part that is not text or the cell's own tool), or `untyped` for one without a type.
pub const Check = union(enum) { ok, unknown: []const u8, unbounded: []const u8, malformed };

/// Checks the body's top-level field names against the format's list.
pub fn check(gpa: std.mem.Allocator, format: Format, body: []const u8) Check {
    var sc = Scanner.initCompleteInput(gpa, body);
    defer sc.deinit();
    if ((sc.next() catch return .malformed) != .object_begin) return .malformed;
    const list = listOf(format);
    while (true) {
        switch (sc.next() catch return .malformed) {
            .object_end => break,
            // A plain key is one `.string` token; an escaped key arrives in parts and is refused,
            // so a name can never be spelled past the list.
            .string => |k| {
                if (!listed(list, k)) return .{ .unknown = k };
                const nested: ?Check = if (std.mem.eql(u8, k, "messages"))
                    walkMessages(&sc, format)
                else if (std.mem.eql(u8, k, "system"))
                    walkContent(&sc, &text_only)
                else if (std.mem.eql(u8, k, "tools"))
                    walkTools(&sc, format)
                else
                    skip(&sc);
                if (nested) |refusal| return refusal;
            },
            else => return .malformed,
        }
    }
    if ((sc.next() catch return .malformed) != .end_of_document) return .malformed;
    return .ok;
}

/// The content block types the reservation bounds by bytes (MB-01): text and the cell's own tool
/// traffic. An image, document, file, audio or URL is billed by what it decodes or fetches to.
const message_blocks = [_][]const u8{ "text", "tool_use", "tool_result", "thinking", "redacted_thinking" };
const chat_parts = [_][]const u8{ "text", "refusal" };
const text_only = [_][]const u8{"text"};

/// `messages`: an array of message objects, each `content` checked against the format's blocks.
/// Null when every block is listed; else the refusal.
fn walkMessages(sc: *Scanner, format: Format) ?Check {
    if ((sc.next() catch return .malformed) != .array_begin) return .malformed;
    const blocks: []const []const u8 = if (format == .chat) &chat_parts else &message_blocks;
    while (true) {
        switch (sc.next() catch return .malformed) {
            .array_end => return null,
            .object_begin => {},
            else => return .malformed,
        }
        while (true) {
            switch (sc.next() catch return .malformed) {
                .object_end => break,
                .string => |k| {
                    const r = if (std.mem.eql(u8, k, "content")) walkContent(sc, blocks) else skip(sc);
                    if (r) |refusal| return refusal;
                },
                else => return .malformed, // an escaped key could hide `content`: refused
            }
        }
    }
}

/// A content value: a string or null, or an array of typed blocks each listed in `types`. A block's
/// own `content` (a tool result's) holds text only.
fn walkContent(sc: *Scanner, types: []const []const u8) ?Check {
    switch (sc.peekNextTokenType() catch return .malformed) {
        .string, .null => return skip(sc),
        .array_begin => _ = sc.next() catch return .malformed,
        else => return .malformed,
    }
    while (true) {
        switch (sc.next() catch return .malformed) {
            .array_end => return null,
            .object_begin => if (walkTyped(sc, types, &text_only)) |refusal| return refusal,
            else => return .malformed,
        }
    }
}

/// `tools`: each the cell's own tool, typeless or `custom` (messages) or `function` (chat).
fn walkTools(sc: *Scanner, format: Format) ?Check {
    if ((sc.next() catch return .malformed) != .array_begin) return .malformed;
    while (true) {
        switch (sc.next() catch return .malformed) {
            .array_end => return null,
            .object_begin => {},
            else => return .malformed,
        }
        const kind = readTyped(sc, null) catch return .malformed; // no inner walk: never Refused
        const ok = switch (format) {
            .chat => kind != null and std.mem.eql(u8, kind.?, "function"),
            else => kind == null or std.mem.eql(u8, kind.?, "custom"),
        };
        if (!ok) return .{ .unbounded = kind orelse "untyped" };
    }
}

/// One block object (just past its `{`): its `type` must be listed in `types`; a nested `content`
/// is walked against `inner`.
fn walkTyped(sc: *Scanner, types: []const []const u8, inner: []const []const u8) ?Check {
    var nested: ?Check = null;
    const kind = readTyped(sc, .{ .types = inner, .out = &nested }) catch |e| return switch (e) {
        error.Refused => nested.?, // the walk stops at the first refusal, mid-value
        error.Malformed => .malformed,
    };
    const k = kind orelse return .{ .unbounded = "untyped" };
    if (!listed(types, k)) return .{ .unbounded = k };
    return null;
}

const Inner = struct { types: []const []const u8, out: *?Check };

/// Reads an object's members to its end: returns its plain-string `type` (null if none), walks a
/// `content` member against `inner` when given, skips the rest. A repeated or non-plain `type`,
/// or an escaped key, is an error (fail closed). A refusal inside `content` is stored in
/// `inner.out` and ends the read with `error.Refused`.
fn readTyped(sc: *Scanner, inner: ?Inner) error{ Malformed, Refused }!?[]const u8 {
    var kind: ?[]const u8 = null;
    while (true) {
        switch (sc.next() catch return error.Malformed) {
            .object_end => return kind,
            .string => |k| {
                if (std.mem.eql(u8, k, "type")) {
                    if (kind != null) return error.Malformed;
                    kind = switch (sc.next() catch return error.Malformed) {
                        .string => |v| v,
                        else => return error.Malformed,
                    };
                } else if (inner != null and std.mem.eql(u8, k, "content")) {
                    if (walkContent(sc, inner.?.types)) |refusal| {
                        inner.?.out.* = refusal;
                        return error.Refused;
                    }
                } else if (skip(sc) != null) return error.Malformed;
            },
            else => return error.Malformed,
        }
    }
}

fn skip(sc: *Scanner) ?Check {
    sc.skipValue() catch return .malformed;
    return null;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "each route has its format and no other route has one" {
    try t.expectEqual(Format.messages, formatOf("/v1/messages").?);
    try t.expectEqual(Format.count_tokens, formatOf("/v1/messages/count_tokens").?);
    try t.expectEqual(Format.chat, formatOf("/v1/chat/completions").?);
    try t.expect(formatOf("/v1/completions") == null);
    try t.expect(formatOf("/v1/messages/") == null);
}

test "listed fields pass, an unlisted field is named, nested keys are not checked" {
    const msg = "{\"model\":\"m\",\"max_tokens\":5,\"system\":\"s\",\"messages\":[{\"role\":\"user\",\"content\":\"x\",\"anything\":1}],\"stream\":true}";
    try t.expect(check(t.allocator, .messages, msg) == .ok);
    const chat = "{\"model\":\"m\",\"messages\":[],\"max_completion_tokens\":9,\"n\":1,\"stream_options\":{\"include_usage\":true}}";
    try t.expect(check(t.allocator, .chat, chat) == .ok);

    const bad = check(t.allocator, .messages, "{\"model\":\"m\",\"max_tokens\":5,\"best_of\":3}");
    try t.expectEqualStrings("best_of", bad.unknown);
    // A field of one format is unknown in the other.
    try t.expectEqualStrings("max_completion_tokens", check(t.allocator, .messages, "{\"max_completion_tokens\":1}").unknown);
    try t.expectEqualStrings("stop_sequences", check(t.allocator, .chat, "{\"stop_sequences\":[]}").unknown);
    // count_tokens takes no generation field.
    try t.expectEqualStrings("max_tokens", check(t.allocator, .count_tokens, "{\"model\":\"m\",\"max_tokens\":1}").unknown);
}

test "a body that is not an object of plain keys is malformed" {
    try t.expect(check(t.allocator, .chat, "[1]") == .malformed);
    try t.expect(check(t.allocator, .chat, "{\"mo\\u0064el\":\"m\"}") == .malformed); // escaped key
    try t.expect(check(t.allocator, .chat, "{\"model\":") == .malformed);
    try t.expect(check(t.allocator, .chat, "not json") == .malformed);
}

test "nested content and tools are an allow-list the reservation can bound (MR-02, MB-01)" {
    const ok_msg = "{\"model\":\"m\",\"max_tokens\":5,\"system\":[{\"type\":\"text\",\"text\":\"s\"}],\"tools\":[{\"name\":\"f\",\"input_schema\":{\"type\":\"object\",\"properties\":{\"source\":{\"type\":\"string\"}}}},{\"type\":\"custom\",\"name\":\"g\",\"input_schema\":{}}],\"messages\":[{\"role\":\"user\",\"content\":\"plain\"},{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"x\"}]},{\"role\":\"user\",\"content\":[{\"type\":\"thinking\",\"thinking\":\"t\"},{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"f\",\"input\":{\"source\":{\"type\":\"url\"}}}]},{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"1\",\"content\":[{\"type\":\"text\",\"text\":\"r\"}]}]}]}";
    try t.expect(check(t.allocator, .messages, ok_msg) == .ok);
    const ok_chat = "{\"model\":\"m\",\"max_tokens\":3,\"tools\":[{\"type\":\"function\",\"function\":{\"name\":\"f\",\"parameters\":{\"type\":\"object\"}}}],\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"x\"}]},{\"role\":\"user\",\"content\":null,\"tool_calls\":[{\"id\":\"1\",\"type\":\"function\",\"function\":{\"name\":\"f\",\"arguments\":\"{}\"}}]},{\"role\":\"tool\",\"tool_call_id\":\"1\",\"content\":\"r\"}]}";
    try t.expect(check(t.allocator, .chat, ok_chat) == .ok);

    const cases = [_]struct { f: Format, body: []const u8, name: []const u8 }{
        .{ .f = .messages, .body = "{\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"document\",\"source\":{\"type\":\"url\",\"url\":\"https://x\"}}]}]}", .name = "document" },
        .{ .f = .messages, .body = "{\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"image\",\"source\":{\"type\":\"base64\",\"data\":\"AA\"}}]}]}", .name = "image" },
        .{ .f = .messages, .body = "{\"tools\":[{\"type\":\"web_search_20250305\",\"name\":\"web_search\"}]}", .name = "web_search_20250305" },
        .{ .f = .messages, .body = "{\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"1\",\"content\":[{\"type\":\"image\",\"source\":{}}]}]}]}", .name = "image" },
        .{ .f = .messages, .body = "{\"system\":[{\"type\":\"document\"}]}", .name = "document" },
        .{ .f = .messages, .body = "{\"messages\":[{\"role\":\"user\",\"content\":[{\"text\":\"no type\"}]}]}", .name = "untyped" },
        .{ .f = .count_tokens, .body = "{\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"image\"}]}]}", .name = "image" },
        .{ .f = .chat, .body = "{\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"image_url\",\"image_url\":{\"url\":\"https://x\"}}]}]}", .name = "image_url" },
        .{ .f = .chat, .body = "{\"tools\":[{\"type\":\"web_search\"}]}", .name = "web_search" },
    };
    for (cases) |c| try t.expectEqualStrings(c.name, check(t.allocator, c.f, c.body).unbounded);
    // service_tier changes the billed price: not listed.
    try t.expectEqualStrings("service_tier", check(t.allocator, .messages, "{\"service_tier\":\"auto\"}").unknown);
}

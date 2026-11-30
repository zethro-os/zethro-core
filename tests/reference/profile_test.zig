//! The coding agent's profile and its document (09-testing AG-01, AG-07, PF-01, PF-02, R-DOC-02),
//! and the shipped OpenCode profile (11-packaging PK-06):
//! the committed file validates, holds exactly the capabilities the chapter names, and the
//! document names each of them in plain words.

const std = @import("std");
const abi = @import("abi");
const t = std.testing;

const source = @embedFile("coding_agent_profile");
const document = @embedFile("agent_profile_document");
const chapter = @embedFile("interfaces_chapter");

fn parsed(arena: std.mem.Allocator) !abi.Profile {
    const z = try arena.dupeSentinel(u8, source, 0);
    try t.expect(try abi.validateProfile(t.allocator, z) == .ok);
    return abi.parseProfile(t.allocator, arena, z);
}

test "the profile validates and holds exactly its capabilities (AG-01)" {
    var state = std.heap.ArenaAllocator.init(t.allocator);
    defer state.deinit();
    const p = try parsed(state.allocator());
    try t.expectEqualStrings("coding-agent", p.name);
    try t.expectEqual(@as(usize, 2), p.paths.len);
    try t.expectEqualStrings("/srv/coding-agent/repository", p.paths[0].tree);
    try t.expectEqual(@as(usize, 3), p.paths[0].rights.len);
    try t.expectEqual(abi.PathRight.exec, p.paths[0].rights[2]);
    try t.expectEqualStrings("/opt/zig", p.paths[1].tree);
    try t.expectEqual(@as(usize, 2), p.paths[1].rights.len);
    try t.expectEqual(abi.PathRight.exec, p.paths[1].rights[1]);
    try t.expectEqual(@as(usize, 1), p.exec.len);
    try t.expectEqualStrings("/usr/local/bin/coding-agent", p.exec[0].path);
    try t.expectEqualStrings(p.command[0], p.exec[0].path);
    try t.expectEqualStrings(p.command[1], p.exec[0].args.prefixes[0][0]);
    const zeros = "0000000000000000000000000000000000000000000000000000000000000000";
    try t.expectEqualStrings(zeros, p.exec[0].sha256.?);
    try t.expectEqual(@as(usize, 1), p.models.len);
    try t.expectEqualStrings("coder", p.models[0].role);
    try t.expect(p.models[0].pin == null);
    try t.expectEqual(@as(usize, 0), p.net.len);
    try t.expectEqual(@as(usize, 0), p.secrets.len);
    try t.expectEqual(@as(usize, 0), p.env.len);
    try t.expect(p.spawn == null);
    try t.expect(!p.agent_sandbox);
    try t.expect(!p.record_model_content);
    try t.expect(p.budget.cpu_s != 0 and p.budget.memory_mib != 0 and p.budget.wall_s != 0);
    try t.expect(p.budget.tokens != 0 and p.budget.money != 0);
}

test "every capability of the profile has its comment (PF-01)" {
    var lines = std.mem.splitScalar(u8, source, '\n');
    var previous: []const u8 = "";
    var capabilities: usize = 0;
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " ");
        const opens = std.mem.eql(u8, line, ".{"); // the exec entry; also the file's own brace
        const path = std.mem.startsWith(u8, line, ".{ .tree");
        const entry = path or std.mem.startsWith(u8, line, ".{ .role");
        if (opens or entry) {
            capabilities += 1;
            try t.expect(std.mem.startsWith(u8, previous, "//"));
        }
        previous = line;
    }
    try t.expectEqual(@as(usize, 5), capabilities);
}

test "the document is plain and names every capability (AG-07, R-DOC-02)" {
    try t.expect(std.mem.indexOfScalar(u8, document, ':') == null);
    const names = [_][]const u8{
        "/srv/coding-agent/repository", "/opt/zig", "/usr/local/bin/coding-agent", "coder",
        "tokens",                       "merge",    "group `zcore-users`",         "--wall",
    };
    for (names) |n| try t.expect(std.mem.indexOf(u8, document, n) != null);
    for ([_][]const u8{ "gguf", "llama", "qwen" }) |word| {
        try t.expect(std.ascii.findIgnoreCase(document, word) == null);
    }
}

/// The first `zig` block after `heading`, its hash placeholders filled.
fn block(arena: std.mem.Allocator, heading: []const u8) ![:0]const u8 {
    const from = std.mem.indexOf(u8, chapter, heading) orelse return error.NoHeading;
    const open = "```zig\n";
    const at = (std.mem.indexOfPos(u8, chapter, from, open) orelse return error.NoBlock) + open.len;
    const end = std.mem.indexOfPos(u8, chapter, at, "```") orelse return error.NoBlock;
    const hash = "0123456789abcdef" ++ "0123456789abcdef" ++ "0123456789abcdef" ++
        "0123456789abcdef";
    const filled = try std.mem.replaceOwned(u8, arena, chapter[at..end], "<64 hex>", hash);
    return arena.dupeSentinel(u8, filled, 0);
}

test "chapter 10's cell.zon example validates" {
    var state = std.heap.ArenaAllocator.init(t.allocator);
    defer state.deinit();
    const r = try abi.validateProfile(t.allocator, try block(state.allocator(), "\n## 2. "));
    if (r != .ok) std.debug.print("line {d}: {s}\n", .{ r.refused.line, r.refused.reason });
    try t.expect(r == .ok);
}

test "chapter 10's models.zon example validates, and its table names every field" {
    var state = std.heap.ArenaAllocator.init(t.allocator);
    defer state.deinit();
    const a = state.allocator();
    const mc = abi.models_conf;
    const cfg = try mc.parse(t.allocator, a, try block(a, "\n## 3. "));
    if (mc.validate(cfg)) |why| std.debug.print("{s}\n", .{why});
    try t.expect(mc.validate(cfg) == null);
    try t.expect(cfg.providers.len > 0 and cfg.local.len > 0);
    const from = std.mem.indexOf(u8, chapter, "\n## 3. ").?;
    const section = chapter[from..std.mem.indexOf(u8, chapter, "\n## 4. ").?];
    inline for (.{ mc.Config, mc.Provider, mc.Local, mc.Role, mc.Price }) |T| {
        inline for (@typeInfo(T).@"struct".field_names) |name| {
            if (std.mem.indexOf(u8, section, "`" ++ name ++ "`") == null) {
                std.debug.print("chapter 10 sec. 3 does not name `{s}`\n", .{name});
                return error.FieldNotNamed;
            }
        }
    }
}

// --- The shipped OpenCode profile (11-packaging PK-06) ---------------------------------------

const oc_cell = @embedFile("opencode_cell");
const oc_json = @embedFile("opencode_json");
const oc_readme = @embedFile("opencode_readme");

/// The programs of Zethro OS 1.0.2 the profile lists, by resolved path, each with its hash.
const release_programs = [_][]const u8{
    "/usr/bin/dash", "/usr/bin/git", "/usr/bin/rg",   "/usr/bin/grep",       "/usr/bin/sed",
    "/usr/bin/find", "/usr/bin/cat", "/usr/bin/ls",   "/usr/bin/mkdir",      "/usr/bin/cp",
    "/usr/bin/mv",   "/usr/bin/rm",  "/usr/bin/diff", "/usr/bin/python3.13",
};

test "the shipped OpenCode profile validates and holds what PK-06 names" {
    var state = std.heap.ArenaAllocator.init(t.allocator);
    defer state.deinit();
    const z = try state.allocator().dupeSentinel(u8, oc_cell, 0);
    const r = try abi.validateProfile(t.allocator, z);
    if (r != .ok) std.debug.print("line {d}: {s}\n", .{ r.refused.line, r.refused.reason });
    try t.expect(r == .ok);
    const p = try abi.parseProfile(t.allocator, state.allocator(), z);
    try t.expectEqualStrings("opencode", p.name);
    try t.expect(p.fill_hashes);
    try t.expectEqual(@as(usize, 2), p.paths.len);
    try t.expectEqualSlices(abi.PathRight, &.{ .read, .write, .exec }, p.paths[0].rights); // the project
    try t.expectEqualStrings("/opt/zig", p.paths[1].tree);
    try t.expectEqualSlices(abi.PathRight, &.{.read}, p.paths[1].rights); // the compiler's tree
    // The agent and the compiler first, filled at the request; then the release's programs.
    try t.expectEqual(@as(usize, 2 + release_programs.len), p.exec.len);
    try t.expectEqualStrings("/usr/local/bin/opencode", p.exec[0].path);
    try t.expectEqualStrings(p.command[0], p.exec[0].path);
    try t.expectEqualStrings("/opt/zig/zig", p.exec[1].path);
    try t.expect(p.exec[0].sha256 == null and p.exec[1].sha256 == null);
    for (release_programs, p.exec[2..]) |want, e| {
        try t.expectEqualStrings(want, e.path);
        try t.expectEqual(@as(usize, 64), e.sha256.?.len);
    }
    try t.expectEqual(@as(usize, 1), p.models.len);
    try t.expectEqualStrings("coder", p.models[0].role);
    try t.expect(p.budget.tokens != 0);
    try t.expectEqual(@as(usize, 0), p.net.len);
    try t.expectEqual(@as(usize, 0), p.secrets.len);
    try t.expect(p.spawn == null);
}

test "the shipped opencode.json names the gateway, model coder, sub-agents off" {
    const v = try std.json.parseFromSlice(std.json.Value, t.allocator, oc_json, .{});
    defer v.deinit();
    const o = v.value.object;
    try t.expectEqualStrings("zgw/coder", o.get("model").?.string);
    try t.expect(!o.get("tools").?.object.get("task").?.bool);
    const zgw = o.get("provider").?.object.get("zgw").?.object;
    try t.expectEqualStrings("http://127.0.0.1:8740/v1", zgw.get("options").?.object.get("baseURL").?.string);
    try t.expect(zgw.get("models").?.object.get("coder") != null);
}

test "the shipped README is ten lines at most and tells of the filled hash" {
    try t.expect(std.mem.count(u8, oc_readme, "\n") <= 10);
    for ([_][]const u8{ "fill_hashes", "cell.zon", "opencode.json", "sha256" }) |w| {
        try t.expect(std.mem.indexOf(u8, oc_readme, w) != null);
    }
}

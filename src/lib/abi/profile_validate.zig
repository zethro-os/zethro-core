//! The profile validator's core: parse the source to the ZON intermediate representation,
//! then walk it against the schema of `profile.zig` (10-interfaces sec. 2). The per-section
//! checks are in `profile_sections.zig`; both report through `Walker.refuse`, which records
//! the offending node's line.

const std = @import("std");
const Ast = std.zig.Ast;
const Zoir = std.zig.Zoir;
const ZonGen = std.zig.ZonGen;
const Index = Zoir.Node.Index;

const p = @import("profile.zig");
const sec = @import("profile_sections.zig");

pub const Error = error{Refused};

/// The profile's boolean keys: `agent_sandbox` (ES-02), `fill_hashes` (EX-07), `memfd_exec`
/// (EX-09), `record_model_content` (ML-02).
const Flag = enum { agent_sandbox, fill_hashes, memfd_exec, record_model_content };

pub fn validate(gpa: std.mem.Allocator, source: [:0]const u8) std.mem.Allocator.Error!p.Result {
    if (source.len > p.max_profile_bytes)
        return .{ .refused = .{ .line = 1, .reason = "the profile is larger than 64 KiB" } };

    var ast = try Ast.parse(gpa, source, .{ .mode = .zon });
    defer ast.deinit(gpa);
    if (ast.errors.len > 0) {
        const loc = ast.tokenLocation(0, ast.errors[0].token);
        return .{ .refused = .{ .line = loc.line + 1, .reason = "the profile is not valid ZON" } };
    }

    var zoir = try ZonGen.generate(gpa, ast, .{});
    defer zoir.deinit(gpa);
    if (zoir.compile_errors.len > 0)
        return .{ .refused = .{ .line = compileErrorLine(&ast, zoir.compile_errors[0]), .reason = "the profile is not valid ZON" } };

    var w = Walker{ .ast = &ast, .zoir = &zoir };
    w.profile(Index.root) catch |err| switch (err) {
        error.Refused => return .{ .refused = w.refusal },
    };
    return .ok;
}

fn compileErrorLine(ast: *const Ast, ce: Zoir.CompileError) usize {
    if (ce.token.unwrap()) |tok| return ast.tokenLocation(0, tok).line + 1;
    const node: Ast.Node.Index = @fromBackingInt(@intCast(ce.node_or_offset));
    return ast.tokenLocation(0, ast.nodeMainToken(node)).line + 1;
}

pub const StructView = struct { names: []const Zoir.NullTerminatedString, vals: Index.Range };

pub const Walker = struct {
    ast: *const Ast,
    zoir: *const Zoir,
    refusal: p.Refusal = .{ .line = 0, .reason = "" },

    pub fn lineOf(w: *Walker, idx: Index) usize {
        return w.ast.tokenLocation(0, w.ast.nodeMainToken(idx.getAstNode(w.zoir))).line + 1;
    }

    pub fn refuse(w: *Walker, idx: Index, reason: []const u8) Error {
        w.refusal = .{ .line = w.lineOf(idx), .reason = reason };
        return error.Refused;
    }

    pub fn asStruct(w: *Walker, idx: Index, reason: []const u8) Error!StructView {
        switch (idx.get(w.zoir)) {
            // A duplicate field is rejected before the walk, by `ZonGen` (a zoir compile error),
            // so SP-02's duplicate-rejection holds without a check here; see the validator test.
            .struct_literal => |s| return .{ .names = s.names, .vals = s.vals },
            .empty_literal => return .{ .names = &.{}, .vals = .{ .start = Index.root, .len = 0 } },
            else => return w.refuse(idx, reason),
        }
    }

    pub fn asArray(w: *Walker, idx: Index, reason: []const u8) Error!Index.Range {
        switch (idx.get(w.zoir)) {
            .array_literal => |r| return r,
            .empty_literal => return .{ .start = Index.root, .len = 0 },
            else => return w.refuse(idx, reason),
        }
    }

    pub fn asString(w: *Walker, idx: Index, reason: []const u8) Error![]const u8 {
        switch (idx.get(w.zoir)) {
            .string_literal => |s| return s,
            else => return w.refuse(idx, reason),
        }
    }

    pub fn asBool(w: *Walker, idx: Index, reason: []const u8) Error!bool {
        return switch (idx.get(w.zoir)) {
            .true => true,
            .false => false,
            else => w.refuse(idx, reason),
        };
    }

    pub fn asEnum(w: *Walker, idx: Index, reason: []const u8) Error![:0]const u8 {
        switch (idx.get(w.zoir)) {
            .enum_literal => |e| return e.get(w.zoir),
            else => return w.refuse(idx, reason),
        }
    }

    /// A non-negative integer that fits the given type, else a refusal.
    pub fn asInt(w: *Walker, idx: Index, comptime T: type, reason: []const u8) Error!T {
        switch (idx.get(w.zoir)) {
            .int_literal => |n| switch (n) {
                .small => |val| {
                    if (val < 0) return w.refuse(idx, reason);
                    return std.math.cast(T, val) orelse w.refuse(idx, reason);
                },
                .big => |val| {
                    if (!val.positive) return w.refuse(idx, reason);
                    return val.toInt(T) catch w.refuse(idx, reason);
                },
            },
            else => return w.refuse(idx, reason),
        }
    }

    pub fn isNull(w: *Walker, idx: Index) bool {
        return idx.get(w.zoir) == .null;
    }

    /// The fields that are one number within bounds.
    const Range = struct {
        least: u32,
        most: u32,
        reason: []const u8,

        fn of(name: []const u8) ?Range {
            const rate: Range = .{ .least = 1, .most = 65536, .reason = "a rate must be 1 to 65536" };
            if (std.mem.eql(u8, name, "exec_rate") or std.mem.eql(u8, name, "refused_rate")) return rate;
            if (std.mem.eql(u8, name, "processes"))
                return .{ .least = 16, .most = 65536, .reason = "processes must be 16 to 65536" };
            if (std.mem.eql(u8, name, "write_mib"))
                return .{ .least = 1, .most = 1 << 20, .reason = "write_mib must be 1 to 1048576" };
            return null;
        }
    };

    fn profile(w: *Walker, root: Index) Error!void {
        const s = try w.asStruct(root, "a profile is a struct literal");
        var seen_version = false;
        var seen_name = false;
        var command_node: ?Index = null;
        var exec_node: ?Index = null;

        for (s.names, 0..) |name_nts, i| {
            const val = s.vals.at(@intCast(i));
            const name = name_nts.get(w.zoir);
            if (std.mem.eql(u8, name, "version")) {
                if (try w.asInt(val, u16, "version must be the integer 1") != 1) return w.refuse(val, "version must be the integer 1");
                seen_version = true;
            } else if (std.mem.eql(u8, name, "name")) {
                try sec.ldh(w, try w.asString(val, "name must be a string"), val, "name must be 1 to 64 letters, digits or hyphens");
                seen_name = true;
            } else if (std.mem.eql(u8, name, "command")) {
                command_node = val;
            } else if (std.mem.eql(u8, name, "paths")) {
                try sec.paths(w, val);
            } else if (std.mem.eql(u8, name, "exec")) {
                exec_node = val;
                try sec.execs(w, val, try fillHashes(w, s));
            } else if (std.mem.eql(u8, name, "net")) {
                try sec.nets(w, val);
            } else if (std.mem.eql(u8, name, "secrets")) {
                try sec.secrets(w, val);
            } else if (std.mem.eql(u8, name, "models")) {
                try sec.models(w, val);
            } else if (std.mem.eql(u8, name, "budget")) {
                try sec.budget(w, val);
            } else if (std.mem.eql(u8, name, "spawn")) {
                try sec.spawn(w, val);
            } else if (Range.of(name)) |range| {
                const v = try w.asInt(val, u32, range.reason);
                if (v < range.least or v > range.most) return w.refuse(val, range.reason);
            } else if (std.mem.eql(u8, name, "capture_interval")) {
                const v = try w.asInt(val, u32, "capture_interval must be 0 or 10 to 3600");
                if (v != 0 and (v < 10 or v > 3600)) return w.refuse(val, "capture_interval must be 0 or 10 to 3600");
            } else if (std.meta.stringToEnum(Flag, name) != null) {
                _ = try w.asBool(val, "a flag must be a boolean");
            } else if (std.mem.eql(u8, name, "env")) {
                try sec.env(w, val);
            } else {
                return w.refuse(val, "unknown field");
            }
        }

        if (!seen_version) return w.refuse(root, "version is required");
        if (!seen_name) return w.refuse(root, "name is required");
        const cmd = command_node orelse return w.refuse(root, "command is required");
        try w.command(cmd, exec_node);
    }

    /// Whether the profile sets `fill_hashes = true`, read before its `exec` entries (EX-07).
    fn fillHashes(w: *Walker, s: anytype) Error!bool {
        for (s.names, 0..) |n, i| if (std.mem.eql(u8, n.get(w.zoir), "fill_hashes")) {
            return w.asBool(s.vals.at(@intCast(i)), "a flag must be a boolean");
        };
        return false;
    }

    fn command(w: *Walker, idx: Index, exec_node: ?Index) Error!void {
        const r = try w.asArray(idx, "command must be an argument vector");
        if (r.len < 1 or r.len > p.max_command) return w.refuse(idx, "command has 1 to 256 arguments");
        var i: u32 = 0;
        while (i < r.len) : (i += 1) {
            const arg = try w.asString(r.at(i), "a command argument must be a string");
            if (arg.len > p.max_arg_bytes) return w.refuse(r.at(i), "a command argument is at most 4096 bytes");
        }
        const arg0 = try w.asString(r.at(0), "a command argument must be a string");
        if (!w.execHasPath(exec_node, arg0)) return w.refuse(r.at(0), "command[0] is not the path of an exec capability");
    }

    fn execHasPath(w: *Walker, exec_node: ?Index, path: []const u8) bool {
        const node = exec_node orelse return false;
        const r = w.asArray(node, "") catch return false;
        var i: u32 = 0;
        while (i < r.len) : (i += 1) {
            const e = w.asStruct(r.at(i), "") catch return false;
            for (e.names, 0..) |n, j| {
                if (std.mem.eql(u8, n.get(w.zoir), "path")) {
                    const got = w.asString(e.vals.at(@intCast(j)), "") catch return false;
                    if (std.mem.eql(u8, got, path)) return true;
                }
            }
        }
        return false;
    }
};

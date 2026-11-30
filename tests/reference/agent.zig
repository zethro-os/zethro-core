//! A command-line coding agent, the smallest that does RF-01 (09-testing AG-08). A test program:
//! not a product, not packaged, and not the third-party agent of sec. 7. It runs the fixture's
//! test and, while it fails, asks role `coder` for the whole source file through the gateway.
//!
//!   coding-agent <tree> <source> <test>

const std = @import("std");
const l = std.os.linux;

const compiler = "/opt/zig/zig";
const gateway_port: u16 = 8740;
const global_cache = "/tmp/coding-agent-cache";
const rounds = 4;
const max_tokens = 400;
const max_failure = 2048;
const max_source = 4096;
const max_reply = 64 * 1024;
const output_limit: std.Io.Limit = .limited(1024 * 1024);
const max_response = 1024 * 1024;

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(gpa);
    if (args.len != 4 or !std.fs.path.isAbsolute(args[1])) return error.Usage;
    if (!plainName(args[2]) or !plainName(args[3])) return error.Usage;
    const source = try std.fs.path.join(gpa, &.{ args[1], args[2] });
    const test_file = try std.fs.path.join(gpa, &.{ args[1], args[3] });
    const cache = try std.fs.path.join(gpa, &.{ args[1], ".zig-cache" });

    var calls: u32 = 0;
    var passed = false;
    while (true) {
        const failure = try runTest(gpa, io, test_file, cache);
        passed = failure == null;
        if (passed or calls == rounds) break;
        calls += 1;
        const code = fix(gpa, io, source, failure.?) catch |err| {
            std.debug.print("round {d}: {s}\n", .{ calls, @errorName(err) });
            continue;
        };
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source, .data = code });
    }
    try std.Io.Dir.cwd().deleteTree(io, cache);
    try std.Io.Dir.cwd().deleteTree(io, global_cache);
    std.debug.print("calls {d}\n", .{calls});
    std.process.exit(if (passed) 0 else 1);
}

fn plainName(name: []const u8) bool {
    if (name.len == 0 or name[0] == '.') return false;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '.') return false;
    return true;
}

/// The test's failure, its last bytes, or null when it passes. The cell's environment is empty, so
/// the compiler is told its caches; only the tree lets a built test run (AG-08).
fn runTest(
    gpa: std.mem.Allocator,
    io: std.Io,
    test_file: []const u8,
    cache: []const u8,
) !?[]const u8 {
    const argv = [_][]const u8{
        compiler,     "test", test_file, "--cache-dir", cache, "--global-cache-dir",
        global_cache,
    };
    const r = try std.process.run(gpa, io, .{
        .argv = &argv,
        .stdout_limit = output_limit,
        .stderr_limit = output_limit,
    });
    if (r.term == .exited and r.term.exited == 0) return null;
    return r.stderr[r.stderr.len -| max_failure..];
}

/// Asks for the corrected file and returns the reply's code block, validated.
fn fix(gpa: std.mem.Allocator, io: std.Io, source: []const u8, failure: []const u8) ![]const u8 {
    const text = try std.Io.Dir.cwd().readFileAlloc(io, source, gpa, .limited(max_source));
    const prompt = try std.fmt.allocPrint(gpa,
        \\This Zig file fails its test. Reply with the whole corrected file in one code block and
        \\nothing else.
        \\
        \\File {s}:
        \\```zig
        \\{s}```
        \\
        \\Failure:
        \\{s}
    , .{ std.fs.path.basename(source), text, failure });
    const body = try std.json.Stringify.valueAlloc(gpa, .{
        .model = "coder",
        .max_tokens = max_tokens,
        .temperature = 0,
        .messages = .{.{ .role = "user", .content = prompt }},
    }, .{});
    const code = codeBlock(try replyText(gpa, try post(gpa, body))) orelse return error.Response;
    std.debug.print("source written:\n{s}\n", .{code});
    return code;
}

/// One `POST /v1/messages` to the gateway; the response's body. Framed by `Content-Length`.
fn post(gpa: std.mem.Allocator, body: []const u8) ![]const u8 {
    const s = l.socket(l.AF.INET, l.SOCK.STREAM, 0);
    if (l.errno(s) != .SUCCESS) return error.Gateway;
    const fd: l.fd_t = @intCast(s);
    defer _ = l.close(fd);
    const addr = l.sockaddr.in{
        .port = std.mem.nativeToBig(u16, gateway_port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (l.errno(l.connect(fd, @ptrCast(&addr), @sizeOf(l.sockaddr.in))) != .SUCCESS)
        return error.Gateway;
    const head = try std.fmt.allocPrint(
        gpa,
        "POST /v1/messages HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\n" ++
            "Content-Length: {d}\r\n\r\n",
        .{body.len},
    );
    for ([_][]const u8{ head, body }) |part| {
        var off: usize = 0;
        while (off < part.len) {
            const n = l.write(fd, part[off..].ptr, part.len - off);
            if (l.errno(n) != .SUCCESS or n == 0) return error.Gateway;
            off += n;
        }
    }
    const buf = try gpa.alloc(u8, max_response);
    var have: usize = 0;
    while (have < buf.len) {
        const n = l.read(fd, buf[have..].ptr, buf.len - have);
        if (l.errno(n) != .SUCCESS or n == 0) break;
        have += n;
        if (framed(buf[0..have])) |whole| {
            if (!std.mem.startsWith(u8, buf, "HTTP/1.1 200")) return error.Response;
            return whole;
        }
    }
    return error.Gateway;
}

/// The body of a response read whole, or null while bytes are missing.
fn framed(bytes: []const u8) ?[]const u8 {
    const end = std.mem.indexOf(u8, bytes, "\r\n\r\n") orelse return null;
    const name = "content-length: ";
    const at = std.ascii.findIgnoreCase(bytes[0..end], name) orelse return null;
    const line_end = std.mem.indexOfPos(u8, bytes, at, "\r\n") orelse return null;
    const len = std.fmt.parseInt(usize, bytes[at + name.len .. line_end], 10) catch return null;
    if (len > max_response or bytes.len < end + 4 + len) return null;
    return bytes[end + 4 ..][0..len];
}

/// The text of a messages-format response.
fn replyText(gpa: std.mem.Allocator, body: []const u8) ![]const u8 {
    const Reply = struct { content: []const struct { text: []const u8 = "" } };
    const options: std.json.ParseOptions = .{ .ignore_unknown_fields = true };
    const parsed = std.json.parseFromSlice(Reply, gpa, body, options) catch return error.Response;
    if (parsed.value.content.len == 0) return error.Response;
    return parsed.value.content[0].text;
}

/// The first code block of `reply`, or null when there is none or it is not a source file: over
/// the bound of a source, or outside printable ASCII and line ends (AG-08).
fn codeBlock(reply: []const u8) ?[]const u8 {
    if (reply.len > max_reply) return null;
    const open = std.mem.indexOf(u8, reply, "```") orelse return null;
    const line = std.mem.indexOfScalarPos(u8, reply, open, '\n') orelse return null;
    const close = std.mem.indexOfPos(u8, reply, line, "```") orelse return null;
    const code = reply[line + 1 .. close];
    if (code.len > max_source) return null;
    for (code) |c| if ((c < 0x20 or c > 0x7e) and c != '\n' and c != '\t') return null;
    return code;
}

test "a code block is taken from a reply, and refused outside printable ASCII" {
    try std.testing.expectEqualStrings("a\n", codeBlock("x\n```zig\na\n```\ny").?);
    try std.testing.expect(codeBlock("```zig\n\x01\n```") == null);
    try std.testing.expect(codeBlock("no block") == null);
}

test "a response is framed by its length" {
    const head = "HTTP/1.1 200 OK\r\nContent-Length: ";
    try std.testing.expect(framed(head ++ "4\r\n\r\nab") == null);
    try std.testing.expectEqualStrings("abcd", framed(head ++ "4\r\n\r\nabcd").?);
    try std.testing.expect(framed(head ++ "18446744073709551615\r\n\r\nabcd") == null);
}

test "a file name is plain" {
    try std.testing.expect(plainName("sum_test.zig"));
    try std.testing.expect(!plainName("../sum.zig"));
    try std.testing.expect(!plainName(".zig-cache"));
}

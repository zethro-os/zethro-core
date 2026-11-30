//! What the daemon sends the gateway at start on the config pipe (08-models GW-03, MP-07), one per
//! line: the roles the cell's capabilities grant (`role` or `role<TAB>pin`), the budget remainder
//! (`=budget<TAB>tokens<TAB>money`), the content setting (`=content`), and the socket of each server
//! cell the daemon started for the cell (`=local<TAB>name<TAB>socket`). A role is letters, digits
//! and hyphens, so a line starting with `=` is never a role.

const std = @import("std");
const abi = @import("abi");
const gateway = @import("gateway.zig");
const mc = abi.models_conf;
const ms = abi.model_server;

/// The setup. No `=budget` line is a remainder of zero: an absent dimension is zero, not unlimited
/// (BU-01), so every generating call is then refused.
pub const Setup = struct {
    allowed: []const gateway.Allowed,
    tokens: u64 = 0,
    money: u64 = 0,
    content: bool = false,
};

/// Parses the config pipe's bytes. A `=local` line sets the endpoint of the configured local server
/// it names in `locals` (the gateway's copy); a local server no line names keeps an empty endpoint
/// and is refused as not running (MP-09). The slices borrow `bytes`.
pub fn parse(gpa: std.mem.Allocator, bytes: []const u8, locals: []mc.Local) ?Setup {
    var setup = Setup{ .allowed = &.{} };
    var roles = std.ArrayListUnmanaged(gateway.Allowed).empty;
    var it = std.mem.splitScalar(u8, bytes, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        if (std.mem.eql(u8, line, "=content")) {
            setup.content = true;
        } else if (std.mem.startsWith(u8, line, "=budget\t")) {
            var f = std.mem.splitScalar(u8, line["=budget\t".len..], '\t');
            setup.tokens = std.fmt.parseInt(u64, f.next() orelse "", 10) catch 0;
            setup.money = std.fmt.parseInt(u64, f.next() orelse "", 10) catch 0;
        } else if (std.mem.startsWith(u8, line, "=local\t")) {
            setLocal(line["=local\t".len..], locals);
        } else if (line[0] != '=') { // an unknown setting is ignored, never read as a role
            const tab = std.mem.indexOfScalar(u8, line, '\t');
            const role = if (tab) |t_| line[0..t_] else line;
            const pin = if (tab) |t_| line[t_ + 1 ..] else "";
            roles.append(gpa, .{ .role = role, .pin = pin }) catch break;
        }
    }
    setup.allowed = roles.toOwnedSlice(gpa) catch return null;
    return setup;
}

/// `name<TAB>socket<TAB>uid`: the socket of a server cell and the host identifier that listens
/// on it, kept only for a configured server, only as a socket in a numbered directory of the run
/// directory (MP-07), so the setup cannot point the gateway anywhere else, and only with an
/// identifier that is not root's (MP-06).
fn setLocal(rest: []const u8, locals: []mc.Local) void {
    var fields = std.mem.splitScalar(u8, rest, '\t');
    const name = fields.next() orelse return;
    const sock = fields.next() orelse return;
    const uid = std.fmt.parseInt(u32, fields.next() orelse return, 10) catch return;
    if (uid == 0 or fields.next() != null or !sockInRunDir(sock)) return;
    for (locals) |*s| if (std.mem.eql(u8, s.name, name)) {
        s.endpoint = sock;
        s.peer_uid = uid;
    };
}

fn sockInRunDir(sock: []const u8) bool {
    const prefix = ms.run_dir ++ "/";
    const suffix = "/" ++ ms.sock_name;
    if (!std.mem.startsWith(u8, sock, prefix) or !std.mem.endsWith(u8, sock, suffix)) return false;
    if (sock.len <= prefix.len + suffix.len) return false;
    for (sock[prefix.len .. sock.len - suffix.len]) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "the setup gives the roles, the remainder, the content setting and the servers' sockets" {
    var locals = [_]mc.Local{
        .{ .name = "cpu-1", .kind = "llama.cpp" },
        .{ .name = "cpu-2", .kind = "llama.cpp" },
    };
    const bytes = "coder\nreviewer\tabcd\n=budget\t100\t200\n=content\n" ++
        "=local\tcpu-1\t/run/zmodel/9/server.sock\t200009\n" ++
        "=local\tnone\t/run/zmodel/10/server.sock\t200010\n";
    const s = parse(t.allocator, bytes, &locals) orelse return error.TestExpectedSetup;
    defer t.allocator.free(s.allowed);
    try t.expectEqual(@as(usize, 2), s.allowed.len);
    try t.expectEqualStrings("reviewer", s.allowed[1].role);
    try t.expectEqualStrings("abcd", s.allowed[1].pin);
    try t.expectEqual(@as(u64, 100), s.tokens);
    try t.expectEqual(@as(u64, 200), s.money);
    try t.expect(s.content);
    try t.expectEqualStrings("/run/zmodel/9/server.sock", locals[0].endpoint);
    try t.expectEqual(@as(u32, 200009), locals[0].peer_uid);
    // A server the daemon did not start has no endpoint; a line for an unknown name sets nothing.
    try t.expectEqualStrings("", locals[1].endpoint);
}

test "a `=local` socket that is not an absolute path of the run directory is ignored" {
    var locals = [_]mc.Local{.{ .name = "cpu-1", .kind = "llama.cpp" }};
    const good = "=local\tcpu-1\t/run/zmodel/9/server.sock";
    inline for (.{
        "=local\tcpu-1\trelative.sock\t7\n",
        "=local\tcpu-1\t/tmp/x.sock\t7\n",
        "=local\tcpu-1\t/run/zmodel/../keys/server.sock\t7\n",
        "=local\tcpu-1\n",
        good ++ "\n", // no identifier, root's, or not a number
        good ++ "\t0\n",
        good ++ "\tx\n",
    }) |line| {
        const s = parse(t.allocator, line, &locals) orelse return error.TestExpectedSetup;
        defer t.allocator.free(s.allowed);
        try t.expectEqualStrings("", locals[0].endpoint);
    }
}

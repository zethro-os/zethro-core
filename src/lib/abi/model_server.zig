//! The fixed shape of a server cell (08-models MP-03, MP-07, MP-08, MP-10; 02-cells sec. 15): the
//! paths and descriptors the daemon, the worker and the gateway agree on, the server's argument
//! vector, and the closed list of host options. Pure (OV-09).

const std = @import("std");

/// On the host: the parent of every server cell's socket directory, `<run_dir>/<server cell id>`,
/// owner `zcore` mode 0710 (MP-07, 11-packaging).
pub const run_dir = "/run/zmodel";
/// In the server cell: where its socket directory is bound (SV-02).
pub const cell_dir = "/run/zmodel";
/// The socket the server listens on, in its directory (MP-03).
pub const sock_name = "server.sock";
pub const cell_sock = cell_dir ++ "/" ++ sock_name;
/// The file a failed verification leaves in the socket directory (MP-09).
pub const unverified = "unverified";
/// The file the worker leaves when a built server cell ends by itself (MP-09, SV-03).
pub const ended = "ended";
/// The ELF interpreter of the runtime view, the only one a server cell may name (SV-01).
pub const interpreter = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
/// The server cell's descriptors (SV-03): the model, and the executable it runs.
pub const model_fd = 3;
pub const exe_fd = 4;
pub const model_path = "/proc/self/fd/3";
pub const exe_path = "/proc/self/fd/4";
/// The worker's exit status when a file does not hash to the configured value (SV-03).
pub const verify_failed: u8 = 52;
/// The most configured arguments (10-interfaces sec. 3).
pub const max_args = 64;

/// The host options of MP-10, each followed by one decimal value.
pub const options = [_][]const u8{ "--ctx-size", "--threads", "--threads-batch", "--batch-size", "--ubatch-size", "--parallel", "--n-gpu-layers" };

/// Null when `args` are pairs of a listed option and its decimal value (MP-10), else the reason.
pub fn argsCheck(args: []const []const u8) ?[]const u8 {
    if (args.len > max_args) return "a local server has at most 64 args";
    if (args.len % 2 != 0) return "a local server arg is an option and its value";
    var i: usize = 0;
    while (i < args.len) : (i += 2) {
        if (!listed(args[i])) return "a local server arg is not a listed host option (MP-10)";
        if (!decimal(args[i + 1])) return "a local server option takes a decimal value of 1 to 7 digits";
    }
    return null;
}

fn listed(opt: []const u8) bool {
    for (options) |o| if (std.mem.eql(u8, o, opt)) return true;
    return false;
}

fn decimal(v: []const u8) bool {
    if (v.len == 0 or v.len > 7) return false;
    for (v) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// The server's argument vector (MP-08): the executable's base name, the configured options, then
/// the model by its descriptor and the socket in the cell.
pub fn argv(arena: std.mem.Allocator, exe: []const u8, args: []const []const u8) ![]const [:0]const u8 {
    const v = try arena.alloc([:0]const u8, 1 + args.len + 4);
    v[0] = try arena.dupeSentinel(u8, std.fs.path.basename(exe), 0);
    for (args, 0..) |a, i| v[1 + i] = try arena.dupeSentinel(u8, a, 0);
    const tail = [_][:0]const u8{ "-m", model_path, "--host", cell_sock };
    @memcpy(v[1 + args.len ..], &tail);
    return v;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "the host options are pairs of a listed option and a decimal value (MP-10)" {
    try t.expect(argsCheck(&.{}) == null);
    try t.expect(argsCheck(&.{ "--ctx-size", "4096", "--threads", "4" }) == null);
    try t.expect(argsCheck(&.{ "--n-gpu-layers", "99", "--parallel", "2" }) == null);
    // A second model, a URL, a listener, a file: not on the list.
    try t.expect(argsCheck(&.{ "-m", "/srv/other.gguf" }) != null);
    try t.expect(argsCheck(&.{ "--model-url", "https://example.org/m.gguf" }) != null);
    try t.expect(argsCheck(&.{ "--host", "0.0.0.0" }) != null);
    try t.expect(argsCheck(&.{ "--port", "8080" }) != null);
    try t.expect(argsCheck(&.{ "--log-file", "/tmp/x" }) != null);
    // A listed option without its value, or with a value that is not decimal.
    try t.expect(argsCheck(&.{"--threads"}) != null);
    try t.expect(argsCheck(&.{ "--threads", "-1" }) != null);
    try t.expect(argsCheck(&.{ "--threads", "4x" }) != null);
    try t.expect(argsCheck(&.{ "--threads", "" }) != null);
    try t.expect(argsCheck(&.{ "--threads", "12345678" }) != null);
    // A value in the option position.
    try t.expect(argsCheck(&.{ "4", "--threads" }) != null);
}

test "the server's argument vector ends with the model descriptor and the cell's socket (MP-08)" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const v = try argv(arena.allocator(), "/opt/llama/bin/llama-server", &.{ "--ctx-size", "2048" });
    const want = [_][]const u8{ "llama-server", "--ctx-size", "2048", "-m", "/proc/self/fd/3", "--host", "/run/zmodel/server.sock" };
    try t.expectEqual(want.len, v.len);
    for (want, v) |w, g| try t.expectEqualStrings(w, g);
}

//! The gateway's host configuration `/etc/zcore/models.zon` (08-models sec. 5): the host currency,
//! the remote providers, the local servers, and the role-to-backend mapping. The gateway loads and
//! validates it at start; a configuration that does not validate stops the gateway with the reason
//! (the cell never influences it, so this is host-trusted input validated once, SC-01). Parsing is
//! `std.zon` into the typed shape, which already rejects an unknown or duplicate field; `validate`
//! then checks the closed sets, the HTTPS-only base URLs, and that every role's backend resolves.

const std = @import("std");

pub const ParseError = error{ Malformed, OutOfMemory };

/// The configuration and the provider key directory, fixed: the set-user-ID gateway takes no path
/// from the user that starts it, and the daemon reads the same configuration (11-packaging PK-05).
pub const path = "/etc/zcore/models.zon";
pub const keys_dir = "/var/lib/zmodel/keys";

/// Prices are integers: millionths of the host currency per million tokens, per token class
/// (08-models MB-04). Absent (null) is not zero: a role whose configuration lacks a price for a
/// class refuses calls, checked at call time (`model_budget.missingPrice`); a local model states 0.
pub const Price = struct {
    input: ?u64 = null,
    output: ?u64 = null,
    cache: ?u64 = null,
};

/// A remote provider: its name, its HTTPS base URL, and the file under the keys directory holding
/// its key (sec. 1). The key never appears here, only its file name.
pub const Provider = struct {
    name: []const u8,
    base_url: []const u8,
    key_file: []const u8,
    /// The authentication header the gateway injects with the key's value (e.g. `x-api-key` for the
    /// messages-format provider, `Authorization` for a bearer provider); the key file holds the
    /// exact header value (08-models MP-01). The cell never sends it (GW-02).
    auth_header: []const u8 = "Authorization",
};

/// A local server (08-models sec. 5, 6; 10-interfaces sec. 3): its name and kind, the executable
/// and the model file with their SHA-256 (verified before start, MP-08), the device, and an
/// argument vector of host options (MP-10). The daemon starts it as a server cell and names its
/// socket (MP-03, MP-07).
pub const Local = struct {
    name: []const u8,
    kind: []const u8,
    exe: []const u8 = "",
    exe_sha256: []const u8 = "",
    model: []const u8 = "",
    model_sha256: []const u8 = "",
    device: []const u8 = "cpu",
    args: []const []const u8 = &.{},
    /// The server cell's memory bound in bytes; 0 is the daemon's ceiling (MP-07).
    memory_max: u64 = 0,
    /// Set by the gateway from the daemon's `=local` setup line: the socket of the server cell, empty
    /// when the daemon started none (MP-07, MP-09). Refused in the configuration.
    endpoint: []const u8 = "",
    /// Set with `endpoint`: the host identifier that listens on the socket (MP-06).
    peer_uid: u32 = 0,
};

/// A role mapping: the role name, the backend (a provider or local server name), the model
/// identifier the gateway sends, the request `model` names that select this role, and the prices.
pub const Role = struct {
    role: []const u8,
    backend: []const u8,
    model_id: []const u8,
    names: []const []const u8,
    price: Price = .{},
};

pub const Config = struct {
    currency: []const u8,
    providers: []const Provider = &.{},
    local: []const Local = &.{},
    roles: []const Role = &.{},
};

const kinds = [_][]const u8{ "llama.cpp", "vllm" };
const devices = [_][]const u8{ "cpu", "intel-gpu" };

/// Parses the configuration source (NUL-terminated for `std.zon`). An unknown or duplicate field,
/// or a type mismatch, is `error.Malformed` (the gateway reports it and stops).
pub fn parse(gpa: std.mem.Allocator, arena: std.mem.Allocator, source: [:0]const u8) ParseError!Config {
    var diag: std.zon.parse.Diagnostics = undefined;
    return std.zon.parse.fromSlice(Config, .{ .gpa = gpa, .arena = arena, .source = source, .diagnostics = &diag }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => return error.Malformed,
    };
}

/// Semantic validation (08-models sec. 5, 6): the currency is a 3-letter ISO 4217 code; each
/// provider's base URL is HTTPS and its key file a bare name; each local server's kind and device
/// are in the closed sets, its files absolute with 64-hex-digit hashes and no socket named; each role's backend resolves to a provider or
/// local server, its model id and names are non-empty, and names and roles do not repeat. Returns a
/// reason on the first problem, or null when the configuration is valid.
/// The most local servers a gateway starts (10-interfaces sec. 3).
pub const max_local = 8;

pub fn validate(cfg: Config) ?[]const u8 {
    if (cfg.currency.len != 3 or !allUpper(cfg.currency)) return "currency must be a 3-letter ISO 4217 code";
    for (cfg.providers) |p| {
        if (p.name.len == 0) return "a provider needs a name";
        if (!std.mem.startsWith(u8, p.base_url, "https://") or p.base_url.len <= 8) return "a provider base_url must be https";
        if (p.key_file.len == 0 or std.mem.indexOfScalar(u8, p.key_file, '/') != null) return "a provider key_file must be a bare file name";
        if (p.auth_header.len == 0 or std.mem.indexOfAny(u8, p.auth_header, ":\r\n") != null) return "a provider auth_header must be a bare header name";
    }
    if (cfg.local.len > max_local) return "at most 8 local servers";
    // A repeated name would give two servers one socket and let a pin be checked against one
    // model while the other answers (MM-04): names are unique across providers and local servers.
    for (cfg.providers, 0..) |p, i| for (cfg.providers[i + 1 ..]) |q| if (std.mem.eql(u8, p.name, q.name)) return "a provider name repeats";
    for (cfg.local, 0..) |p, i| for (cfg.local[i + 1 ..]) |q| if (std.mem.eql(u8, p.name, q.name)) return "a local server name repeats";
    for (cfg.local) |s| {
        if (s.name.len == 0) return "a local server needs a name";
        for (cfg.providers) |p| if (std.mem.eql(u8, p.name, s.name)) return "a local server name collides with a provider name";
        if (!inSet(s.kind, &kinds)) return "a local server kind must be llama.cpp or vllm";
        if (!inSet(s.device, &devices)) return "a local server device must be cpu or intel-gpu";
        if (!isLdh(s.name)) return "a local server name is 1 to 64 letters, digits or hyphens (it names its socket)";
        if (s.endpoint.len != 0 or s.peer_uid != 0)
            return "a local server's socket is named by the gateway, not the configuration";
        if (!absolute(s.exe) or !absolute(s.model)) return "a local server's exe and model are absolute paths";
        if (!isHash(s.exe_sha256) or !isHash(s.model_sha256)) return "a local exe_sha256 and model_sha256 are 64 hex digits";
        if (@import("model_server.zig").argsCheck(s.args)) |why| return why; // MP-10
    }
    var seen_role: usize = 0;
    for (cfg.roles) |r| {
        if (r.role.len == 0) return "a role needs a name";
        if (!backendExists(cfg, r.backend)) return "a role backend names no provider or local server";
        if (r.model_id.len == 0) return "a role needs a model_id";
        if (r.names.len == 0) return "a role needs at least one accepted model name";
        for (cfg.roles[0..seen_role]) |q| if (std.mem.eql(u8, q.role, r.role)) return "a role name repeats";
        seen_role += 1;
    }
    // No two roles may accept the same request model name (the name selects one role, MM-02).
    for (cfg.roles, 0..) |r, i| for (r.names) |n| {
        for (cfg.roles[i + 1 ..]) |q| for (q.names) |m| if (std.mem.eql(u8, n, m)) return "a model name is accepted by two roles";
    };
    return null;
}

/// The memory bound of `s`'s server cell: its `memory_max`, or `ceiling` (the daemon's
/// `--server-mem-max`) when it sets none. Null when it sets one above the ceiling, which refuses
/// the configuration (MP-07).
pub fn memoryBound(s: Local, ceiling: u64) ?u64 {
    if (s.memory_max > ceiling) return null;
    return if (s.memory_max == 0) ceiling else s.memory_max;
}

/// The backend (provider or local server) for a role's `backend` name, with whether it is remote.
pub const Backend = union(enum) { provider: Provider, local: Local };

pub fn backendFor(cfg: Config, name: []const u8) ?Backend {
    for (cfg.providers) |p| if (std.mem.eql(u8, p.name, name)) return .{ .provider = p };
    for (cfg.local) |s| if (std.mem.eql(u8, s.name, name)) return .{ .local = s };
    return null;
}

/// The role whose accepted names include `model` (MM-02), or null. The gateway then checks the cell
/// holds a `model` capability for that role.
pub fn roleForName(cfg: Config, model: []const u8) ?Role {
    for (cfg.roles) |r| for (r.names) |n| if (std.mem.eql(u8, n, model)) return r;
    return null;
}

fn backendExists(cfg: Config, name: []const u8) bool {
    return backendFor(cfg, name) != null;
}

fn inSet(v: []const u8, set: []const []const u8) bool {
    for (set) |s| if (std.mem.eql(u8, v, s)) return true;
    return false;
}

fn allUpper(s: []const u8) bool {
    for (s) |c| if (c < 'A' or c > 'Z') return false;
    return true;
}

fn isHash(s: []const u8) bool {
    return s.len == 64 and allHex(s);
}

fn absolute(p: []const u8) bool {
    return p.len > 1 and p.len < 4096 and p[0] == '/' and std.mem.indexOfScalar(u8, p, 0) == null;
}

fn isLdh(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    for (s) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
    return true;
}

fn allHex(s: []const u8) bool {
    for (s) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F'))) return false;
    return true;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

fn load(arena: std.mem.Allocator, src: [:0]const u8) !Config {
    return parse(t.allocator, arena, src);
}

test "a valid configuration parses and validates, and maps names to roles and backends" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const src =
        \\.{
        \\    .currency = "USD",
        \\    .providers = .{ .{ .name = "msgs", .base_url = "https://api.example.com", .key_file = "msgs-key" } },
        \\    .local = .{ .{ .name = "local-cpu", .kind = "llama.cpp", .exe = "/opt/llama/llama-server", .exe_sha256 = "abababababababababababababababababababababababababababababababab", .model = "/srv/models/q.gguf", .model_sha256 = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", .device = "cpu", .args = .{ "--ctx-size", "4096" } } },
        \\    .roles = .{
        \\        .{ .role = "coder", .backend = "local-cpu", .model_id = "qwen", .names = .{"qwen-coder"}, .price = .{ .input = 0, .output = 0 } },
        \\        .{ .role = "planner", .backend = "msgs", .model_id = "big", .names = .{ "big-1", "big-2" }, .price = .{ .input = 3, .output = 15 } },
        \\    },
        \\}
    ;
    const cfg = try load(a.allocator(), src);
    try t.expect(validate(cfg) == null);
    try t.expectEqualStrings("coder", roleForName(cfg, "qwen-coder").?.role);
    try t.expectEqualStrings("planner", roleForName(cfg, "big-2").?.role);
    try t.expect(roleForName(cfg, "unknown") == null);
    try t.expect(backendFor(cfg, "local-cpu").? == .local);
    try t.expect(backendFor(cfg, "msgs").? == .provider);
}

test "validation rejects bad currency, non-https provider, unknown backend and repeated names" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const bad_cur = try load(a.allocator(), ".{ .currency = \"usd\" }");
    try t.expect(validate(bad_cur) != null);
    const http = try load(a.allocator(), ".{ .currency = \"USD\", .providers = .{ .{ .name = \"p\", .base_url = \"http://x\", .key_file = \"k\" } } }");
    try t.expect(validate(http) != null);
    const bad_be = try load(a.allocator(), ".{ .currency = \"USD\", .roles = .{ .{ .role = \"r\", .backend = \"nope\", .model_id = \"m\", .names = .{\"n\"} } } }");
    try t.expect(validate(bad_be) != null);
    const dup = try load(a.allocator(),
        \\.{ .currency = "USD",
        \\   .local = .{ .{ .name = "l", .kind = "llama.cpp", .exe = "/e", .exe_sha256 = "abababababababababababababababababababababababababababababababab", .model = "/m", .model_sha256 = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" } },
        \\   .roles = .{ .{ .role = "a", .backend = "l", .model_id = "m", .names = .{"shared"} },
        \\              .{ .role = "b", .backend = "l", .model_id = "m", .names = .{"shared"} } } }
    );
    try t.expect(validate(dup) != null);
}

test "an unknown field in the configuration is refused (allow-list)" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    try t.expectError(error.Malformed, load(a.allocator(), ".{ .currency = \"USD\", .bogus = 1 }"));
}

test "a local server is named by its files and their hashes, never by a socket (MP-07, MP-08)" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const h = "abababababababababababababababababababababababababababababababab";
    const ok = try load(a.allocator(), ".{ .currency = \"USD\", .local = .{ .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"" ++ h ++ "\", .model = \"/m\", .model_sha256 = \"" ++ h ++ "\" } } }");
    try t.expect(validate(ok) == null);
    const bad = [_][:0]const u8{
        // The configuration names no socket: the gateway does.
        ".{ .currency = \"USD\", .local = .{ .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"" ++ h ++ "\", .model = \"/m\", .model_sha256 = \"" ++ h ++ "\", .endpoint = \"/run/x.sock\" } } }",
        // Nor the identifier the server is taken for (MP-06).
        ".{ .currency = \"USD\", .local = .{ .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"" ++ h ++ "\", .model = \"/m\", .model_sha256 = \"" ++ h ++ "\", .peer_uid = 1000 } } }",
        // Every file and hash is required, paths absolute, hashes 64 hex digits.
        ".{ .currency = \"USD\", .local = .{ .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"/e\", .model = \"/m\", .model_sha256 = \"" ++ h ++ "\" } } }",
        ".{ .currency = \"USD\", .local = .{ .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"e\", .exe_sha256 = \"" ++ h ++ "\", .model = \"/m\", .model_sha256 = \"" ++ h ++ "\" } } }",
        ".{ .currency = \"USD\", .local = .{ .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"" ++ h ++ "\", .model = \"/m\", .model_sha256 = \"xyz\" } } }",
        // A name goes into the socket path: letters, digits and hyphens only.
        ".{ .currency = \"USD\", .local = .{ .{ .name = \"../l\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"" ++ h ++ "\", .model = \"/m\", .model_sha256 = \"" ++ h ++ "\" } } }",
    };
    for (bad) |src| try t.expect(validate(try load(a.allocator(), src)) != null);
}

test "a repeated server name and a ninth local server are refused" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const dup_local = ".{ .currency = \"USD\", .local = .{ .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"abababababababababababababababababababababababababababababababab\", .model = \"/m\", .model_sha256 = \"abababababababababababababababababababababababababababababababab\" }, .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"abababababababababababababababababababababababababababababababab\", .model = \"/m2\", .model_sha256 = \"abababababababababababababababababababababababababababababababab\" } } }";
    try t.expect(validate(try load(a.allocator(), dup_local)) != null);
    const dup_prov = ".{ .currency = \"USD\", .providers = .{ .{ .name = \"p\", .base_url = \"https://a\", .key_file = \"k\" }, .{ .name = \"p\", .base_url = \"https://b\", .key_file = \"k\" } } }";
    try t.expect(validate(try load(a.allocator(), dup_prov)) != null);
    var buf: [4096]u8 = undefined;
    var w: usize = 0;
    w += (try std.fmt.bufPrint(buf[w..], ".{{ .currency = \"USD\", .local = .{{ ", .{})).len;
    for (0..9) |i| w += (try std.fmt.bufPrint(buf[w..], ".{{ .name = \"l{d}\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"abababababababababababababababababababababababababababababababab\", .model = \"/m\", .model_sha256 = \"abababababababababababababababababababababababababababababababab\" }}, ", .{i})).len;
    w += (try std.fmt.bufPrint(buf[w..], "}} }}", .{})).len;
    buf[w] = 0;
    try t.expect(validate(try load(a.allocator(), buf[0..w :0])) != null);
}

test "a local server's args are the closed list of host options (MP-10)" {
    var a = std.heap.ArenaAllocator.init(t.allocator);
    defer a.deinit();
    const h = "abababababababababababababababababababababababababababababababab";
    const head = ".{ .currency = \"USD\", .local = .{ .{ .name = \"l\", .kind = \"llama.cpp\", .exe = \"/e\", .exe_sha256 = \"" ++ h ++ "\", .model = \"/m\", .model_sha256 = \"" ++ h ++ "\", .args = ";
    try t.expect(validate(try load(a.allocator(), head ++ ".{ \"--threads\", \"4\" } } } }")) == null);
    try t.expect(validate(try load(a.allocator(), head ++ ".{ \"-m\", \"/srv/other.gguf\" } } } }")) != null);
    try t.expect(validate(try load(a.allocator(), head ++ ".{ \"--port\", \"8080\" } } } }")) != null);
    try t.expect(validate(try load(a.allocator(), head ++ ".{\"--threads\"} } } }")) != null);
}

test "a server cell's memory bound is its own, the ceiling when unset, never above it (MP-07)" {
    const s = Local{ .name = "cpu-1", .kind = "llama.cpp" };
    try std.testing.expectEqual(@as(?u64, 1 << 30), memoryBound(s, 1 << 30));
    var b = s;
    b.memory_max = 1 << 29;
    try std.testing.expectEqual(@as(?u64, 1 << 29), memoryBound(b, 1 << 30));
    b.memory_max = (1 << 30) + 1;
    try std.testing.expectEqual(@as(?u64, null), memoryBound(b, 1 << 30));
}

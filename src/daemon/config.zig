//! The daemon's configuration and its argument-vector parser (ZC-03, no shell). The daemon takes
//! every setting from its argument vector; there is no configuration file and no environment
//! parsing in the product.

const std = @import("std");
const abi = @import("abi");
const l = std.os.linux;

/// The daemon's configuration, from its argument vector (ZC-03, no shell).
pub const Config = struct {
    worker_path: [:0]const u8,
    sock_path: [:0]const u8 = abi.daemon_sock,
    cgroup_name: []const u8 = "zcore",
    /// Under the unit: the tree is the unit's own delegated cgroup (11-packaging US-03).
    cgroup_delegated: bool = false,
    subid_base: u32 = 165536,
    zcore_host_id: u32 = 0,
    /// The group of the people who use `zc`, which the daemon's socket is given to (OV-05).
    client_gid: ?u32 = null,
    memory_max: u64 = 512 * 1024 * 1024,
    pids_max: u32 = 512,
    // The memory bound of each server cell (08-models MP-07): a model's weights are mapped into it.
    server_memory_max: u64 = 16 * 1024 * 1024 * 1024,
    ledger_dir: []const u8 = "/var/lib/zcore/ledger",
    keys_dir: []const u8 = "/var/lib/zcore/keys",
    // The cell directories (`<state_dir>/cells/<id>`, FV-02) and the blob store
    // (`<state_dir>/blobs`, LB-01) live here; it is the specification's `state_dir`.
    state_dir: [:0]const u8 = "/var/lib/zcore",
    // The host secret store (03-capabilities SE-01): one file per secret name, owner `zcore`,
    // mode 0600; the daemon reads a value by name to deliver it (R-SEC-05).
    secrets_dir: [:0]const u8 = "/var/lib/zcore/secrets",
    // The model gateway executable (08-models sec. 1), and the host configuration the daemon reads:
    // the file the gateway reads, which no option moves (11-packaging PK-05).
    zmodel_path: [:0]const u8 = "/usr/sbin/zmodel",
    models_conf: [:0]const u8 = abi.models_conf.path,
    // The most `sys.deny` lines one cell writes per one-second window (02-cells SF-05); calls
    // beyond it are counted into one summary line per window, so a storm of refused calls cannot
    // fill the ledger. 64 a second is far above what a working agent makes (it refuses only
    // escape attempts and probes) and bounds a storm to under 4,000 lines a minute.
    deny_lines: u32 = 64,
    // The most `exec` calls one cell makes per one-second window, beyond it refused, and the
    // ceiling of a profile's `exec_rate` (04-ledger LX-13).
    exec_rate: u32 = 1024,
    // The most cells of one run's tree, the top-level cell included (02-cells DL-15 step 5, DL-22).
    max_cells: u32 = 16,
    // The records of the daemon's trace ring (10-interfaces TT-01).
    trace_records: u32 = 1024,
};

/// What the unit's `LimitNOFILE` holds at fifteen descriptors a cell (DL-22).
const max_cells_bound = 512;

pub fn parse(args: []const [:0]const u8) !Config {
    var worker_path: ?[:0]const u8 = null;
    var cfg = Config{ .worker_path = undefined, .zcore_host_id = l.getuid() };
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--worker")) {
            worker_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, a, "--sock")) {
            cfg.sock_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, a, "--cgroup-delegated")) {
            cfg.cgroup_delegated = true;
        } else if (std.mem.eql(u8, a, "--cgroup-name")) {
            cfg.cgroup_name = try nextArg(args, &i);
        } else if (std.mem.eql(u8, a, "--subid-base")) {
            cfg.subid_base = try std.fmt.parseInt(u32, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--zcore-host-id")) {
            cfg.zcore_host_id = try std.fmt.parseInt(u32, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--client-gid")) {
            cfg.client_gid = try std.fmt.parseInt(u32, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--mem-max")) {
            cfg.memory_max = try std.fmt.parseInt(u64, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--server-mem-max")) {
            cfg.server_memory_max = try std.fmt.parseInt(u64, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--pids-max")) {
            cfg.pids_max = try std.fmt.parseInt(u32, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--ledger-dir")) {
            cfg.ledger_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, a, "--keys-dir")) {
            cfg.keys_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, a, "--state-dir")) {
            cfg.state_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, a, "--secrets-dir")) {
            cfg.secrets_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, a, "--zmodel")) {
            cfg.zmodel_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, a, "--max-cells")) {
            cfg.max_cells = try std.fmt.parseInt(u32, try nextArg(args, &i), 10);
            if (cfg.max_cells < 1 or cfg.max_cells > max_cells_bound) return error.Usage;
        } else if (std.mem.eql(u8, a, "--trace-records")) {
            cfg.trace_records = try std.fmt.parseInt(u32, try nextArg(args, &i), 10);
            const n = cfg.trace_records;
            if (n < abi.trace.records_min or n > abi.trace.records_max) return error.Usage;
        } else if (std.mem.eql(u8, a, "--deny-lines")) {
            cfg.deny_lines = try std.fmt.parseInt(u32, try nextArg(args, &i), 10);
            if (cfg.deny_lines == 0) return error.Usage;
        } else if (std.mem.eql(u8, a, "--exec-rate")) {
            cfg.exec_rate = try std.fmt.parseInt(u32, try nextArg(args, &i), 10);
            if (cfg.exec_rate < 1 or cfg.exec_rate > 65536) return error.Usage;
        } else return error.Usage;
    }
    cfg.worker_path = worker_path orelse return error.Usage;
    // The cgroup name is one path component under the mount, never a traversal out of it.
    if (cfg.cgroup_name.len == 0 or std.mem.indexOfScalar(u8, cfg.cgroup_name, '/') != null or
        std.mem.eql(u8, cfg.cgroup_name, "..")) return error.Usage;
    return cfg;
}

fn nextArg(args: []const [:0]const u8, i: *usize) ![:0]const u8 {
    i.* += 1;
    if (i.* >= args.len) return error.Usage;
    return args[i.*];
}

test "the sys.deny line limit has its default and is set by --deny-lines (SF-02)" {
    const base = [_][:0]const u8{ "zcored", "--worker", "/w" };
    try std.testing.expectEqual(@as(u32, 64), (try parse(&base)).deny_lines);
    const none = [_][:0]const u8{ "zcored", "--worker", "/w", "--deny-lines", "0" };
    try std.testing.expectError(error.Usage, parse(&none));
    try std.testing.expectEqual(@as(u32, 1024), (try parse(&base)).exec_rate);
    const rate = [_][:0]const u8{ "zcored", "--worker", "/w", "--exec-rate", "2048" };
    try std.testing.expectEqual(@as(u32, 2048), (try parse(&rate)).exec_rate);
    const stop = [_][:0]const u8{ "zcored", "--worker", "/w", "--exec-rate", "0" };
    try std.testing.expectError(error.Usage, parse(&stop));
    const far = [_][:0]const u8{ "zcored", "--worker", "/w", "--exec-rate", "65537" };
    try std.testing.expectError(error.Usage, parse(&far));
    const set = [_][:0]const u8{ "zcored", "--worker", "/w", "--deny-lines", "5" };
    try std.testing.expectEqual(@as(u32, 5), (try parse(&set)).deny_lines);
    const bad = [_][:0]const u8{ "zcored", "--worker", "/w", "--deny-lines", "-1" };
    try std.testing.expect(if (parse(&bad)) |_| false else |_| true); // refused, never wrapped
}

test "--cgroup-delegated selects the unit's own cgroup (11-packaging US-03)" {
    const base = [_][:0]const u8{ "zcored", "--worker", "/w" };
    try std.testing.expect(!(try parse(&base)).cgroup_delegated);
    const set = [_][:0]const u8{ "zcored", "--worker", "/w", "--cgroup-delegated" };
    try std.testing.expect((try parse(&set)).cgroup_delegated);
}

test {
    _ = @import("modelsconf.zig");
    _ = @import("spawncheck.zig");
    _ = @import("subwire.zig");
    _ = @import("profile_caps_test.zig");
    _ = @import("subcells.zig");
    _ = @import("readops.zig");
    _ = @import("readops_test.zig");
    _ = @import("ctlops_test.zig");
    _ = @import("cellsock_secret_test.zig");
    _ = @import("cellsock_hello_test.zig");
}

test "the trace ring's size is bounded (10-interfaces TT-01)" {
    for ([_][:0]const u8{ "16", "4096" }) |ok| {
        _ = try parse(&.{ "zcored", "--worker", "/w", "--trace-records", ok });
    }
    for ([_][:0]const u8{ "15", "4097" }) |bad| {
        const args = [_][:0]const u8{ "zcored", "--worker", "/w", "--trace-records", bad };
        try std.testing.expectError(error.Usage, parse(&args));
    }
}

test "the run's tree bound has its default and is set by --max-cells (DL-15)" {
    const base = [_][:0]const u8{ "zcored", "--worker", "/w" };
    try std.testing.expectEqual(@as(u32, 16), (try parse(&base)).max_cells);
    const set = [_][:0]const u8{ "zcored", "--worker", "/w", "--max-cells", "4" };
    try std.testing.expectEqual(@as(u32, 4), (try parse(&set)).max_cells);
    _ = try parse(&.{ "zcored", "--worker", "/w", "--max-cells", "512" });
    const over = [_][:0]const u8{ "zcored", "--worker", "/w", "--max-cells", "513" };
    try std.testing.expectError(error.Usage, parse(&over));
}

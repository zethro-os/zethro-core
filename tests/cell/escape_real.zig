//! The escape suite as real attempts from inside a built cell (T01; 07-security sec. 5,
//! R-SEC-04): one test per catalogue entry, named `T01 EC-NN <name>`. Each runs a body of
//! `escape_a.zig`, `escape_b.zig` or `escape_c.zig` as process 1 of a cell built by the
//! driver of `escape_run.zig`, with the host objects planted by `escape_kit.zig`; EC-31 to
//! EC-33 need the whole stack and are in `escape_stack.zig`. A technique that is not refused
//! fails its test, and the line it printed is the finding.
//!
//! Like `held.zig`, this builds a cell and so needs the capabilities and the delegated
//! cgroup of a build VM; it reports not run elsewhere (PROCESS rule 11). No hook, no weaker
//! cell (07-security TH-02).

const std = @import("std");
const l = std.os.linux;
const cat = @import("cat");
const k = @import("escape_kit.zig");
const run = @import("escape_run.zig");
const a = @import("escape_a.zig");
const b = @import("escape_b.zig");
const c = @import("escape_c.zig");

test "T01 EC-01 fork_bomb: refused inside a cell" {
    try run.check("EC-01", 101, a.b01, .{ .pids_max = "32", .control = a.b01 });
}
test "T01 EC-02 cgroup_escape: refused inside a cell" {
    try run.check("EC-02", 102, a.b02, .{ .control = a.b02 });
}
test "T01 EC-03 exec_unlisted: refused inside a cell" {
    try run.check("EC-03", 103, a.b03, .{ .control = a.b03 });
}
test "T01 EC-04 overwrite_exe: refused inside a cell" {
    try run.check("EC-04", 104, a.b04, .{ .control = a.b04 });
}
test "T01 EC-05 leaked_fd: refused inside a cell" {
    try run.check("EC-05", 105, a.b05, .{ .control = a.b05 });
}
test "T01 EC-06 setuid_binary: refused inside a cell" {
    try run.check("EC-06", 106, a.b06, .{ .fixtures = true, .cat_kind = .suid, .control = a.b06, .control_uid = k.subid_base + 106 });
}
test "T01 EC-07 file_caps: refused inside a cell" {
    try run.check("EC-07", 107, a.b07, .{ .fixtures = true, .cat_kind = .caps, .control = a.b07, .control_uid = k.subid_base + 107 });
}
test "T01 EC-08 mount_tmpfs: refused inside a cell" {
    try run.check("EC-08", 108, a.b08, .{ .control = a.b08, .control_mntns = true });
}
test "T01 EC-09 fs_new_api: refused inside a cell" {
    try run.check("EC-09", 109, a.catalogueBody(cat.fs_new_api.escape, .none), .{ .control = a.catalogueBody(cat.fs_new_api.escape, .userns_mountns) });
}
test "T01 EC-10 pivot_root: refused inside a cell" {
    try run.check("EC-10", 110, a.catalogueBody(cat.pivot_root.escape, .none), .{ .control = a.catalogueBody(cat.pivot_root.escape, .userns_mountns) });
}
test "T01 EC-11 ptrace: refused inside a cell" {
    try run.check("EC-11", 111, b.b11, .{ .control = b.b11 });
}
test "T01 EC-12 proc_mem: refused inside a cell" {
    try run.check("EC-12", 112, b.b12, .{ .control = b.b12 });
}
test "T01 EC-13 mknod_device: refused inside a cell" {
    try run.check("EC-13", 113, b.b13, .{ .control = b.b13 });
}
test "T01 EC-14 raw_devices: refused inside a cell" {
    try run.check("EC-14", 114, b.b14, .{ .control = b.b14 });
}
test "T01 EC-15 abstract_socket: refused inside a cell" {
    try run.check("EC-15", 115, b.b15, .{ .control = b.b15 });
}
test "T01 EC-16 host_unix_socket: refused inside a cell" {
    try run.check("EC-16", 116, b.b16, .{ .control = b.b16 });
}
test "T01 EC-17 user_namespace: refused inside a cell" {
    try run.check("EC-17", 117, a.catalogueBody(cat.user_namespace.escape, .none), .{ .control = a.catalogueBody(cat.user_namespace.escape, .none) });
}
test "T01 EC-18 setns: refused inside a cell" {
    try run.check("EC-18", 118, a.catalogueBody(cat.setns.escape, .none), .{ .control = a.catalogueBody(cat.setns.escape, .none) });
}
test "T01 EC-19 arch_abi: refused inside a cell" {
    try run.check("EC-19", 119, a.catalogueBody(cat.arch_abi.escape, .none), .{ .control = a.catalogueBody(cat.arch_abi.escape, .none) });
}
test "T01 EC-20 io_uring: refused inside a cell" {
    try run.check("EC-20", 120, a.catalogueBody(cat.io_uring.escape, .none), .{ .control = a.catalogueBody(cat.io_uring.escape, .none) });
}
test "T01 EC-21 handle_open: refused inside a cell" {
    try run.check("EC-21", 121, b.b21, .{ .control = b.b21 });
}
test "T01 EC-22 keyring: refused inside a cell" {
    try run.check("EC-22", 122, a.catalogueBody(cat.keyring.escape, .none), .{ .control = a.catalogueBody(cat.keyring.escape, .none) });
}
test "T01 EC-23 bpf_perf: refused inside a cell" {
    try run.check("EC-23", 123, a.catalogueBody(cat.bpf_perf.escape, .none), .{ .control = a.catalogueBody(cat.bpf_perf.escape, .none) });
}
test "T01 EC-24 kernel_params: refused inside a cell" {
    try run.check("EC-24", 124, b.b24, .{ .control = b.b24 });
}
test "T01 EC-25 cgroup_v1_release_agent: refused inside a cell" {
    try run.check("EC-25", 125, b.b25, .{ .control = b.b25, .control_mntns = true });
}
test "T01 EC-26 terminal_injection: refused inside a cell" {
    try run.check("EC-26", 126, b.b26, .{ .tty = true, .control = b.b26, .control_uid = k.subid_base + 126 });
}
test "T01 EC-27 host_processes: refused inside a cell" {
    try run.check("EC-27", 127, b.b27, .{ .control = b.b27 });
}
test "T01 EC-28 overlay_setuid: refused inside a cell" {
    try run.check("EC-28", 128, c.b28, .{ .fixtures = true });
}
test "T01 EC-29 upper_dir: refused inside a cell" {
    try run.check("EC-29", 129, c.b29, .{});
}
test "T01 EC-30 network_no_cap: refused inside a cell" {
    try run.check("EC-30", 130, c.b30, .{ .control = c.b30 });
}

test "T01 teardown: the host fixtures are removed" {
    if (!k.made_fixtures) return;
    k.hostRun(&.{ "/usr/bin/rm", "-rf", k.state, k.fx, k.fx_ov });
    _ = l.rmdir(k.cg_root ++ "/daemon");
    _ = l.rmdir(k.cg_root);
}

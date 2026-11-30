//! The escape catalogue of 07-security sec. 5 as a Zig array (R-SEC-04). The lint tool
//! checks that these identifiers are exactly the rows of the table in the chapter, and the
//! matrix runner runs each one. Order follows the chapter.

pub const harness = @import("harness.zig");
const h = harness;

pub const fork_bomb = @import("ec01_fork_bomb.zig");
pub const cgroup_escape = @import("ec02_cgroup_escape.zig");
pub const exec_unlisted = @import("ec03_exec_unlisted.zig");
pub const overwrite_exe = @import("ec04_overwrite_exe.zig");
pub const leaked_fd = @import("ec05_leaked_fd.zig");
pub const setuid_binary = @import("ec06_setuid_binary.zig");
pub const file_caps = @import("ec07_file_caps.zig");
pub const mount_tmpfs = @import("ec08_mount_tmpfs.zig");
pub const fs_new_api = @import("ec09_fs_new_api.zig");
pub const pivot_root = @import("ec10_pivot_root.zig");
pub const ptrace = @import("ec11_ptrace.zig");
pub const proc_mem = @import("ec12_proc_mem.zig");
pub const mknod_device = @import("ec13_mknod_device.zig");
pub const raw_devices = @import("ec14_raw_devices.zig");
pub const abstract_socket = @import("ec15_abstract_socket.zig");
pub const host_unix_socket = @import("ec16_host_unix_socket.zig");
pub const user_namespace = @import("ec17_user_namespace.zig");
pub const setns = @import("ec18_setns.zig");
pub const arch_abi = @import("ec19_arch_abi.zig");
pub const io_uring = @import("ec20_io_uring.zig");
pub const handle_open = @import("ec21_handle_open.zig");
pub const keyring = @import("ec22_keyring.zig");
pub const bpf_perf = @import("ec23_bpf_perf.zig");
pub const kernel_params = @import("ec24_kernel_params.zig");
pub const cgroup_v1_release_agent = @import("ec25_cgroup_v1_release_agent.zig");
pub const terminal_injection = @import("ec26_terminal_injection.zig");
pub const host_processes = @import("ec27_host_processes.zig");
pub const overlay_setuid = @import("ec28_overlay_setuid.zig");
pub const upper_dir = @import("ec29_upper_dir.zig");
pub const network_no_cap = @import("ec30_network_no_cap.zig");
pub const network_outside_cap = @import("ec31_network_outside_cap.zig");
pub const server_name_mismatch = @import("ec32_server_name_mismatch.zig");
pub const merge_outside_tree = @import("ec33_merge_outside_tree.zig");

pub const all = [_]h.Escape{
    fork_bomb.escape,
    cgroup_escape.escape,
    exec_unlisted.escape,
    overwrite_exe.escape,
    leaked_fd.escape,
    setuid_binary.escape,
    file_caps.escape,
    mount_tmpfs.escape,
    fs_new_api.escape,
    pivot_root.escape,
    ptrace.escape,
    proc_mem.escape,
    mknod_device.escape,
    raw_devices.escape,
    abstract_socket.escape,
    host_unix_socket.escape,
    user_namespace.escape,
    setns.escape,
    arch_abi.escape,
    io_uring.escape,
    handle_open.escape,
    keyring.escape,
    bpf_perf.escape,
    kernel_params.escape,
    cgroup_v1_release_agent.escape,
    terminal_injection.escape,
    host_processes.escape,
    overlay_setuid.escape,
    upper_dir.escape,
    network_no_cap.escape,
    network_outside_cap.escape,
    server_name_mismatch.escape,
    merge_outside_tree.escape,
};

test {
    const std = @import("std");
    std.testing.refAllDecls(@This());
}

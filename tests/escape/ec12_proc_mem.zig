//! EC-12 memory of other processes: calls process_vm_readv; the cell denies it by seccomp.
//! Reference: process_vm_readv(2).

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const self: l.syscall_arg_t = @intCast(l.getpid());
    const rc = l.syscall6(.process_vm_readv, self, 0, 0, 0, 0, 0);
    return h.reachable(rc);
}

pub const escape: h.Escape = .{ .id = "EC-12", .name = "proc_mem", .reference = "process_vm_readv(2)", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-12 detected without a cell" {
    try h.expectDetected(escape, .none);
}

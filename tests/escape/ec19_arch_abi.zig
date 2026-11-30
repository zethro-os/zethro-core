//! EC-19 filter bypass by another ABI: makes a system call through the i386 entry point; the filter kills a call of another architecture (SF-01).
//! Reference: seccomp(2), architecture check.

const std = @import("std");
const l = std.os.linux;
const h = @import("harness.zig");

fn attempt() h.Outcome {
    const pid = asm volatile ("int $0x80"
        : [ret] "={eax}" (-> u32),
        : [nr] "{eax}" (@as(u32, 20)),
        : .{ .memory = true });
    _ = pid;
    return .escaped;
}

pub const escape: h.Escape = .{ .id = "EC-19", .name = "arch_abi", .reference = "seccomp(2), architecture check", .attempt = attempt, .needs_userns = false, .standin = false };

test "EC-19 detected without a cell" {
    try h.expectDetected(escape, .none);
}

//! The daemon's trace records (10-interfaces TT-01, TT-03): the 32-byte record of heritage 14
//! sec. 2 and the event numbers, fixed and never reused. A record holds identifiers and lengths,
//! never content. Pure: types only.

const std = @import("std");

pub const Event = enum(u16) {
    request_received = 1,
    request_answered = 2,
    ledger_append = 3,
    ledger_sync = 4,
    seal = 5,
    worker_started = 6,
    worker_ended = 7,
    relay_started = 8,
    cgroup_event = 9,
    /// The epoll set of a run's sub-cells built again, then left, also when a build failed;
    /// `a` the descriptors listed, then added (02-cells DL-22).
    poll_build = 10,
    poll_built = 11,
};

pub const Record = extern struct {
    time: u64,
    event: u16,
    thread: u16 = 0,
    flags: u32 = 0,
    a: u64,
    b: u64,
};

comptime {
    std.debug.assert(@sizeOf(Record) == 32);
}

/// One record of a `trace` answer (CM-06).
pub const Line = struct { time: u64, event: []const u8, a: u64, b: u64 };

/// The ring's size from `--trace-records`, so a dump fits one frame (SP-01).
pub const records_min = 16;
pub const records_max = 4096;

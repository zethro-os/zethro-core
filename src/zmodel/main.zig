//! zmodel, the model gateway: serves and routes model calls under the budgets the daemon gives it
//! (01-overview sec. 2, 08-models). `--serve` runs the per-cell serve loop (`serve.zig`,
//! the cell listener + config and report pipes the daemon passes); `gateway.zig` is the
//! per-connection request handler.

const std = @import("std");
const gateway = @import("gateway.zig");
const serve = @import("serve.zig");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len >= 2 and std.mem.eql(u8, args[1], "--serve")) serve.run(args);
}

test {
    _ = gateway;
    _ = serve;
    _ = @import("gateway_test.zig");
    _ = @import("gateway_server_test.zig");
    _ = @import("hold.zig");
    _ = @import("report.zig");
    _ = @import("local.zig");
    _ = @import("local_test.zig");
    _ = @import("setup.zig");
    _ = @import("remote.zig");
}

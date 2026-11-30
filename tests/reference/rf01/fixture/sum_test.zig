//! The fixture's test of RF-01 (09-testing AG-09). It fails as committed.

const std = @import("std");
const sum = @import("sum.zig").sum;

test "sum adds two numbers" {
    try std.testing.expectEqual(@as(i32, 5), sum(2, 3));
}

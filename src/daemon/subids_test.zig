//! Tests of the subordinate range the package reserves for `zcore` (11-packaging MS-01).

const std = @import("std");
const t = std.testing;
const subids = @import("subids.zig");

test "with no entry the range starts at 2,147,483,648" {
    try t.expectEqual(@as(?u64, 2_147_483_648), subids.pick("", ""));
    try t.expectEqual(@as(?u64, 2_147_483_648), subids.pick("zc-test:100000:65536\n", "zc-test:100000:65536\n"));
}

test "a range taken in either file moves it to the next multiple of 65,536" {
    try t.expectEqual(@as(?u64, 2_147_549_184), subids.pick("a:2147483648:65536\n", ""));
    try t.expectEqual(@as(?u64, 2_147_549_184), subids.pick("", "b:2147483648:65536\n"));
    // An entry that only touches the range's last identifier still overlaps it.
    try t.expectEqual(@as(?u64, 2_147_549_184), subids.pick("c:2147549183:1\n", ""));
    // An entry ending just before the range does not.
    try t.expectEqual(@as(?u64, 2_147_483_648), subids.pick("d:2147418112:65536\n", ""));
}

test "an entry spanning several ranges is skipped whole" {
    try t.expectEqual(@as(?u64, 2_147_483_648 + 3 * 65536), subids.pick("e:2147500000:150000\n", ""));
}

test "comments, blank and malformed lines are ignored" {
    try t.expectEqual(@as(?u64, 2_147_483_648), subids.pick("# a:2147483648:65536\n\nbad\nf:x:1\ng:2147483648:0\n", ""));
}

test "no range below 4,294,901,760 is refused" {
    try t.expectEqual(@as(?u64, null), subids.pick("h:2147483648:2147418112\n", ""));
}

test "an entry whose end overflows covers to the top; one ending at the ceiling leaves none" {
    try t.expectEqual(@as(?u64, 2_147_483_648), subids.pick("i:18446744073709551000:1000\n", ""));
    try t.expectEqual(@as(?u64, null), subids.pick("j:2147483648:18446744073709551615\n", ""));
    try t.expectEqual(@as(?u64, 4_294_901_760 - 65536), subids.pick("k:2147483648:2147352576\n", ""));
    try t.expectEqual(@as(?u64, null), subids.pick("l:2147483648:2147418112\n", ""));
}

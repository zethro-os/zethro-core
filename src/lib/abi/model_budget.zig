//! The arithmetic of a model call's budget (08-models sec. 4): which price is absent (MB-04), the
//! reservation taken before a call (MB-01), the settlement after it (MB-02), and the remainder the
//! gateway's per-connection processes share (GW-03). Money is an integer count of millionths of the
//! host currency (TY-04); a price is millionths per million tokens, so an amount is
//! `tokens * price / 1_000_000`. A reservation rounds up, so it is never below the call's cost.
//! Pure functions and atomics only: the gateway places `Remainder` in its shared mapping.

const std = @import("std");
const mc = @import("models_conf.zig");
const mr = @import("model_req.zig");

/// A dimension that a reservation found short (BU-04): the gateway reports it and the daemon stops
/// the cell naming it (MB-03).
pub const Short = enum(u8) { none = 0, tokens = 1, money = 2 };

/// What a call holds from the budget until it settles.
pub const Reservation = struct {
    tokens: u64 = 0,
    money: u64 = 0,
    /// The usage a call that reports none settles at (MB-02): the reservation's own tokens.
    input: u64 = 0,
    output: u64 = 0,
};

/// The settled usage and its cost.
pub const Settled = struct { usage: mr.Usage, cost: u64, reported: bool };

/// The first token class the role's configuration gives no price for, or null (MB-04).
pub fn missingPrice(p: mc.Price) ?[]const u8 {
    if (p.input == null) return "input";
    if (p.output == null) return "output";
    if (p.cache == null) return "cache";
    return null;
}

/// The reservation for a request of `body_len` bytes asking for at most `max_tokens` (MB-01): the
/// body bytes bound the input tokens, priced at the higher of the input and cache prices. The
/// prices must all be present (checked first with `missingPrice`).
pub fn reserve(p: mc.Price, body_len: u64, max_tokens: u64) Reservation {
    const in_price = @max(p.input orelse 0, p.cache orelse 0);
    const scaled = body_len *| in_price +| max_tokens *| (p.output orelse 0);
    return .{ .tokens = body_len +| max_tokens, .money = ceilMillion(scaled), .input = body_len, .output = max_tokens };
}

/// The cost of `u` at the prices `p` (absent prices count as zero; `missingPrice` refused them).
pub fn cost(p: mc.Price, u: mr.Usage) u64 {
    const scaled = u.input *| (p.input orelse 0) +| u.output *| (p.output orelse 0) +| u.cache *| (p.cache orelse 0);
    return scaled / 1_000_000;
}

/// The settled usage's token count, every class charged (MB-02).
pub fn tokenCount(u: mr.Usage) u64 {
    return u.input +| u.output +| u.cache;
}

fn ceilMillion(v: u64) u64 {
    return v / 1_000_000 + @intFromBool(v % 1_000_000 != 0);
}

/// The settlement of a call (MB-02): the reported usage at its cost, or, when the response
/// reported none, the full reservation.
pub fn settle(p: mc.Price, r: Reservation, reported: ?mr.Usage) Settled {
    if (reported) |u| return .{ .usage = u, .cost = cost(p, u), .reported = true };
    return .{ .usage = .{ .input = r.input, .output = r.output }, .cost = r.money, .reported = false };
}

/// The remainder of the budget the cell's model capabilities draw from, shared by the gateway's
/// per-connection processes (GW-03). Tokens and money are taken one after the other, each with a
/// compare-and-swap; a shortfall in money returns the tokens, so a concurrent call may be refused
/// for an instant but the remainder is never overspent.
pub const Remainder = struct {
    tokens: std.atomic.Value(u64),
    money: std.atomic.Value(u64),

    pub fn init(tokens: u64, money: u64) Remainder {
        return .{ .tokens = .init(tokens), .money = .init(money) };
    }

    /// The first dimension already at zero, or `none` (MB-03: once a dimension is exhausted no new
    /// call starts, not even a zero reservation).
    pub fn empty(self: *Remainder) Short {
        if (self.tokens.load(.acquire) == 0) return .tokens;
        if (self.money.load(.acquire) == 0) return .money;
        return .none;
    }

    /// Takes `r` from the remainder, or names the dimension that is short and takes nothing.
    /// Which dimension could not cover `r` now, without taking anything: the check made before a
    /// call waits for a local server, so the take that follows the wait holds nothing during it.
    pub fn covers(self: *Remainder, r: Reservation) Short {
        if (self.tokens.load(.acquire) < r.tokens) return .tokens;
        if (self.money.load(.acquire) < r.money) return .money;
        return .none;
    }

    pub fn take(self: *Remainder, r: Reservation) Short {
        if (!takeOne(&self.tokens, r.tokens)) return .tokens;
        if (!takeOne(&self.money, r.money)) {
            _ = self.tokens.fetchAdd(r.tokens, .acq_rel);
            return .money;
        }
        return .none;
    }

    /// Settles a taken reservation to the settled amount: the unused part goes back; a settled
    /// amount above the reservation takes the excess, down to zero (the daemon, which charges the
    /// same amount, then stops the cell).
    pub fn give(self: *Remainder, r: Reservation, s: Settled) void {
        adjust(&self.tokens, r.tokens, tokenCount(s.usage));
        adjust(&self.money, r.money, s.cost);
    }
};

/// Takes `n` from `v` if it holds at least `n` (a compare-and-swap loop).
fn takeOne(v: *std.atomic.Value(u64), n: u64) bool {
    var cur = v.load(.acquire);
    while (true) {
        if (cur < n) return false;
        cur = v.cmpxchgWeak(cur, cur - n, .acq_rel, .acquire) orelse return true;
    }
}

/// Returns `held - used` to `v`, or takes `used - held` from it down to zero.
fn adjust(v: *std.atomic.Value(u64), held: u64, used: u64) void {
    if (used <= held) {
        _ = v.fetchAdd(held - used, .acq_rel);
        return;
    }
    const extra = used - held;
    var cur = v.load(.acquire);
    while (true) cur = v.cmpxchgWeak(cur, cur -| extra, .acq_rel, .acquire) orelse return;
}

// --- Tests ------------------------------------------------------------------------------

const t = std.testing;

test "an absent price is named, a zero price is not (MB-04)" {
    try t.expectEqualStrings("cache", missingPrice(.{ .input = 3, .output = 15 }).?);
    try t.expectEqualStrings("input", missingPrice(.{ .output = 1, .cache = 1 }).?);
    try t.expectEqualStrings("output", missingPrice(.{ .input = 0, .cache = 0 }).?);
    try t.expect(missingPrice(.{ .input = 0, .output = 0, .cache = 0 }) == null);
}

test "the reservation bounds input by the body bytes at the higher input price (MB-01)" {
    const r = reserve(.{ .input = 3_000_000, .output = 15_000_000, .cache = 3_750_000 }, 1000, 200);
    try t.expectEqual(@as(u64, 1200), r.tokens);
    try t.expectEqual(@as(u64, 1000 * 3_750_000 / 1_000_000 + 200 * 15), r.money);
    try t.expectEqual(@as(u64, 1000), r.input);
    try t.expectEqual(@as(u64, 200), r.output);
    // Rounds up: 1 token at 1 millionth per million tokens is a reservation of 1, never 0.
    try t.expectEqual(@as(u64, 1), reserve(.{ .input = 1, .output = 0, .cache = 0 }, 1, 0).money);
}

test "the settlement uses the reported usage, or the full reservation when none (MB-02)" {
    const p = mc.Price{ .input = 2_000_000, .output = 10_000_000, .cache = 1_000_000 };
    const r = reserve(p, 100, 50);
    const got = settle(p, r, .{ .input = 10, .output = 20, .cache = 4 });
    try t.expect(got.reported);
    try t.expectEqual(@as(u64, 10 * 2 + 20 * 10 + 4 * 1), got.cost);
    const none = settle(p, r, null);
    try t.expect(!none.reported);
    try t.expectEqual(@as(u64, 100), none.usage.input);
    try t.expectEqual(@as(u64, 50), none.usage.output);
    try t.expectEqual(r.money, none.cost);
}

test "the remainder refuses a reservation it cannot cover and returns the unused part" {
    var rem = Remainder.init(1000, 500);
    const big = Reservation{ .tokens = 1001, .money = 1 };
    try t.expectEqual(Short.tokens, rem.take(big));
    try t.expectEqual(@as(u64, 1000), rem.tokens.load(.monotonic));
    const rich = Reservation{ .tokens = 10, .money = 501 };
    try t.expectEqual(Short.money, rem.take(rich));
    try t.expectEqual(@as(u64, 1000), rem.tokens.load(.monotonic)); // tokens given back
    const r = Reservation{ .tokens = 300, .money = 200 };
    try t.expectEqual(Short.none, rem.take(r));
    try t.expectEqual(@as(u64, 700), rem.tokens.load(.monotonic));
    rem.give(r, .{ .usage = .{ .input = 50, .output = 50 }, .cost = 80, .reported = true });
    try t.expectEqual(@as(u64, 900), rem.tokens.load(.monotonic));
    try t.expectEqual(@as(u64, 420), rem.money.load(.monotonic));
    // A settlement above the reservation takes the excess, down to zero.
    try t.expectEqual(Short.none, rem.take(.{ .tokens = 100, .money = 10 }));
    rem.give(.{ .tokens = 100, .money = 10 }, .{ .usage = .{ .input = 5000 }, .cost = 9999, .reported = true });
    try t.expectEqual(@as(u64, 0), rem.tokens.load(.monotonic));
    try t.expectEqual(@as(u64, 0), rem.money.load(.monotonic));
}

test "covers tells the short dimension and takes nothing (MB-01, MP-09)" {
    var rem = Remainder.init(10, 100);
    try std.testing.expectEqual(Short.none, rem.covers(.{ .tokens = 10, .money = 100 }));
    try std.testing.expectEqual(Short.tokens, rem.covers(.{ .tokens = 11, .money = 1 }));
    try std.testing.expectEqual(Short.money, rem.covers(.{ .tokens = 1, .money = 101 }));
    try std.testing.expectEqual(@as(u64, 10), rem.tokens.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 100), rem.money.load(.monotonic));
}

//! A segment seal and its hybrid signature (04-ledger sec. 4). A seal closes a run of entries:
//! under a label that gives the format's version it names the host, the stream and segment, the first and last `seq`, the hash of the last entry
//! (`head`), the previous segment's seal hash, and the key pair that signed it, and carries an
//! Ed25519 and an ML-DSA-65 signature over those fields. A seal is valid only if BOTH signatures
//! verify (LS-02, R-LED-03): the classical signature guards against a future break of the
//! post-quantum scheme and the reverse. The algorithms are the standard library's (LS-03,
//! SC-07); no own cryptography is written.
//!
//! Pure: encoding and the signature primitives only, no I/O (OV-09). Key generation and storage
//! are the daemon's (host keys, sec. 6); this module signs and verifies with keys it is given.

const std = @import("std");

const Ed25519 = std.crypto.sign.Ed25519;
const MlDsa = std.crypto.sign.mldsa.MLDSA65;

pub const hash_len = 32;
pub const ed25519_len = Ed25519.Signature.encoded_length; // 64
pub const mldsa_len = MlDsa.Signature.encoded_length; // 3309
pub const seed_len = 32;

/// The public keys as bytes: the Ed25519 key then the ML-DSA-65 key, as recorded on the host
/// stream (a `host.key` entry), which a verifier holds to the keys it expects (LK-03, LV-03).
pub const ed25519_pub_len = Ed25519.PublicKey.encoded_length; // 32
pub const mldsa_pub_len = MlDsa.PublicKey.encoded_length; // 1952
pub const pub_bytes_len = ed25519_pub_len + mldsa_pub_len; // 1984

/// What every seal begins with: what is signed, and the format's version (sec. 4).
pub const label = "zcore-seal-v1\x00\x00\x00";
/// What a seal's hash is taken under, apart from an entry's (LS-02, LE-01).
const hash_prefix = "zcore-sealid-v1\x00";
pub const host_id_len = 16;
/// Release 0.9 has one key pair (LS-07).
pub const key_id: u32 = 1;

/// The bytes the signatures cover (sec. 4, "the fields above"): everything but the signatures.
const fields_at = label.len + host_id_len;
pub const signed_len = fields_at + 8 + 4 + 8 + 8 + hash_len + hash_len + 4; // 128
/// The whole seal on disk: the signed fields then the two signatures.
pub const seal_len = signed_len + ed25519_len + mldsa_len;

const zero_hash = std.mem.zeroes([hash_len]u8);

/// A segment seal (sec. 4). The signatures are filled by `sign` and left zero until then.
pub const Seal = struct {
    host: [host_id_len]u8,
    stream: u64,
    segment: u32,
    first: u64,
    last: u64,
    head: [hash_len]u8,
    previous: [hash_len]u8 = zero_hash,
    key: u32,
    ed25519: [ed25519_len]u8 = std.mem.zeroes([ed25519_len]u8),
    mldsa65: [mldsa_len]u8 = std.mem.zeroes([mldsa_len]u8),
};

pub const SealError = error{SealMalformed};

/// A host key pair, for signing a seal (sec. 6). One stored 32-byte seed is the secret; each
/// scheme's pair comes from a seed of its own derived from it (LK-05).
pub const Keys = struct {
    ed: Ed25519.KeyPair,
    ml: MlDsa.KeyPair,

    /// Derives both key pairs from a seed deterministically (no I/O; the daemon stores the seed).
    pub fn fromSeed(seed: [seed_len]u8) !Keys {
        return .{
            .ed = try Ed25519.KeyPair.generateDeterministic(derive(seed, "zcore ed25519 v1")),
            .ml = try MlDsa.KeyPair.generateDeterministic(derive(seed, "zcore ml-dsa-65 v1")),
        };
    }

    /// HMAC-SHA-256 under the stored seed of `purpose` (LK-05).
    fn derive(seed: [seed_len]u8, purpose: []const u8) [seed_len]u8 {
        var out: [seed_len]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&out, purpose, &seed);
        return out;
    }

    pub fn pub_keys(self: Keys) PubKeys {
        return .{ .ed = self.ed.public_key, .ml = self.ml.public_key };
    }
};

/// The public half, for verifying a seal (sec. 6).
pub const PubKeys = struct {
    ed: Ed25519.PublicKey,
    ml: MlDsa.PublicKey,
};

/// Serialises the public keys to the bytes a `host.key` entry records (sec. 6).
pub fn pubKeysToBytes(pk: PubKeys) [pub_bytes_len]u8 {
    var out: [pub_bytes_len]u8 = undefined;
    const eb = pk.ed.toBytes();
    @memcpy(out[0..ed25519_pub_len], &eb);
    const mb = pk.ml.toBytes();
    @memcpy(out[ed25519_pub_len..], &mb);
    return out;
}

/// Reconstructs the public keys from the bytes of a `host.key` entry or of the exported keys.
/// Fails if the bytes are short or not canonical keys.
pub fn pubKeysFromBytes(bytes: []const u8) !PubKeys {
    if (bytes.len < pub_bytes_len) return error.SealMalformed;
    var eb: [ed25519_pub_len]u8 = undefined;
    @memcpy(&eb, bytes[0..ed25519_pub_len]);
    var mb: [mldsa_pub_len]u8 = undefined;
    @memcpy(&mb, bytes[ed25519_pub_len..pub_bytes_len]);
    return .{ .ed = try Ed25519.PublicKey.fromBytes(eb), .ml = try MlDsa.PublicKey.fromBytes(mb) };
}

/// The host identifier: the first 16 bytes of SHA-256 over the two public keys (LK-03).
pub fn hostId(pk: PubKeys) [host_id_len]u8 {
    var digest: [hash_len]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&pubKeysToBytes(pk), &digest, .{});
    return digest[0..host_id_len].*;
}

/// Writes what both signatures cover into `buf`: the label, then the fields (little endian).
pub fn signedBytes(buf: *[signed_len]u8, s: Seal) void {
    @memcpy(buf[0..label.len], label);
    @memcpy(buf[label.len..fields_at], &s.host);
    const f = buf[fields_at..];
    std.mem.writeInt(u64, f[0..8], s.stream, .little);
    std.mem.writeInt(u32, f[8..12], s.segment, .little);
    std.mem.writeInt(u64, f[12..20], s.first, .little);
    std.mem.writeInt(u64, f[20..28], s.last, .little);
    @memcpy(f[28..60], &s.head);
    @memcpy(f[60..92], &s.previous);
    std.mem.writeInt(u32, f[92..96], s.key, .little);
}

/// Whether `bytes` end in a seal of this format, whole by its length and label: a segment that
/// does is sealed, whatever its entries now read as (LE-07, LV-01).
pub fn endsInSeal(bytes: []const u8) bool {
    return bytes.len >= seal_len and std.mem.startsWith(u8, bytes[bytes.len - seal_len ..], label);
}

/// Signs the seal with both schemes over its signed fields (LS-02), filling `ed25519`/`mldsa65`.
pub fn sign(s: *Seal, keys: Keys) !void {
    var sb: [signed_len]u8 = undefined;
    signedBytes(&sb, s.*);
    const esig = try keys.ed.sign(&sb, null);
    s.ed25519 = esig.toBytes();
    const msig = try keys.ml.sign(&sb, null);
    s.mldsa65 = msig.toBytes();
}

/// Whether both signatures of `s` verify against `pk` (LS-02): a seal is valid only if both do.
pub fn verify(s: Seal, pk: PubKeys) bool {
    var sb: [signed_len]u8 = undefined;
    signedBytes(&sb, s);
    const esig = Ed25519.Signature.fromBytes(s.ed25519);
    esig.verify(&sb, pk.ed) catch return false;
    const msig = MlDsa.Signature.fromBytes(s.mldsa65) catch return false;
    msig.verify(&sb, pk.ml) catch return false;
    return true;
}

/// Encodes a whole seal to `buf` (which must be `seal_len`): the signed fields then the two
/// signatures, in order (sec. 4).
pub fn encodeSeal(buf: *[seal_len]u8, s: Seal) void {
    signedBytes(buf[0..signed_len], s);
    @memcpy(buf[signed_len .. signed_len + ed25519_len], &s.ed25519);
    @memcpy(buf[signed_len + ed25519_len ..][0..mldsa_len], &s.mldsa65);
}

/// The hash of a seal (SHA-256 of a prefix of its own and its whole encoding, LS-02), carried
/// by the seal's host entry (LC-02) and by the next segment's seal as `previous`.
pub fn hashSeal(s: Seal) [hash_len]u8 {
    var buf: [seal_len]u8 = undefined;
    encodeSeal(&buf, s);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(hash_prefix);
    h.update(&buf);
    return h.finalResult();
}

/// Decodes a whole seal from `bytes` (must be exactly `seal_len`).
pub fn decodeSeal(bytes: []const u8) SealError!Seal {
    if (bytes.len != seal_len or !endsInSeal(bytes)) return error.SealMalformed;
    const f = bytes[fields_at..signed_len];
    var s: Seal = .{
        .host = bytes[label.len..fields_at].*,
        .stream = std.mem.readInt(u64, f[0..8], .little),
        .segment = std.mem.readInt(u32, f[8..12], .little),
        .first = std.mem.readInt(u64, f[12..20], .little),
        .last = std.mem.readInt(u64, f[20..28], .little),
        .head = f[28..60].*,
        .previous = f[60..92].*,
        .key = std.mem.readInt(u32, f[92..96], .little),
    };
    @memcpy(&s.ed25519, bytes[signed_len .. signed_len + ed25519_len]);
    @memcpy(&s.mldsa65, bytes[signed_len + ed25519_len ..][0..mldsa_len]);
    return s;
}

// --- Tests ------------------------------------------------------------------------------

const testing = std.testing;

fn sampleSeal() Seal {
    return .{ .host = @splat(0x44), .stream = 5, .segment = 0, .first = 0, .last = 41, .head = @as([hash_len]u8, @splat(0xaa)), .key = 1 };
}

test "a seal signs and verifies with both schemes, and fails if either is altered (LS-02)" {
    const keys = try Keys.fromSeed(@as([seed_len]u8, @splat(7)));
    const pk = keys.pub_keys();
    var s = sampleSeal();
    try sign(&s, keys);
    try testing.expect(verify(s, pk));

    // A changed signed field invalidates both signatures.
    var tampered = s;
    tampered.last = 42;
    try testing.expect(!verify(tampered, pk));

    // A flipped byte in the Ed25519 signature alone fails the hybrid check.
    var bad_ed = s;
    bad_ed.ed25519[0] ^= 0xff;
    try testing.expect(!verify(bad_ed, pk));

    // A flipped byte in the ML-DSA-65 signature alone fails it too.
    var bad_ml = s;
    bad_ml.mldsa65[0] ^= 0xff;
    try testing.expect(!verify(bad_ml, pk));

    // A different key pair does not verify this seal.
    const other = (try Keys.fromSeed(@as([seed_len]u8, @splat(9)))).pub_keys();
    try testing.expect(!verify(s, other));
}

test "a seal round-trips through its binary form" {
    const keys = try Keys.fromSeed(@as([seed_len]u8, @splat(3)));
    var s = sampleSeal();
    s.previous = @as([hash_len]u8, @splat(0xbb));
    try sign(&s, keys);
    var buf: [seal_len]u8 = undefined;
    encodeSeal(&buf, s);
    const got = try decodeSeal(&buf);
    try testing.expectEqual(s.stream, got.stream);
    try testing.expectEqual(s.last, got.last);
    try testing.expectEqualSlices(u8, &s.head, &got.head);
    try testing.expectEqualSlices(u8, &s.previous, &got.previous);
    try testing.expect(verify(got, keys.pub_keys()));
    try testing.expectError(error.SealMalformed, decodeSeal(buf[0 .. seal_len - 1]));
}

test "the signed bytes begin with the label and the host identifier (sec. 4)" {
    var buf: [signed_len]u8 = undefined;
    signedBytes(&buf, sampleSeal());
    try testing.expectEqual(@as(usize, 128), signed_len);
    try testing.expectEqualStrings("zcore-seal-v1\x00\x00\x00", buf[0..16]);
    try testing.expectEqualSlices(u8, &sampleSeal().host, buf[16..32]);
    var whole: [seal_len]u8 = undefined;
    encodeSeal(&whole, sampleSeal());
    whole[0] ^= 1; // another label is no seal of this format
    try testing.expectError(error.SealMalformed, decodeSeal(&whole));
}

test "each pair has a seed of its own, derived from the stored one (LK-05)" {
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
    const seed: [seed_len]u8 = @splat(7);
    const keys = try Keys.fromSeed(seed);
    var ed_seed: [seed_len]u8 = undefined;
    Hmac.create(&ed_seed, "zcore ed25519 v1", &seed);
    var ml_seed: [seed_len]u8 = undefined;
    Hmac.create(&ml_seed, "zcore ml-dsa-65 v1", &seed);
    const ed = try Ed25519.KeyPair.generateDeterministic(ed_seed);
    const ml = try MlDsa.KeyPair.generateDeterministic(ml_seed);
    const want = pubKeysToBytes(.{ .ed = ed.public_key, .ml = ml.public_key });
    try testing.expectEqualSlices(u8, &want, &pubKeysToBytes(keys.pub_keys()));
    const direct = try Ed25519.KeyPair.generateDeterministic(seed);
    try testing.expect(!std.mem.eql(u8, &direct.public_key.toBytes(), want[0..32]));
}

test "a seal's hash is taken under a prefix of its own (LS-02)" {
    var enc: [seal_len]u8 = undefined;
    encodeSeal(&enc, sampleSeal());
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zcore-sealid-v1\x00");
    h.update(&enc);
    try testing.expectEqualSlices(u8, &h.finalResult(), &hashSeal(sampleSeal()));
}

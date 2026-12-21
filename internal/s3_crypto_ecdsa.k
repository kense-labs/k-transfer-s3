namespace s3_crypto_ecdsa;
import std;
import .s3_modular;
import .s3_digest_sha2;
struct Point { x: s3_modular::Num = s3_modular::Num { .. }, y: s3_modular::Num = s3_modular::Num { .. }, z: s3_modular::Num = s3_modular::Num { .. } }
struct PublicKey { point: Point = Point { .. }, active: bool = false }
inline fn ecdsa_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid P-256 public key"; } if rc == 2 { return "unsupported algorithm"; } if rc == 3 { return "invalid signature encoding"; } return "signature mismatch"; }
inline fn prime() -> s3_modular::Field { return s3_modular::field("\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"); }
inline fn order() -> s3_modular::Field { return s3_modular::field("\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51"); }
inline fn base(f: const s3_modular::Field&) -> Point {
    return Point { x: s3_modular::enter(f, s3_modular::load("\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96")), y: s3_modular::enter(f, s3_modular::load("\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5")), z: f.one };
}
inline fn twice(f: const s3_modular::Field&, a: s3_modular::Num) -> s3_modular::Num { return s3_modular::add(f, a, a); }
inline fn square(f: const s3_modular::Field&, a: s3_modular::Num) -> s3_modular::Num { return s3_modular::mul(f, a, a); }
inline fn inverse(f: const s3_modular::Field&, a: s3_modular::Num) -> s3_modular::Num {
    let exp = s3_modular::sub_raw(f.modulus, s3_modular::small(2), 8); return s3_modular::power(f, a, exp, 256);
}
// Jacobian point doubling for a = -3.
fn double_point(f: const s3_modular::Field&, p: Point) -> Point {
    if s3_modular::zero(p.z, 8) || s3_modular::zero(p.y, 8) { return Point { .. }; }
    let delta = square(f, p.z); let gamma = square(f, p.y); let beta = s3_modular::mul(f, p.x, gamma);
    let factor = s3_modular::mul(f, s3_modular::sub(f, p.x, delta), s3_modular::add(f, p.x, delta));
    let alpha = s3_modular::add(f, twice(f, factor), factor);
    let four = twice(f, twice(f, beta)); let x = s3_modular::sub(f, square(f, alpha), twice(f, four));
    let z = twice(f, s3_modular::mul(f, p.y, p.z));
    let y = s3_modular::sub(f, s3_modular::mul(f, alpha, s3_modular::sub(f, four, x)), twice(f, twice(f, twice(f, square(f, gamma)))));
    return Point { x: x, y: y, z: z };
}
// The second operand has affine coordinates (z = 1).
fn plus(f: const s3_modular::Field&, p: Point, q: Point) -> Point {
    if s3_modular::zero(p.z, 8) { return q; }
    let zz = square(f, p.z);
    let h = s3_modular::sub(f, s3_modular::mul(f, q.x, zz), p.x);
    let r = s3_modular::sub(f, s3_modular::mul(f, q.y, s3_modular::mul(f, p.z, zz)), p.y);
    if s3_modular::zero(h, 8) { if s3_modular::zero(r, 8) { return double_point(f, p); } return Point { .. }; }
    let hh = square(f, h); let hhh = s3_modular::mul(f, h, hh); let v = s3_modular::mul(f, p.x, hh);
    let x = s3_modular::sub(f, s3_modular::sub(f, square(f, r), hhh), twice(f, v));
    let y = s3_modular::sub(f, s3_modular::mul(f, r, s3_modular::sub(f, v, x)), s3_modular::mul(f, p.y, hhh));
    return Point { x: x, y: y, z: s3_modular::mul(f, p.z, h) };
}
inline fn release(key: PublicKey&) { key = PublicKey { .. }; }
fn init(key: PublicKey&, encoded: const u8[:]) -> i64 {
    if encoded.len != 65 || encoded[0] != 4 { return 1; }
    let f = prime(); let x = s3_modular::load(encoded[1..33]); let y = s3_modular::load(encoded[33..]);
    if s3_modular::cmp(x, f.modulus, 8) >= 0 || s3_modular::cmp(y, f.modulus, 8) >= 0 { return 1; }
    let a = s3_modular::enter(f, x); let b = s3_modular::enter(f, y); let coef = s3_modular::enter(f, s3_modular::load("\x5a\xc6\x35\xd8\xaa\x3a\x93\xe7\xb3\xeb\xbd\x55\x76\x98\x86\xbc\x65\x1d\x06\xb0\xcc\x53\xb0\xf6\x3b\xce\x3c\x3e\x27\xd2\x60\x4b"));
    let cube = s3_modular::mul(f, square(f, a), a); let rhs = s3_modular::add(f, s3_modular::sub(f, cube, s3_modular::add(f, twice(f, a), a)), coef);
    if s3_modular::cmp(square(f, b), rhs, 8) != 0 { return 1; }
    key = PublicKey { point: Point { x: a, y: b, z: f.one }, active: true }; return 0;
}
inline fn integer(s: const u8[:], p: i64&, value: s3_modular::Num&) -> bool {
    if s.len - p < 3 || s[p] != 2 { return false; } let size = s[p + 1] as i64; p += 2;
    if size < 1 || size > 33 || size > s.len - p || s[p] >= 128 { return false; }
    let end = p + size; if s[p] == 0 && size > 1 { if s[p + 1] < 128 { return false; } p += 1; }
    if end - p > 32 { return false; } value = s3_modular::load(s[p..end]); p = end; return true;
}
fn verify_ecdsa(key: const PublicKey&, algorithm: const u8[:], message: const u8[:], signature: const u8[:]) -> i64 {
    if !key.active { return 1; }
    var r = s3_modular::Num { .. }; var s = s3_modular::Num { .. };
    if algorithm == "ES256" {
        if signature.len != 64 { return 3; } r = s3_modular::load(signature[0..32]); s = s3_modular::load(signature[32..]);
    } else if algorithm == "ECDSA-P256-SHA256-DER" {
        if signature.len < 8 || signature.len > 72 || signature[0] != 48 || signature[1] != signature.len - 2 { return 3; }
        var p = 2; if !integer(signature, p, r) || !integer(signature, p, s) || p != signature.len { return 3; }
    } else { return 2; }
    let n = order(); if s3_modular::zero(r, 8) || s3_modular::zero(s, 8) || s3_modular::cmp(r, n.modulus, 8) >= 0 || s3_modular::cmp(s, n.modulus, 8) >= 0 { return 3; }
    let hash = s3_digest_sha2::sha256(message); var z = s3_modular::load(hash);
    if s3_modular::cmp(z, n.modulus, 8) >= 0 { z = s3_modular::sub_raw(z, n.modulus, 8); }
    let w = inverse(n, s3_modular::enter(n, s)); let a = s3_modular::mul(n, w, z); let b = s3_modular::mul(n, w, r);
    let f = prime(); let g = base(f); var sum = Point { .. };
    for i in 256 {
        sum = double_point(f, sum); if s3_modular::bit(a, 255 - i) { sum = plus(f, sum, g); } if s3_modular::bit(b, 255 - i) { sum = plus(f, sum, key.point); }
    }
    if s3_modular::zero(sum.z, 8) { return 4; }
    var x = s3_modular::leave(f, s3_modular::mul(f, sum.x, inverse(f, square(f, sum.z))));
    if s3_modular::cmp(x, n.modulus, 8) >= 0 { x = s3_modular::sub_raw(x, n.modulus, 8); }
    return if s3_modular::cmp(x, r, 8) == 0 { 0 } else { 4 };
}

// RFC 6979 section 3.2 with qlen = hlen = 256.
fn mac256(key: const u8[:], data: const u8[:]) -> u8[32] {
    assert(key.len == 32);
    var inner: u8[64] = [54; 64];
    var outer: u8[64] = [92; 64];
    for i in 32 { inner[i] ^= key[i]; outer[i] ^= key[i]; }
    var h = s3_digest_sha2::sha256_init();
    s3_digest_sha2::sha256_update(h, inner);
    s3_digest_sha2::sha256_update(h, data);
    let mid = s3_digest_sha2::sha256_final(h);
    var g = s3_digest_sha2::sha256_init();
    s3_digest_sha2::sha256_update(g, outer);
    s3_digest_sha2::sha256_update(g, mid);
    return s3_digest_sha2::sha256_final(g);
}
inline fn reduce_order(n: const s3_modular::Field&, x: s3_modular::Num) -> s3_modular::Num {
    if s3_modular::cmp(x, n.modulus, 8) >= 0 { return s3_modular::sub_raw(x, n.modulus, 8); }
    return x;
}
fn select_num(a: s3_modular::Num, b: s3_modular::Num, mask: u64) -> s3_modular::Num {
    var out = a;
    for i in 8 { out.w[i] ^= (a.w[i] ^ b.w[i]) & mask; }
    return out;
}
fn times_base(f: const s3_modular::Field&, scalar: s3_modular::Num) -> Point {
    let generator = base(f);
    var p = Point { .. };
    for j in 256 {
        let bit = 255 - j;
        let mask = ((scalar.w[bit / 32] >> (bit % 32)) & 1) * s3_modular::MASK;
        let doubled = double_point(f, p);
        let added = plus(f, doubled, generator);
        p = Point { select_num(doubled.x, added.x, mask), select_num(doubled.y, added.y, mask), select_num(doubled.z, added.z, mask) };
    }
    return p;
}
fn der_int(bytes: const u8[:], out: u8[>..]&) {
    var first = 0;
    while first + 1 < bytes.len && bytes[first] == 0 { first += 1; }
    let padded = bytes[first] >= 128;
    out.push(2);
    out.push((bytes.len - first + (if padded { 1 } else { 0 })) as u8);
    if padded { out.push(0); }
    out.append(bytes[first..]);
}
fn sign_p256(secret: const u8[:], point: const u8[:], message: const u8[:], out: u8[>..]&) -> bool {
    if secret.len != 32 || point.len != 65 { return false; }
    let n = order();
    let d = s3_modular::load(secret);
    if s3_modular::zero(d, 8) || s3_modular::cmp(d, n.modulus, 8) >= 0 { return false; }
    var key = PublicKey { .. };
    if init(key, point) != 0 { return false; }
    let f = prime();
    let pub = times_base(f, d);
    let zz = square(f, pub.z);
    let px = s3_modular::mul(f, key.point.x, zz);
    let py = s3_modular::mul(f, key.point.y, s3_modular::mul(f, zz, pub.z));
    if s3_modular::cmp(pub.x, px, 8) != 0 || s3_modular::cmp(pub.y, py, 8) != 0 { return false; }
    let digest = s3_digest_sha2::sha256(message);
    let z = reduce_order(n, s3_modular::load(digest));
    var input: u8[97] = [0; 97];
    s3_modular::store(z, input[65..]);
    var v: u8[32] = [1; 32];
    var k: u8[32] = [0; 32];
    for i in 32 { input[33 + i] = secret[i]; }
    for step in 2 {
        for i in 32 { input[i] = v[i]; }
        input[32] = step as u8;
        k = mac256(k, input);
        v = mac256(k, v);
    }
    for attempt in 16 {
        v = mac256(k, v);
        let nonce = s3_modular::load(v);
        if !s3_modular::zero(nonce, 8) && s3_modular::cmp(nonce, n.modulus, 8) < 0 {
            let p = times_base(f, nonce);
            let x = s3_modular::leave(f, s3_modular::mul(f, p.x, inverse(f, square(f, p.z))));
            let r = reduce_order(n, x);
            let rd = s3_modular::mul(n, s3_modular::enter(n, r), d);
            let s = s3_modular::mul(n, inverse(n, s3_modular::enter(n, nonce)), s3_modular::add(n, z, rd));
            if !s3_modular::zero(r, 8) && !s3_modular::zero(s, 8) {
                var bytes: u8[32] = [0; 32];
                var body = str("");
                s3_modular::store(r, bytes);
                der_int(bytes, body);
                s3_modular::store(s, bytes);
                der_int(bytes, body);
                var sig = str("");
                sig.push(48); sig.push(body.len as u8); sig.append(body);
                if verify_ecdsa(key, "ECDSA-P256-SHA256-DER", message, sig) != 0 { return false; }
                out.append(sig);
                return true;
            }
        }
        for i in 32 { input[i] = v[i]; }
        input[32] = 0;
        k = mac256(k, input[..33]);
        v = mac256(k, v);
    }
    return false;
}

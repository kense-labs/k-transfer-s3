namespace transfer_s3;

import std;
import net;

struct Header { name: u8[..63] = "", value: u8[..511] = "" }
struct Headers { items: Header[32] = [Header { .. }; 32], n: i64 = 0 }
fn lower(c: u8) -> u8 { return if c >= 'A' && c <= 'Z' { c + 32 } else { c }; }
fn lookup(h: Headers&, name: const u8[:]) -> i64 {
    for i in h.n { if h.items[i].name.len != name.len { continue; }
        var match_name = true; for j in name.len { if lower(name[j]) != lower(h.items[i].name[j]) { match_name = false; } }
        if match_name { return i; } } return -1;
}
fn set_header(h: Headers&, name: const u8[:], v: const u8[:]) -> bool {
    if name.len == 0 || name.len > 63 || v.len > 511 { return false; }
    for c in name { if !((c >= 48 && c <= 57) || (lower(c) >= 97 && lower(c) <= 122) || contains("!#$%&'*+-.^_|~", c) || c == 96) { return false; } }
    for c in v { if (c < 32 && c != 9) || c == 127 { return false; } }
    var id = lookup(h, name); if id < 0 { if h.n >= 32 { return false; } id = h.n; h.n += 1; }
    h.items[id] = Header { name, trim(v) }; return true;
}

struct Message { line: u8[..511] = "", headers: Headers = Headers { .. }, offset: i64 = 0, end: i64 = 0 }
fn parse_message(s: const u8[:], limit: i64, m: Message&) -> bool {
    let h = find(s, "\r\n\r\n"); if h < 0 || h > 16384 { return false; }
    var next = Message { .. }; var pos = 0; var size = 0;
    while pos < h {
        let line, rest, ok = split_once(s[pos..], "\r\n"); if !ok { return false; }
        if pos == 0 {
            if line.len > 511 || (!ends_with(line, " HTTP/1.1") && !starts_with(line, "HTTP/1.1 ")) { return false; }
            for c in line { if c < 32 || c > 126 { return false; } } next.line = line;
        } else {
            let name, v, found = split_once(line, ':');
            if !found || lookup(next.headers, name) >= 0 || !set_header(next.headers, name, v) { return false; } }
        pos += line.len + 2; }
    if lookup(next.headers, "Transfer-Encoding") >= 0 { return false; }
    let id = lookup(next.headers, "Content-Length");
    if id >= 0 { let value = next.headers.items[id].value[..]; if value.len == 0 || value.len > 18 { return false; }
        for c in value { if c < '0' || c > '9' { return false; } size = size * 10 + (c as i64) - 48; } }
    if size > limit || size > s.len - h - 4 { return false; }
    next.offset = h + 4; next.end = next.offset + size; m = next; return true;
}

fn safe_field(s: const u8[:]) -> bool {
    if s.len == 0 { return false; } for c in s { if c < 33 || c >= 127 { return false; } } return true;
}
fn request(sock: i64, method: const u8[:], host: const u8[:], path: const u8[:], headers: const u8[:], data: const u8[:], status: i64, out: u8[>..]&) -> bool {
    if !safe_field(host) || !safe_field(path) || !starts_with(path, "/") { return false; }
    let req = str(method, " ", path, " HTTP/1.1\r\nHost: ", host, "\r\nUser-Agent: kense\r\n", headers, "Content-Length: ", data.len, "\r\nConnection: close\r\n\r\n", data);
    if net::write(sock, req) != req.len { return false; }
    var buf: u8[>..] = []; var message = Message { .. };
    while buf.len < 1064964 {
        if net::read(sock, buf, 4096) <= 0 { return false; }
        if parse_message(buf, 1048576, message) {
            let want = str("HTTP/1.1 ", status, " ");
            if !starts_with(message.line[..], want) || message.end != buf.len || lookup(message.headers, "content-length") < 0 { return false; }
            out.append(buf[message.offset..]); return true; } }
    return false;
}

let SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: u32[8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ],
    buf:         u8[64] = [0; 64],
    buf_len:     i64    = 0,
    total_bytes: u64    = 0,
}

fn sha256_init() -> Sha256 {
    return Sha256 { .. };
}

fn sha256_block(st: Sha256&, blk: const u8[:]) {
    var w: u32[64] = [0; 64];
    for i in 16 {
        let j = i * 4;
        w[i] = ((blk[j] as u32) << 24) | ((blk[j + 1] as u32) << 16) |
               ((blk[j + 2] as u32) << 8) | blk[j + 3];
    }
    for i in 16..64 {
        let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = st.h[0];
    var b = st.h[1];
    var c = st.h[2];
    var d = st.h[3];
    var e = st.h[4];
    var f = st.h[5];
    var g = st.h[6];
    var h = st.h[7];
    for i in 64 {
        let S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let ch = (e & f) ^ ((~e) & g);
        let temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        let S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    st.h[0] = st.h[0] + a;
    st.h[1] = st.h[1] + b;
    st.h[2] = st.h[2] + c;
    st.h[3] = st.h[3] + d;
    st.h[4] = st.h[4] + e;
    st.h[5] = st.h[5] + f;
    st.h[6] = st.h[6] + g;
    st.h[7] = st.h[7] + h;
}

fn sha256_update(st: Sha256&, data: const u8[:]) {
    var pos: i64 = 0;
    st.total_bytes = st.total_bytes + (data.len as u64);
    if st.buf_len > 0 {
        let need = 64 - st.buf_len;
        let take = if data.len < need { data.len } else { need };
        for i in take { st.buf[st.buf_len + i] = data[i]; }
        st.buf_len += take;
        pos += take;
        if st.buf_len == 64 {
            sha256_block(st, st.buf[..]);
            st.buf_len = 0;
        }
    }
    while pos + 64 <= data.len {
        sha256_block(st, data[pos..pos + 64]);
        pos += 64;
    }
    while pos < data.len {
        st.buf[st.buf_len] = data[pos];
        st.buf_len += 1;
        pos += 1;
    }
}

fn sha256_final(st: Sha256&) -> u8[32] {
    let bits = st.total_bytes * 8;
    st.buf[st.buf_len] = 0x80;
    st.buf_len += 1;
    if st.buf_len > 56 {
        while st.buf_len < 64 {
            st.buf[st.buf_len] = 0;
            st.buf_len += 1;
        }
        sha256_block(st, st.buf[..]);
        st.buf_len = 0;
    }
    while st.buf_len < 56 {
        st.buf[st.buf_len] = 0;
        st.buf_len += 1;
    }
    for i in 8 {
        let shift = (7 - i) * 8;
        st.buf[56 + i] = ((bits >> (shift as u64)) & 0xFF) as! u8;
    }
    sha256_block(st, st.buf[..]);
    var out: u8[32] = [0; 32];
    for i in 8 {
        let v = st.h[i];
        out[i * 4] = ((v >> 24) & 0xFF) as! u8;
        out[i * 4 + 1] = ((v >> 16) & 0xFF) as! u8;
        out[i * 4 + 2] = ((v >> 8) & 0xFF) as! u8;
        out[i * 4 + 3] = (v & 0xFF) as! u8;
    }
    return out;
}

fn sha256(data: const u8[:]) -> u8[32] {
    var st = sha256_init();
    sha256_update(st, data);
    return sha256_final(st);
}

fn hex_encode(data: const u8[:], out: u8[>..]&) {
    let digits = "0123456789abcdef";
    for b in data {
        out.push(digits[(b >> 4) as i64]);
        out.push(digits[(b & 15) as i64]);
    }
}

fn sha256_hex(data: const u8[:]) -> u8[>..] {
    let digest = sha256(data);
    var out: u8[>..] = [];
    hex_encode(digest[..], out);
    return out;
}

fn confirm(body: const u8[:], digest: const u8[:], out: u8[>..]&) -> bool {
    if digest.len != 32 { return false; } let actual = sha256(body); var diff: u8 = 0;
    for j in 32 { diff |= digest[j] ^ actual[j]; } if diff == 0 { out.append(body); return true; } return false;
}
fn get_object(sock: i64, host: const u8[:], target: const u8[:], digest: const u8[:], out: u8[>..]&) -> bool {
    var b: u8[>..] = []; return request(sock, "GET", host, target, "", "", 200, b) && confirm(b, digest, out);
}

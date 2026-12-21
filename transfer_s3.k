namespace transfer_s3;

import std;
import net;
import os;
import .internal.s3_civil;
import .internal.s3_crypto_tls;

struct Header { name: u8[..63] = "", value: u8[..511] = "" }
struct Headers { items: Header[32] = [Header { .. }; 32], n: i64 = 0 }
fn lower(c: u8) -> u8 { return if c >= 'A' && c <= 'Z' { c + 32 } else { c }; }
fn lookup(h: Headers&, name: const u8[:]) -> i64 {
    for i in h.n {
        if h.items[i].name.len != name.len { continue; }
        var match_name = true;
        for j in name.len { if lower(name[j]) != lower(h.items[i].name[j]) { match_name = false; } }
        if match_name { return i; }
    }
    return -1;
}
fn set_header(h: Headers&, name: const u8[:], v: const u8[:]) -> bool {
    if name.len == 0 || name.len > 63 || v.len > 511 { return false; }
    for c in name { if !((c >= 48 && c <= 57) || (lower(c) >= 97 && lower(c) <= 122) || contains("!#$%&'*+-.^_|~", c) || c == 96) { return false; } }
    for c in v { if (c < 32 && c != 9) || c == 127 { return false; } }
    var id = lookup(h, name);
    if id < 0 { if h.n >= 32 { return false; } id = h.n; h.n += 1; }
    h.items[id] = Header { name, trim(v) };
    return true;
}

struct Message { line: u8[..511] = "", headers: Headers = Headers { .. }, offset: i64 = 0, end: i64 = 0 }
fn parse_message(s: const u8[:], limit: i64, m: Message&) -> bool {
    let h = find(s, "\r\n\r\n"); if h < 0 || h > 16384 { return false; }
    var next = Message { .. }; var pos = 0; var size = 0;
    while pos < h {
        let line, rest, ok = split_once(s[pos..], "\r\n"); if !ok { return false; }
        if pos == 0 {
            if line.len > 511 || (!ends_with(line, " HTTP/1.1") && !starts_with(line, "HTTP/1.1 ")) { return false; }
            for c in line { if c < 32 || c > 126 { return false; } }
            next.line = line;
        } else {
            let name, v, found = split_once(line, ':');
            if !found || lookup(next.headers, name) >= 0 || !set_header(next.headers, name, v) { return false; }
        }
        pos += line.len + 2;
    }
    if lookup(next.headers, "Transfer-Encoding") >= 0 { return false; }
    let id = lookup(next.headers, "Content-Length");
    if id >= 0 {
        let value = next.headers.items[id].value[..];
        if value.len == 0 || value.len > 18 { return false; }
        for c in value { if c < '0' || c > '9' { return false; } size = size * 10 + c - 48; }
    }
    if size > limit || size > s.len - h - 4 { return false; }
    next.offset = h + 4; next.end = next.offset + size; m = next; return true;
}

fn safe_field(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for c in s { if c < 33 || c >= 127 { return false; } }
    return true;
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
            out.append(buf[message.offset..]); return true;
        }
    }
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
    if blk.len < 64 { return; } var w: u32[64] = [0; 64];
    for i in 16 {
        let j = i * 4;
        w[i] = ((blk[j] as u32) << 24) | ((blk[j + 1] as u32) << 16) |
               ((blk[j + 2] as u32) << 8) | blk[j + 3];
    }
    for i in 16..64 {
        let wm15 = w[(i - 15) & 63]; let s0 = rotr(wm15, 7) ^ rotr(wm15, 18) ^ (wm15 >> 3);
        let wm2 = w[(i - 2) & 63]; let s1 = rotr(wm2, 17) ^ rotr(wm2, 19) ^ (wm2 >> 10);
        w[i] = w[(i - 16) & 63] + s0 + w[(i - 7) & 63] + s1;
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
        st.buf[st.buf_len & 63] = data[pos];
        st.buf_len += 1;
        pos += 1;
    }
}

fn sha256_final(st: Sha256&) -> u8[32] {
    let bits = st.total_bytes * 8;
    st.buf[st.buf_len & 63] = 0x80;
    st.buf_len += 1;
    if st.buf_len > 56 {
        while st.buf_len < 64 {
            st.buf[st.buf_len & 63] = 0;
            st.buf_len += 1;
        }
        sha256_block(st, st.buf[..]);
        st.buf_len = 0;
    }
    while st.buf_len < 56 {
        st.buf[st.buf_len & 63] = 0;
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
        out.push(digits[b >> 4]);
        out.push(digits[b & 15]);
    }
}

fn sha256_hex(data: const u8[:]) -> u8[>..] {
    let digest = sha256(data);
    var out: u8[>..] = [];
    hex_encode(digest[..], out);
    return out;
}

fn confirm(body: const u8[:], digest: const u8[:], out: u8[>..]&) -> bool {
    if digest.len != 32 { return false; }
    let actual = sha256(body);
    var diff: u8 = 0;
    for j in 32 { diff |= digest[j] ^ actual[j]; }
    if diff == 0 { out.append(body); return true; }
    return false;
}
fn get_object(sock: i64, host: const u8[:], target: const u8[:], digest: const u8[:], out: u8[>..]&) -> bool {
    var b: u8[>..] = [];
    return request(sock, "GET", host, target, "", "", 200, b) && confirm(b, digest, out);
}

// --- AWS Signature V4 & S3 HTTP/1.1 + TLS 1.3 Client ---

struct S3Client {
    host:          u8[..253]   = "",
    port:          i32         = 443,
    server:        u8[..253]   = "",
    region:        u8[..63]    = "us-east-1",
    bucket:        u8[..63]    = "",
    access_key:    u8[..128]   = "",
    secret_key:    u8[..128]   = "",
    session_token: u8[..1024]  = "",
    trust:         u8[..16384] = "",
    secure:        bool        = true,
    dns_style:     bool        = false,
    timeout_ms:    i32         = 15000,
    now:           i64         = 0,
}

struct MetaEntry {
    name:  u8[..63]  = "",
    value: u8[..255] = "",
}

struct ObjectSummary {
    key:      u8[..1024] = "",
    size:     i64        = 0,
    modified: i64        = 0,
    etag:     u8[..128]  = "",
}

struct ObjectInfo {
    key:        u8[..1024] = "",
    size:       i64        = 0,
    modified:   i64        = 0,
    etag:       u8[..128]  = "",
    cluster_id: u8[..128]  = "",
    node_name:  u8[..128]  = "",
    token_hash: u8[..128]  = "",
}

fn hmac_sha256(key: const u8[:], data: const u8[:]) -> u8[32] {
    var k: u8[64] = [0; 64];
    if key.len > 64 {
        let d = sha256(key);
        for i in 32 { k[i] = d[i]; }
    } else {
        for i in key.len { k[i] = key[i]; }
    }
    var ipad: u8[64] = [0; 64];
    var opad: u8[64] = [0; 64];
    for i in 64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    var inner = sha256_init();
    sha256_update(inner, ipad[..]);
    sha256_update(inner, data);
    let mid = sha256_final(inner);
    var outer = sha256_init();
    sha256_update(outer, opad[..]);
    sha256_update(outer, mid[..]);
    return sha256_final(outer);
}

fn ascii_lower(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in s { out.push(lower(c)); }
    return out;
}

fn bytes_less(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn uri_encode(text: const u8[:], encode_slash: bool, out: u8[>..]&) {
    let upper = "0123456789ABCDEF";
    for c in text {
        let unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' || (!encode_slash && c == '/');
        if unreserved {
            out.push(c);
        } else {
            out.push('%');
            out.push(upper[c >> 4]);
            out.push(upper[c & 15]);
        }
    }
}

fn push_digits(out: u8[>..]&, v: i64, width: i64) {
    var buf: u8[8] = [48; 8];
    var x = v;
    for i in width {
        buf[width - 1 - i] = ((x % 10) + 48) as! u8;
        x /= 10;
    }
    for i in width { out.push(buf[i]); }
}

fn format_amz_date(unix_sec: i64, amz_date: u8[>..]&, short_date: u8[>..]&) -> bool {
    if unix_sec < 0 || unix_sec > 253402300799 { return false; }
    var d = s3_civil::Date { .. };
    if s3_civil::from_unix(unix_sec, d) != 0 { return false; }
    let tod = unix_sec % 86400;
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    var sdate: u8[>..] = [];
    push_digits(sdate, d.year, 4);
    push_digits(sdate, d.month, 2);
    push_digits(sdate, d.day, 2);
    var full = str(sdate, "T");
    push_digits(full, hh, 2);
    push_digits(full, mm, 2);
    push_digits(full, ss, 2);
    full.push('Z');
    short_date.append(sdate);
    amz_date.append(full);
    return true;
}

fn unix_to_tls_utc(unix_sec: i64) -> i64 {
    var amz: u8[>..] = [];
    var sd:  u8[>..] = [];
    if !format_amz_date(unix_sec, amz, sd) { return -1; }
    var utc: i64 = 0;
    for c in amz { if c >= '0' && c <= '9' { utc = utc * 10 + c - 48; } }
    return utc;
}

fn parse_fixed_u(s: const u8[:]) -> i64 {
    if s.len == 0 || s.len > 12 { return -1; }
    var n: i64 = 0;
    for c in s {
        if c < '0' || c > '9' { return -1; }
        n = n * 10 + c - 48;
    }
    return n;
}

fn parse_iso_utc(s: const u8[:]) -> i64 {
    if s.len < 20 || s.len > 30 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[s.len - 1] != 'Z' { return -1; }
    if s.len > 20 {
        if s[19] != '.' || s.len < 22 { return -1; }
        for i in 20..s.len - 1 { if s[i] < '0' || s[i] > '9' { return -1; } }
    }
    let y = parse_fixed_u(s[0..4]);
    let mo = parse_fixed_u(s[5..7]);
    let da = parse_fixed_u(s[8..10]);
    let hh = parse_fixed_u(s[11..13]);
    let mm = parse_fixed_u(s[14..16]);
    let ss = parse_fixed_u(s[17..19]);
    if y < 1970 || hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59 { return -1; }
    let base, ok = s3_civil::midnight_utc(s3_civil::Date { y, mo, da });
    if !ok || base < 0 { return -1; }
    return base + hh * 3600 + mm * 60 + ss;
}

fn parse_http_month(m: const u8[:]) -> i64 {
    let names = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    for i in 12 { if m == names[i] { return i + 1; } }
    return 0;
}

fn parse_http_date(s: const u8[:]) -> i64 {
    // IMF-fixdate: "Sun, 13 Dec 2026 01:55:00 GMT"
    if s.len != 29 || s[3] != ',' || s[4] != ' ' || s[7] != ' ' || s[11] != ' ' || s[16] != ' ' || s[19] != ':' || s[22] != ':' || s[25..] != " GMT" { return -1; }
    let da = parse_fixed_u(s[5..7]);
    let mo = parse_http_month(s[8..11]);
    let y = parse_fixed_u(s[12..16]);
    let hh = parse_fixed_u(s[17..19]);
    let mm = parse_fixed_u(s[20..22]);
    let ss = parse_fixed_u(s[23..25]);
    if y < 1970 || mo == 0 || hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59 { return -1; }
    let base, ok = s3_civil::midnight_utc(s3_civil::Date { y, mo, da });
    if !ok || base < 0 { return -1; }
    return base + hh * 3600 + mm * 60 + ss;
}

fn bucket_name_valid(bucket: const u8[:]) -> bool {
    if bucket.len < 3 || bucket.len > 63 { return false; }
    let first = bucket[0]; let last = bucket[bucket.len - 1];
    if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) { return false; }
    if !((last >= 'a' && last <= 'z') || (last >= '0' && last <= '9')) { return false; }
    var prev_dot = false;
    for c in bucket {
        if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') { return false; }
        if c == '.' && prev_dot { return false; }
        prev_dot = c == '.';
    }
    return true;
}

fn key_segment_valid(seg: const u8[:]) -> bool {
    if seg.len == 0 || seg == "." || seg == ".." { return false; }
    for c in seg { if c < 32 || c == 127 || c == '/' || c == '\\' { return false; } }
    return true;
}

fn key_valid(key: const u8[:]) -> bool {
    if key.len == 0 || key.len > 1024 || key[0] == '/' || ends_with(key, "/") { return false; }
    for part in split(key, '/') { if !key_segment_valid(part) { return false; } }
    return true;
}

fn folder_valid(folder: const u8[:]) -> bool {
    if folder.len == 0 { return true; }
    if folder.len > 1024 || folder[0] == '/' || ends_with(folder, "/") { return false; }
    for part in split(folder, '/') { if !key_segment_valid(part) { return false; } }
    return true;
}

fn normalize_folder(raw: const u8[:], out: u8[>..]&) -> bool {
    var start = 0; var end = raw.len;
    while start < end && raw[start] == '/' { start += 1; }
    while end > start && raw[end - 1] == '/' { end -= 1; }
    let clean = raw[start..end];
    if !folder_valid(clean) { return false; }
    out.append(clean);
    return true;
}

fn object_key(folder: const u8[:], name: const u8[:], out: u8[>..]&) -> bool {
    var clean = str("");
    if !normalize_folder(folder, clean) || !key_segment_valid(name) { return false; }
    let full = if clean.len > 0 { str(clean, "/", name) } else { str(name) };
    if full.len > 1024 { return false; }
    out.append(full);
    return true;
}

fn metadata_key(folder: const u8[:], name: const u8[:], out: u8[>..]&) -> bool {
    var clean = str("");
    if !normalize_folder(folder, clean) || !key_segment_valid(name) { return false; }
    let full = if clean.len > 0 { str(clean, "/.metadata/", name) } else { str(".metadata/", name) };
    if full.len > 1024 { return false; }
    out.append(full);
    return true;
}

fn is_metadata_key(key: const u8[:]) -> bool {
    if !key_valid(key) { return false; }
    var last_slash = -1;
    for i in key.len { if key[i] == '/' { last_slash = i; } }
    if last_slash < 0 { return false; }
    var prev_slash = -1;
    for i in last_slash { if key[i] == '/' { prev_slash = i; } }
    return key[prev_slash + 1..last_slash] == ".metadata";
}

fn folder_contains(folder: const u8[:], key: const u8[:]) -> bool {
    if !folder_valid(folder) || !key_valid(key) { return false; }
    if folder.len == 0 { return true; }
    return starts_with(key, str(folder, "/"));
}

// Matches K3s bucketLookupType: 1 = dns, 0 = path, -1 = invalid lookup mode.
fn bucket_lookup_dns(endpoint: const u8[:], mode: const u8[:]) -> i64 {
    if !safe_field(endpoint) || endpoint.len > 253 { return -1; }
    let m = ascii_lower(mode);
    if m[..] == "dns" { return 1; }
    if m[..] == "path" { return 0; }
    if m.len == 0 || m[..] == "auto" {
        let ep = ascii_lower(endpoint);
        return if find(ep, "aliyun") >= 0 { 1 } else { 0 };
    }
    return -1;
}

fn endpoint_target(c: const S3Client&, key: const u8[:], host_out: u8[>..]&, uri_out: u8[>..]&) -> bool {
    if !bucket_name_valid(c.bucket) || !safe_field(c.server) || c.port < 1 || c.port > 65535 { return false; }
    if key.len > 0 && !key_valid(key) { return false; }
    let default_port = if c.secure { 443 } else { 80 };
    var host = if c.dns_style { str(c.bucket, ".", c.server) } else { str(c.server) };
    if c.port != default_port { host.append(str(":", c.port)); }
    var raw_uri = str("/");
    if !c.dns_style {
        raw_uri.append(c.bucket);
        if key.len > 0 { raw_uri.push('/'); raw_uri.append(key); }
    } else if key.len > 0 {
        raw_uri.append(key);
    }
    var enc_uri: u8[>..] = [];
    uri_encode(raw_uri, false, enc_uri);
    if host.len > 255 || enc_uri.len > 2048 { return false; }
    host_out.append(host);
    uri_out.append(enc_uri);
    return true;
}

fn s3_method_valid(method: const u8[:]) -> bool {
    return method == "GET" || method == "HEAD" || method == "PUT" || method == "DELETE";
}

fn meta_name_valid(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 50 { return false; }
    for c in name {
        let lc = lower(c);
        if !((lc >= 'a' && lc <= 'z') || (lc >= '0' && lc <= '9') || lc == '-' || lc == '_') { return false; }
    }
    return true;
}

fn sigv4_build(
    method:          const u8[:],
    host_hdr:        const u8[:],
    canonical_uri:   const u8[:],
    canonical_query: const u8[:],
    region:          const u8[:],
    access_key:      const u8[:],
    secret_key:      const u8[:],
    session_token:   const u8[:],
    content_type:    const u8[:],
    payload_hash:    const u8[:],
    unix_sec:        i64,
    meta:            const MetaEntry[:],
    headers_out:     u8[>..]&,
    sig_out:         u8[>..]&,
) -> bool {
    if !s3_method_valid(method) || !safe_field(host_hdr) || !safe_field(canonical_uri) || !starts_with(canonical_uri, "/") { return false; }
    if !safe_field(region) || !safe_field(access_key) || secret_key.len == 0 || secret_key.len > 128 || payload_hash.len != 64 { return false; }
    for c in payload_hash { if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) { return false; } }
    for c in secret_key { if c < 32 || c >= 127 { return false; } }
    if session_token.len > 0 && !safe_field(session_token) { return false; }
    if content_type.len > 0 { for c in content_type { if c < 32 || c >= 127 { return false; } } }
    var amz_date:   u8[>..] = [];
    var short_date: u8[>..] = [];
    if !format_amz_date(unix_sec, amz_date, short_date) { return false; }

    var hs = Headers { .. };
    if !set_header(hs, "host", host_hdr) { return false; }
    if !set_header(hs, "x-amz-content-sha256", payload_hash) { return false; }
    if !set_header(hs, "x-amz-date", amz_date) { return false; }
    if content_type.len > 0 && !set_header(hs, "content-type", content_type) { return false; }
    if session_token.len > 0 && !set_header(hs, "x-amz-security-token", session_token) { return false; }
    for i in meta.len {
        if !meta_name_valid(meta[i].name) { return false; }
        let full_name = str("x-amz-meta-", ascii_lower(meta[i].name));
        if lookup(hs, full_name) >= 0 { return false; }
        if !set_header(hs, full_name, meta[i].value) { return false; }
    }

    // Insertion sort headers by lowercase name for AWS SigV4 canonical order.
    var order: i64[32] = [0; 32];
    for i in hs.n { order[i] = i; }
    for i in 1..hs.n {
        let cur = order[i];
        var j = i - 1;
        while j >= 0 && bytes_less(hs.items[cur].name[..], hs.items[order[j]].name[..]) {
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = cur;
    }

    var canonical_headers = str("");
    var signed_headers = str("");
    var wire_headers = str("");
    for idx in hs.n {
        let item = hs.items[order[idx]];
        canonical_headers.append(item.name);
        canonical_headers.push(':');
        canonical_headers.append(item.value);
        canonical_headers.push('\n');
        if idx > 0 { signed_headers.push(';'); }
        signed_headers.append(item.name);
        wire_headers.append(item.name);
        wire_headers.append(": ");
        wire_headers.append(item.value);
        wire_headers.append("\r\n");
    }

    let canon_req = str(method, "\n", canonical_uri, "\n", canonical_query, "\n", canonical_headers, "\n", signed_headers, "\n", payload_hash);
    let scope = str(short_date, "/", region, "/s3/aws4_request");
    let sts = str("AWS4-HMAC-SHA256\n", amz_date, "\n", scope, "\n", sha256_hex(canon_req));

    let k_date = hmac_sha256(str("AWS4", secret_key), short_date);
    let k_region = hmac_sha256(k_date[..], region);
    let k_service = hmac_sha256(k_region[..], "s3");
    let k_signing = hmac_sha256(k_service[..], "aws4_request");
    let sig_bytes = hmac_sha256(k_signing[..], sts);
    var sig_hex: u8[>..] = [];
    hex_encode(sig_bytes[..], sig_hex);

    wire_headers.append(str("authorization: AWS4-HMAC-SHA256 Credential=", access_key, "/", scope, ", SignedHeaders=", signed_headers, ", Signature=", sig_hex, "\r\n"));
    headers_out.append(wire_headers);
    sig_out.append(sig_hex);
    return true;
}

struct WireMeta {
    status:     i64       = 0,
    size:       i64       = 0,
    modified:   i64       = 0,
    etag:       u8[..128] = "",
    cluster_id: u8[..128] = "",
    node_name:  u8[..128] = "",
    token_hash: u8[..128] = "",
}

fn unquote_etag(raw: const u8[:], out: u8[..128]&) {
    var s = trim(raw);
    if s.len >= 2 && s[0] == '"' && s[s.len - 1] == '"' { s = s[1..s.len - 1]; }
    if s.len <= 128 { out = s; }
}

fn parse_s3_response(
    buf:      const u8[:],
    method:   const u8[:],
    limit:    i64,
    eof:      bool,
    body_out: u8[>..]&,
    meta_out: WireMeta&,
) -> i64 {
    // Returns: 1 = complete response parsed, 0 = need more bytes, -1 = protocol error, -2 = limit exceeded
    let h = find(buf, "\r\n\r\n");
    if h < 0 { return if buf.len > 16384 || eof { -1 } else { 0 }; }
    if h > 16384 { return -1; }
    let rows = split(buf[..h], "\r\n");
    if rows.len == 0 { return -1; }
    let fields = split(rows[0], ' ');
    if fields.len < 2 || !starts_with(fields[0], "HTTP/1.") { return -1; }
    let code, ok = parse_int(fields[1]);
    if !ok || code < 100 || code > 599 { return -1; }

    var cl: i64 = -1;
    var chunked = false;
    var meta = WireMeta { status: code, .. };
    for j in 1..rows.len {
        let k, v, found = split_once(rows[j], ':');
        if !found { return -1; }
        let lk = ascii_lower(trim(k));
        let tv = trim(v);
        if lk[..] == "content-length" {
            if cl >= 0 { return -1; }
            let n, good = parse_int(tv);
            if !good || n < 0 { return -1; }
            cl = n;
        } else if lk[..] == "transfer-encoding" {
            if chunked || ascii_lower(tv)[..] != "chunked" { return -1; }
            chunked = true;
        } else if lk[..] == "last-modified" {
            let ts = parse_http_date(tv);
            if ts >= 0 { meta.modified = ts; }
        } else if lk[..] == "etag" {
            unquote_etag(tv, meta.etag);
        } else if lk[..] == "x-amz-meta-k3s-cluster-id" && tv.len <= 128 {
            meta.cluster_id = tv;
        } else if lk[..] == "x-amz-meta-k3s-node-name" && tv.len <= 128 {
            meta.node_name = tv;
        } else if lk[..] == "x-amz-meta-k3s-token-hash" && tv.len <= 128 {
            meta.token_hash = tv;
        }
    }
    if chunked && cl >= 0 { return -1; }

    let offset = h + 4;
    if method == "HEAD" || code == 204 || code == 304 || (code >= 100 && code < 200) {
        if buf.len != offset { return -1; }
        if cl >= 0 { meta.size = cl; }
        meta_out = meta;
        return 1;
    }

    if chunked {
        var pos = offset;
        var decoded: u8[>..] = [];
        loop {
            let eol = find(buf[pos..], "\r\n");
            if eol < 0 { return if eof || buf.len - pos > 64 { -1 } else { 0 }; }
            var size_part = buf[pos..pos + eol];
            let semi = find(size_part, ";");
            if semi >= 0 { size_part = size_part[..semi]; }
            size_part = trim(size_part);
            if size_part.len == 0 || size_part.len > 8 { return -1; }
            var chunk_len: i64 = 0;
            for c in size_part {
                let digit = if c >= '0' && c <= '9' { c - 48 } else if c >= 'A' && c <= 'F' { c - 55 } else if c >= 'a' && c <= 'f' { c - 87 } else { -1 };
                if digit < 0 { return -1; }
                chunk_len = chunk_len * 16 + digit;
            }
            if chunk_len > limit - decoded.len { return -2; }
            pos += eol + 2;
            if chunk_len == 0 {
                let tail = buf[pos..];
                if tail.len < 2 { return if eof { -1 } else { 0 }; }
                if starts_with(tail, "\r\n") {
                    if tail.len != 2 { return -1; }
                } else {
                    let tr_end = find(tail, "\r\n\r\n");
                    if tr_end < 0 { return if eof || tail.len > 4096 { -1 } else { 0 }; }
                    if tr_end + 4 != tail.len { return -1; }
                }
                meta.size = decoded.len;
                body_out.append(decoded);
                meta_out = meta;
                return 1;
            }
            if buf.len - pos < chunk_len + 2 { return if eof { -1 } else { 0 }; }
            if buf[pos + chunk_len..pos + chunk_len + 2] != "\r\n" { return -1; }
            decoded.append(buf[pos..pos + chunk_len]);
            pos += chunk_len + 2;
        }
    }

    if cl >= 0 {
        if cl > limit { return -2; }
        let have = buf.len - offset;
        if have < cl { return if eof { -1 } else { 0 }; }
        if have != cl { return -1; }
        meta.size = cl;
        body_out.append(buf[offset..]);
        meta_out = meta;
        return 1;
    }

    let have = buf.len - offset;
    if have > limit { return -2; }
    if !eof { return 0; }
    meta.size = have;
    body_out.append(buf[offset..]);
    meta_out = meta;
    return 1;
}

fn s3_exchange(
    c:               const S3Client&,
    method:          const u8[:],
    key:             const u8[:],
    canonical_query: const u8[:],
    content_type:    const u8[:],
    payload:         const u8[:],
    meta:            const MetaEntry[:],
    limit:           i64,
    body_out:        u8[>..]&,
    meta_out:        WireMeta&,
) -> i64 {
    if c.timeout_ms <= 0 || limit < 0 || limit > 67108864 || payload.len > 67108864 { return -1; }
    if !safe_field(c.host) || !safe_field(c.server) { return -1; }
    var host_hdr:      u8[>..] = [];
    var canonical_uri: u8[>..] = [];
    if !endpoint_target(c, key, host_hdr, canonical_uri) { return -1; }
    let now = if c.now > 0 { c.now } else { time_ns() / 1000000000 };
    let payload_hash = sha256_hex(payload);
    var signed_hdrs: u8[>..] = [];
    var sig:         u8[>..] = [];
    if !sigv4_build(method, host_hdr, canonical_uri, canonical_query, c.region, c.access_key, c.secret_key, c.session_token, content_type, payload_hash, now, meta, signed_hdrs, sig) {
        return -1;
    }

    var target = str(canonical_uri);
    if canonical_query.len > 0 { target.push('?'); target.append(canonical_query); }
    var req = str(method, " ", target, " HTTP/1.1\r\n", signed_hdrs, "connection: close\r\n");
    if method == "PUT" || payload.len > 0 {
        req.append(str("content-length: ", payload.len, "\r\n"));
    }
    req.append("\r\n");

    let sock = net::connect_tcp(c.host, c.port, c.timeout_ms);
    if sock <= 0 { return -3; }
    defer net::close(sock);
    if !net::set_timeout(sock, c.timeout_ms, c.timeout_ms) { return -1; }

    var channel = s3_crypto_tls::Channel { .. };
    defer s3_crypto_tls::reset(channel);
    if c.secure {
        let tls_utc = unix_to_tls_utc(now);
        if tls_utc <= 0 || !s3_crypto_tls::handshake(sock, c.server, c.trust, tls_utc, channel) { return -7; }
        if !s3_crypto_tls::send_all(sock, channel, req) { return -1; }
        if payload.len > 0 && !s3_crypto_tls::send_all(sock, channel, payload) { return -1; }
    } else {
        if !net::write_all(sock, req) { return -1; }
        if payload.len > 0 && !net::write_all(sock, payload) { return -1; }
    }

    var buf: u8[>..] = [];
    let start = clock_ns();
    var eof = false;
    loop {
        var staged_body: u8[>..] = [];
        var staged_meta = WireMeta { .. };
        let parsed = parse_s3_response(buf, method, limit, eof, staged_body, staged_meta);
        if parsed == 1 {
            body_out.append(staged_body);
            meta_out = staged_meta;
            return staged_meta.status;
        }
        if parsed < 0 { return parsed; }
        if buf.len > limit + 131072 { return -2; }
        let left = c.timeout_ms - (clock_ns() - start) / 1000000;
        if left <= 0 || net::poll_read(sock, left as! i32) <= 0 { return -3; }
        if c.secure {
            let rc = s3_crypto_tls::receive_app(sock, channel, buf);
            if rc < 0 { return -1; }
            if rc == 0 { eof = true; }
        } else {
            let got = net::read(sock, buf, 16384);
            if got < 0 { return -1; }
            if got == 0 { eof = true; }
        }
    }
}

fn xml_unescape(s: const u8[:], out: u8[>..]&) -> bool {
    var i = 0;
    while i < s.len {
        if s[i] != '&' { out.push(s[i]); i += 1; continue; }
        let semi = find(s[i..], ";");
        if semi < 2 || semi > 10 { return false; }
        let ent = s[i + 1..i + semi];
        if ent == "amp" { out.push('&'); }
        else if ent == "lt" { out.push('<'); }
        else if ent == "gt" { out.push('>'); }
        else if ent == "quot" { out.push('"'); }
        else if ent == "apos" { out.push('\''); }
        else if starts_with(ent, "#x") || starts_with(ent, "#X") {
            var v: i64 = 0;
            for c in ent[2..] {
                let d = if c >= '0' && c <= '9' { c - 48 } else if c >= 'A' && c <= 'F' { c - 55 } else if c >= 'a' && c <= 'f' { c - 87 } else { -1 };
                if d < 0 { return false; }
                v = v * 16 + d;
            }
            if v < 9 || v > 126 { return false; }
            out.push(v as! u8);
        } else if starts_with(ent, "#") {
            let v = parse_fixed_u(ent[1..]);
            if v < 9 || v > 126 { return false; }
            out.push(v as! u8);
        } else {
            return false;
        }
        i += semi + 1;
    }
    return true;
}

fn xml_find_gt(s: const u8[:], start: i64) -> i64 {
    var quote: u8 = 0;
    var i = start;
    while i < s.len {
        let c = s[i];
        if quote != 0 {
            if c == quote { quote = 0; }
        } else if c == '"' || c == '\'' {
            quote = c;
        } else if c == '>' {
            return i;
        }
        i += 1;
    }
    return -1;
}

fn xml_tag_name(raw: const u8[:]) -> const u8[:] {
    var end = 0;
    while end < raw.len && raw[end] != ' ' && raw[end] != '\t' && raw[end] != '\r' && raw[end] != '\n' && raw[end] != '/' {
        end += 1;
    }
    let name = raw[..end];
    let colon = find(name, ":");
    return if colon >= 0 { name[colon + 1..] } else { name };
}

fn parse_list_v2_xml(xml: const u8[:], rows: ObjectSummary[>..]&, truncated: bool&, next_token: u8[>..]&) -> bool {
    var pos = 0;
    if xml.len >= 3 && xml[0] == 0xef && xml[1] == 0xbb && xml[2] == 0xbf { pos = 3; }
    while pos < xml.len && (xml[pos] == ' ' || xml[pos] == '\t' || xml[pos] == '\r' || xml[pos] == '\n') { pos += 1; }
    if starts_with(xml[pos..], "<?xml") {
        let end_pi = find(xml[pos..], "?>");
        if end_pi < 0 { return false; }
        pos += end_pi + 2;
    }

    var stack: u8[..63][16] = [""; 16];
    var depth = 0;
    var saw_root = false;
    var is_trunc = false;
    var saw_trunc = false;
    var token = str("");
    var staged: ObjectSummary[>..] = [];
    var cur = ObjectSummary { .. };
    var in_contents = false;
    var has_key = false;
    var has_size = false;
    var has_mod = false;
    var text_buf = str("");

    while pos < xml.len {
        if xml[pos] != '<' {
            var next_lt = pos;
            while next_lt < xml.len && xml[next_lt] != '<' { next_lt += 1; }
            if depth == 0 {
                if trim(xml[pos..next_lt]).len > 0 { return false; }
            } else {
                if text_buf.len + (next_lt - pos) > 4096 { return false; }
                text_buf.append(xml[pos..next_lt]);
            }
            pos = next_lt;
            continue;
        }
        let gt = xml_find_gt(xml, pos + 1);
        if gt < 0 || gt == pos + 1 { return false; }
        let inner = xml[pos + 1..gt];
        pos = gt + 1;
        if inner[0] == '?' || starts_with(inner, "!--") { return false; }
        let closing = inner[0] == '/';
        let self_closing = !closing && inner[inner.len - 1] == '/';
        let body = if closing { trim(inner[1..]) } else if self_closing { trim(inner[..inner.len - 1]) } else { trim(inner) };
        let name = xml_tag_name(body);
        if name.len == 0 || name.len > 63 { return false; }

        if closing {
            if depth == 0 || stack[depth - 1][..] != name { return false; }
            if depth == 2 && stack[0][..] == "ListBucketResult" {
                if name == "IsTruncated" {
                    let v = trim(text_buf);
                    if v == "true" { is_trunc = true; saw_trunc = true; }
                    else if v == "false" { is_trunc = false; saw_trunc = true; }
                    else { return false; }
                } else if name == "NextContinuationToken" {
                    var dec = str("");
                    if !xml_unescape(trim(text_buf), dec) || dec.len > 1024 { return false; }
                    token = copy(dec);
                } else if name == "Contents" {
                    if !in_contents || !has_key || !has_size || !has_mod || staged.len >= 4096 { return false; }
                    staged.push(cur);
                    in_contents = false;
                }
            } else if depth == 3 && in_contents && stack[1][..] == "Contents" {
                if name == "Key" {
                    var dec = str("");
                    if !xml_unescape(text_buf, dec) || !key_valid(dec) { return false; }
                    cur.key = dec;
                    has_key = true;
                } else if name == "Size" {
                    let n, ok = parse_int(trim(text_buf));
                    if !ok || n < 0 { return false; }
                    cur.size = n;
                    has_size = true;
                } else if name == "LastModified" {
                    let ts = parse_iso_utc(trim(text_buf));
                    if ts < 0 { return false; }
                    cur.modified = ts;
                    has_mod = true;
                } else if name == "ETag" {
                    var dec = str("");
                    if !xml_unescape(trim(text_buf), dec) { return false; }
                    unquote_etag(dec, cur.etag);
                }
            }
            depth -= 1;
            text_buf.clear();
        } else {
            if depth == 0 {
                if saw_root || name != "ListBucketResult" { return false; }
                saw_root = true;
            }
            if !self_closing {
                if depth >= 16 { return false; }
                stack[depth] = name;
                depth += 1;
                text_buf.clear();
                if depth == 2 && name == "Contents" {
                    cur = ObjectSummary { .. };
                    in_contents = true;
                    has_key = false;
                    has_size = false;
                    has_mod = false;
                }
            }
        }
    }

    if !saw_root || depth != 0 || !saw_trunc || (is_trunc && token.len == 0) { return false; }
    for i in staged.len { rows.push(staged[i]); }
    truncated = is_trunc;
    next_token.clear();
    if is_trunc { next_token.append(token); }
    return true;
}

fn bucket_exists(c: const S3Client&) -> i64 {
    var body: u8[>..] = [];
    var meta = WireMeta { .. };
    let code = s3_exchange(c, "HEAD", "", "", "", "", [], 65536, body, meta);
    if code == 200 { return 0; }
    return code;
}

fn put_object(
    c:            const S3Client&,
    key:          const u8[:],
    content_type: const u8[:],
    data:         const u8[:],
    meta:         const MetaEntry[:],
    etag_out:     u8[>..]&,
) -> i64 {
    if !key_valid(key) { return -1; }
    let ct = if content_type.len > 0 { content_type } else { "application/octet-stream" };
    var body: u8[>..] = [];
    var wm = WireMeta { .. };
    let code = s3_exchange(c, "PUT", key, "", ct, data, meta, 65536, body, wm);
    if code != 200 && code != 201 { return code; }
    etag_out.clear();
    etag_out.append(wm.etag);
    return 0;
}

fn head_object(c: const S3Client&, key: const u8[:], out: ObjectInfo&) -> i64 {
    if !key_valid(key) { return -1; }
    var body: u8[>..] = [];
    var wm = WireMeta { .. };
    let code = s3_exchange(c, "HEAD", key, "", "", "", [], 65536, body, wm);
    if code != 200 { return code; }
    out = ObjectInfo {
        key:        key, size: wm.size, modified: wm.modified, etag: wm.etag,
        cluster_id: wm.cluster_id, node_name: wm.node_name, token_hash: wm.token_hash,
    };
    return 0;
}

fn get_object_signed(c: const S3Client&, key: const u8[:], limit: i64, out: u8[>..]&, info_out: ObjectInfo&) -> i64 {
    if !key_valid(key) || limit < 1 || limit > 67108864 { return -1; }
    var body: u8[>..] = [];
    var wm = WireMeta { .. };
    let code = s3_exchange(c, "GET", key, "", "", "", [], limit, body, wm);
    if code != 200 { return code; }
    out.clear();
    out.append(body);
    info_out = ObjectInfo {
        key:        key, size: body.len, modified: wm.modified, etag: wm.etag,
        cluster_id: wm.cluster_id, node_name: wm.node_name, token_hash: wm.token_hash,
    };
    return 0;
}

fn delete_object(c: const S3Client&, key: const u8[:]) -> i64 {
    if !key_valid(key) { return -1; }
    var body: u8[>..] = [];
    var wm = WireMeta { .. };
    let code = s3_exchange(c, "DELETE", key, "", "", "", [], 65536, body, wm);
    if code == 204 || code == 200 { return 0; }
    return code;
}

fn list_objects_v2(c: const S3Client&, prefix: const u8[:], max_keys: i64, out: ObjectSummary[>..]&) -> i64 {
    if max_keys < 1 || max_keys > 1000 || prefix.len > 1024 { return -1; }
    for ch in prefix { if ch < 32 || ch == 127 || ch == '\\' { return -1; } }
    var staged: ObjectSummary[>..] = [];
    var cursor = str("");
    var seen: u8[..64][..64] = [];
    for page in 64 {
        // Canonical query order: continuation-token, list-type, max-keys, prefix.
        var query = str("");
        if cursor.len > 0 {
            query.append("continuation-token=");
            uri_encode(cursor, true, query);
            query.push('&');
        }
        query.append(str("list-type=2&max-keys=", max_keys));
        if prefix.len > 0 {
            query.append("&prefix=");
            uri_encode(prefix, true, query);
        }
        var body: u8[>..] = [];
        var wm = WireMeta { .. };
        let code = s3_exchange(c, "GET", "", query, "", "", [], 2097152, body, wm);
        if code != 200 { return code; }
        var truncated = false;
        var next_tok = str("");
        if !parse_list_v2_xml(body, staged, truncated, next_tok) { return -4; }
        if !truncated {
            out.clear();
            for i in staged.len { out.push(staged[i]); }
            return 0;
        }
        if staged.len >= 4096 { return -2; }
        let digest = sha256_hex(next_tok);
        for prior in seen { if prior[..] == digest[..] { return -4; } }
        seen.push(digest);
        cursor = copy(next_tok);
    }
    return -2;
}

// K3s SnapshotRetention planner: skips .metadata objects, sorts newest-first,
// returns indices of items beyond `retention` to prune.
fn retention_prune_plan(items: const ObjectSummary[:], retention: i64, out_indices: i64[>..]&) -> bool {
    if retention < 0 || items.len > 4096 { return false; }
    var keep: i64[>..] = [];
    for i in items.len {
        if !key_valid(items[i].key) || items[i].size < 0 || items[i].modified < 0 { return false; }
        if is_metadata_key(items[i].key) { continue; }
        keep.push(i);
    }
    if retention == 0 || keep.len <= retention {
        out_indices.clear();
        return true;
    }
    // Sort newest-first by modified timestamp, tie-breaking by key descending.
    for i in 1..keep.len {
        let cur = keep[i];
        var j = i - 1;
        while j >= 0 {
            let prev = keep[j];
            let newer = items[cur].modified > items[prev].modified || (items[cur].modified == items[prev].modified && bytes_less(items[prev].key[..], items[cur].key[..]));
            if !newer { break; }
            keep[j + 1] = prev;
            j -= 1;
        }
        keep[j + 1] = cur;
    }
    out_indices.clear();
    for i in retention..keep.len { out_indices.push(keep[i]); }
    return true;
}

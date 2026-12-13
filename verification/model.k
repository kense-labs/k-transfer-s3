import std;
import transfer_s3 from "..";
import net;

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    var idx = 0;
    // 0..256: preserve original 257 SHA-256 confirm observations.
    for i in 257 {
        var hash = transfer_s3::sha256("abc");
        if i > 0 { let j = i - 1; hash[j / 8] ^= (1 << (j % 8)) as u8; }
        var out: u8[>..] = [];
        let ok = transfer_s3::confirm("abc", hash, out);
        law(idx, i == 0, ok, if ok { out[..] == "abc" } else { out.len == 0 });
        idx += 1;
    }

    // 64 observations: folder_contains, is_metadata_key, object_key & metadata_key boundaries.
    let folders = ["", "prod", "a/b", "prod-old", "/bad", "a/../b", "a//b", "ok_1"];
    let keys = [
        "prod/snap-1",
        "prod-old/snap-1",
        "prod/.metadata/snap-1",
        "a/b/c/snap-2",
        "ok_1/snap-3",
        ".metadata/root-snap",
        "../escape",
        "bad//double",
    ];
    for fi in 8 {
        let f = folders[fi];
        let f_ok = fi != 4 && fi != 5 && fi != 6;
        for ki in 8 {
            let k = keys[ki];
            let k_ok = ki < 6;
            let expected = f_ok && k_ok && (fi == 0 || (fi == 1 && (ki == 0 || ki == 2)) || (fi == 2 && ki == 3) || (fi == 3 && ki == 1) || (fi == 7 && ki == 4));
            let actual = transfer_s3::folder_contains(f, k);
            let meta_ok = transfer_s3::is_metadata_key(k) == (ki == 2 || ki == 5);
            var joined = str("");
            let join_ok = transfer_s3::object_key(f, "snap", joined) == (fi != 5 && fi != 6);
            law(idx, expected, actual, meta_ok && join_ok);
            idx += 1;
        }
    }

    // 48 observations: bucket_lookup_dns and endpoint_target.
    let endpoints = ["s3.amazonaws.com", "oss-cn-hangzhou.aliyuncs.com", "127.0.0.1", "bad host"];
    let modes = ["", "auto", "path", "dns", "DNS", "unknown"];
    for ei in 4 {
        for mi in 6 {
            let ep_ok = ei < 3;
            let want_dns = if !ep_ok || mi == 5 { -1 } else if mi == 3 || mi == 4 { 1 } else if mi == 2 { 0 } else if ei == 1 { 1 } else { 0 };
            let got = transfer_s3::bucket_lookup_dns(endpoints[ei], modes[mi]);
            let expected = want_dns >= 0;
            let actual = got >= 0;
            let post = got == want_dns;
            law(idx, expected, actual, post);
            idx += 1;

            // Test endpoint_target for both path and dns style.
            let c = transfer_s3::S3Client {
                host:   "127.0.0.1", port: if mi % 2 == 0 { 443 } else { 33794 },
                server: endpoints[ei], bucket: if mi == 5 { "Bad_Bucket" } else { "k3s-snaps" },
                secure: true, dns_style: mi == 3 || mi == 4, ..
            };
            let k = if ei == 2 && mi == 4 { "../x" } else { "prod/snap 1" };
            var h_out = str("keep");
            var u_out = str("keep");
            let t_ok = transfer_s3::endpoint_target(c, k, h_out, u_out);
            let t_exp = ep_ok && mi != 5 && !(ei == 2 && mi == 4);
            let t_post = if t_ok {
                let port_suffix = mi % 2 != 0;
                let has_colon = find(h_out, ":33794") >= 0;
                let encoded_space = find(u_out, "snap%201") >= 0;
                has_colon == port_suffix && encoded_space
            } else {
                h_out[..] == "keep" && u_out[..] == "keep"
            };
            law(idx, t_exp, t_ok, t_post);
            idx += 1;
        }
    }

    // 64 observations: parse_s3_response framing & smuggling rejection.
    let methods = ["GET", "HEAD", "PUT", "DELETE"];
    let responses = [
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcd",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nabc",
    ];
    for mi in 4 {
        let is_head = mi == 1;
        for ri in 8 {
            for lim_i in 2 {
                let limit = if lim_i == 0 { 2 } else { 16 };
                var body = str("prev");
                var wm = transfer_s3::WireMeta { status: 77, .. };
                let rc = transfer_s3::parse_s3_response(responses[ri], methods[mi], limit, true, body, wm);
                let ok = rc == 1;
                var exp = false;
                if ri == 0 { exp = !is_head && limit >= 3; }
                else if ri == 1 { exp = is_head; }
                else if ri == 2 { exp = true; }
                else if ri == 3 { exp = !is_head && limit >= 3; }
                let post = if ok {
                    if is_head || ri == 2 { body[..] == "prev" } else { body[..] == "prevabc" && wm.size == 3 }
                } else {
                    body[..] == "prev" && wm.status == 77
                };
                law(idx, exp, ok, post);
                idx += 1;
            }
        }
    }

    // 64 observations: parse_list_v2_xml valid & malformed cases.
    let xml_cases = [
        "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
        "<?xml version=\"1.0\"?><ListBucketResult xmlns=\"urn:s3\"><IsTruncated>false</IsTruncated><Contents><Key>a/b</Key><Size>10</Size><LastModified>2026-12-13T01:55:00Z</LastModified><ETag>\"e\"</ETag></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t1</NextContinuationToken><Contents><Key>a&amp;b</Key><Size>0</Size><LastModified>2026-12-13T01:55:00.123Z</LastModified></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>",
        "<ListBucketResult><IsTruncated>maybe</IsTruncated></ListBucketResult>",
        "<OtherRoot><IsTruncated>false</IsTruncated></OtherRoot>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>../bad</Key><Size>1</Size><LastModified>2026-12-13T01:55:00Z</LastModified></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k</Key><Size>-5</Size><LastModified>2026-12-13T01:55:00Z</LastModified></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k</Key><Size>1</Size><LastModified>not-a-date</LastModified></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k</Key><Size>1</Size></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k</Key></ListBucketResult>",
        "<ListBucketResult><Contents><Key>k</Key><Size>1</Size><LastModified>2026-12-13T01:55:00Z</LastModified></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k</Key><Size>1</Size><LastModified>2026-12-13T01:55:00Z</LastModified><Owner><ID>o1</ID></Owner></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><CommonPrefixes/><Contents><Key>x/y</Key><Size>9</Size><LastModified>2026-12-13T01:55:00Z</LastModified></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken></NextContinuationToken></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k</Key><Size>1</Size><LastModified>2026-12-13T01:55:00Z</LastModified></Contents></ListBucketResult>trailing",
    ];
    for xi in 16 {
        for seed in 4 {
            var rows: transfer_s3::ObjectSummary[>..] = [];
            if seed % 2 == 1 { rows.push(transfer_s3::ObjectSummary { key: "existing", size: 1, modified: 1, etag: "" }); }
            let before = rows.len;
            var trunc = seed >= 2;
            let old_trunc = trunc;
            var tok = str("oldtok");
            let ok = transfer_s3::parse_list_v2_xml(xml_cases[xi], rows, trunc, tok);
            let exp = xi == 0 || xi == 1 || xi == 2 || xi == 12 || xi == 13;
            let post = if ok {
                let want_add = if xi == 0 { 0 } else { 1 };
                rows.len == before + want_add && trunc == (xi == 2) && (if xi == 2 { tok[..] == "t1" } else { tok.len == 0 })
            } else {
                rows.len == before && trunc == old_trunc && tok[..] == "oldtok"
            };
            law(idx, exp, ok, post);
            idx += 1;
        }
    }

    // 48 observations: sigv4_build validation and canonical determinism.
    let s_methods = ["GET", "PUT", "DELETE", "POST"];
    let s_hashes = [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "short",
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
    ];
    for mi in 4 {
        for hi in 3 {
            for vi in 4 {
                let sec = if vi == 1 { "" } else { "secret" };
                let ts = if vi == 2 { -1 } else { 1797126900 };
                let metas: transfer_s3::MetaEntry[2] = [
                    transfer_s3::MetaEntry { name: "k3s-node-name", value: "n1" },
                    transfer_s3::MetaEntry { name: if vi == 3 { "K3S-NODE-NAME" } else { "k3s-cluster-id" }, value: "c1" },
                ];
                var hdrs = str("stay");
                var sig = str("stay");
                let ok = transfer_s3::sigv4_build(s_methods[mi], "localhost:33794", "/b/k", "", "us-east-1", "ak", sec, "", "", s_hashes[hi], ts, metas[..], hdrs, sig);
                let exp = mi < 3 && hi == 0 && vi == 0;
                let post = if ok {
                    sig.len == 68 && find(hdrs, "x-amz-meta-k3s-cluster-id: c1\r\nx-amz-meta-k3s-node-name: n1\r\n") >= 0
                } else {
                    hdrs[..] == "stay" && sig[..] == "stay"
                };
                law(idx, exp, ok, post);
                idx += 1;
            }
        }
    }

    // 48 observations: retention_prune_plan across retention limits, metadata skipping, and bad items.
    for ret_i in 6 {
        let ret = ret_i - 1; // -1, 0, 1, 2, 3, 4
        for cfg in 8 {
            var items: transfer_s3::ObjectSummary[>..] = [];
            let bad_key = (cfg & 1) != 0;
            let has_meta = (cfg & 2) != 0;
            let tie_ts = (cfg & 4) != 0;
            items.push(transfer_s3::ObjectSummary { key: if bad_key { "../bad" } else { "p/a" }, size: 10, modified: 100, etag: "" });
            items.push(transfer_s3::ObjectSummary { key: "p/b", size: 10, modified: if tie_ts { 200 } else { 300 }, etag: "" });
            items.push(transfer_s3::ObjectSummary { key: "p/c", size: 10, modified: 200, etag: "" });
            if has_meta {
                items.push(transfer_s3::ObjectSummary { key: "p/.metadata/a", size: 4, modified: 10, etag: "" });
            }
            var drop: i64[>..] = [];
            drop.push(99);
            let ok = transfer_s3::retention_prune_plan(items, ret, drop);
            let exp = ret >= 0 && !bad_key;
            var post = true;
            if ok {
                let want_drop = if ret == 0 || ret >= 3 { 0 } else { 3 - ret };
                post = drop.len == want_drop;
                for d in drop { if d == 3 { post = false; } }
                if want_drop >= 1 { post = post && drop[drop.len - 1] == 0; }
                if want_drop == 2 { post = post && drop[0] == (if tie_ts { 1 } else { 2 }); }
            } else {
                post = drop.len == 1 && drop[0] == 99;
            }
            law(idx, exp, ok, post);
            idx += 1;
        }
    }
}

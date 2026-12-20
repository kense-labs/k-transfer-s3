import std;
import transfer_s3 from "..";
import net;
import os;

fn check_sigv4_vectors() {
    let empty_hash = transfer_s3::sha256_hex("");
    assert(empty_hash[..] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    var hdrs: u8[>..] = [];
    var sig:  u8[>..] = [];
    // 2013-05-24T00:00:00Z = 1369353600
    assert(transfer_s3::sigv4_build(
        "GET", "examplebucket.s3.amazonaws.com", "/test.txt", "",
        "us-east-1", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "", "", empty_hash, 1369353600, [], hdrs, sig,
    ));
    assert(sig[..] == "df548e2ce037944d03f3e68682813b093763996d597cf890ca3d9037fd231eb4");
    assert(find(hdrs, "authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=df548e2ce037944d03f3e68682813b093763996d597cf890ca3d9037fd231eb4\r\n") >= 0);

    // Vector 2: PUT with query, content-type, session token, and unsorted metadata headers.
    let body_hash = transfer_s3::sha256_hex("hello s3");
    assert(body_hash[..] == "f2ff189a4ef686231302becc266e6c8d5eee814b868d11631f7660073fc9b613");
    let metas: transfer_s3::MetaEntry[2] = [
        transfer_s3::MetaEntry { name: "K3S-Node-Name", value: "node1" },
        transfer_s3::MetaEntry { name: "k3s-cluster-id", value: "cid1" },
    ];
    hdrs.clear();
    sig.clear();
    // 2026-12-13T01:55:00Z = 1797126900
    assert(transfer_s3::sigv4_build(
        "PUT", "localhost:33794", "/mybucket/folder/snap-1", "list-type=2&prefix=folder%2F",
        "us-west-2", "ak2", "secret-key-2",
        "tok123", "application/octet-stream", body_hash, 1797126900, metas[..], hdrs, sig,
    ));
    assert(sig[..] == "4b9084890a1f2e41f2f3f510b7f36914dc6706444b4f29a027321c2189da01a6");
}

fn check_xml_and_retention() {
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>snaps</Name><IsTruncated>true</IsTruncated><NextContinuationToken>tok&amp;1</NextContinuationToken><Contents><Key>prod/snap-a</Key><LastModified>2026-12-13T01:55:00.000Z</LastModified><ETag>&quot;e1&quot;</ETag><Size>42</Size></Contents><Contents><Key>prod/.metadata/snap-a</Key><LastModified>2026-12-13T01:55:01Z</LastModified><ETag>\"e2\"</ETag><Size>12</Size></Contents></ListBucketResult>";
    var rows: transfer_s3::ObjectSummary[>..] = [];
    var trunc = false;
    var tok = str("");
    assert(transfer_s3::parse_list_v2_xml(xml, rows, trunc, tok));
    assert(trunc && tok[..] == "tok&1" && rows.len == 2);
    assert(rows[0].key[..] == "prod/snap-a" && rows[0].size == 42 && rows[0].modified == 1797126900 && rows[0].etag[..] == "e1");
    assert(transfer_s3::is_metadata_key(rows[1].key) && !transfer_s3::is_metadata_key(rows[0].key));

    // Malformed XML must leave existing caller outputs unchanged.
    assert(!transfer_s3::parse_list_v2_xml("<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>", rows, trunc, tok));
    assert(rows.len == 2 && trunc && tok[..] == "tok&1");

    // Retention planner skips .metadata and prunes oldest past retention.
    var plan_items: transfer_s3::ObjectSummary[>..] = [];
    plan_items.push(transfer_s3::ObjectSummary { key: "prod/s1", size: 10, modified: 100, etag: "" });
    plan_items.push(transfer_s3::ObjectSummary { key: "prod/.metadata/s1", size: 5, modified: 50, etag: "" });
    plan_items.push(transfer_s3::ObjectSummary { key: "prod/s3", size: 10, modified: 300, etag: "" });
    plan_items.push(transfer_s3::ObjectSummary { key: "prod/s2", size: 10, modified: 200, etag: "" });
    var drop: i64[>..] = [];
    assert(transfer_s3::retention_prune_plan(plan_items, 2, drop) && drop.len == 1 && drop[0] == 0);
    assert(transfer_s3::retention_prune_plan(plan_items, 1, drop) && drop.len == 2 && drop[0] == 3 && drop[1] == 0);
    assert(transfer_s3::retention_prune_plan(plan_items, 0, drop) && drop.len == 0);

    // Folder scope & bucket lookup.
    assert(transfer_s3::folder_contains("prod", "prod/s1") && !transfer_s3::folder_contains("prod", "prod-old/s1"));
    assert(transfer_s3::bucket_lookup_dns("oss-cn-hangzhou.aliyuncs.com", "auto") == 1);
    assert(transfer_s3::bucket_lookup_dns("127.0.0.1:9000", "auto") == 0);
    assert(transfer_s3::bucket_lookup_dns("s3.local", "dns") == 1);
    assert(transfer_s3::bucket_lookup_dns("s3.local", "path") == 0);
    assert(transfer_s3::bucket_lookup_dns("s3.local", "bogus") == -1);
}

fn check_response_framing() {
    // Chunked response with CRLF and metadata headers.
    let raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"abc\"\r\nLast-Modified: Sun, 13 Dec 2026 01:55:00 GMT\r\nX-Amz-Meta-K3s-Node-Name: node1\r\n\r\n5\r\nhello\r\n3\r\n s3\r\n0\r\n\r\n";
    var body: u8[>..] = [];
    var wm = transfer_s3::WireMeta { .. };
    assert(transfer_s3::parse_s3_response(raw, "GET", 1024, false, body, wm) == 1);
    assert(wm.status == 200 && body[..] == "hello s3" && wm.etag[..] == "abc" && wm.modified == 1797126900 && wm.node_name[..] == "node1");

    // Smuggling rejection: both Content-Length and Transfer-Encoding.
    let bad = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    var untouched = str("keep");
    var untouched_meta = transfer_s3::WireMeta { status: 99, .. };
    assert(transfer_s3::parse_s3_response(bad, "GET", 1024, true, untouched, untouched_meta) == -1);
    assert(untouched[..] == "keep" && untouched_meta.status == 99);
}

fn main() {
    let av = args();
    if av.len == 3 && av[1] == "--flood" {
        let port, ok = parse_int(av[2]); assert(ok);
        let fl = net::listen_tcp("127.0.0.1", port as i32); assert(fl > 0); defer net::close(fl);
        write_stderr("READY\n");
        let fp = net::accept(fl, 3000); assert(fp > 0); defer net::close(fp);
        var chunk: u8[>..] = []; for j in 8192 { chunk.push('A'); }
        for k in 135 { if !net::write_all(fp, chunk) { break; } }
        return;
    }
    let l = net::listen_tcp("127.0.0.1", 0); assert(l > 0); defer net::close(l);
    let c = net::connect_tcp("127.0.0.1", net::local_port(l), 1000); let peer = net::accept(l, 1000);
    assert(c > 0 && peer > 0); defer net::close(peer); defer net::close(c);
    assert(net::set_timeout(c, 1000, 1000) && net::set_timeout(peer, 1000, 1000));
    let body = "abc";
    let response = str("HTTP/1.1 200 OK\r\nContent-Length: ", body.len, "\r\n\r\n", body);
    assert(net::write(peer, response) == response.len);
    var out: u8[>..] = [];
    let hash = transfer_s3::sha256("abc");
    assert(transfer_s3::get_object(c, "local", "/bucket/key", hash, out) && out[..] == "abc");
    var req: u8[>..] = [];
    assert(net::read(peer, req, 4096) > 0 && find(req, "GET /bucket/key ") >= 0);

    check_sigv4_vectors();
    check_xml_and_retention();
    check_response_framing();
    check_extra_s3_branches();
    print("E2E OK");
}

fn check_extra_s3_branches() {
    // sha256 multi-chunk update (lines 154-161) & hmac >64B key (line 284) & bytes_less prefix (line 316) & confirm mismatch (line 234)
    var st = transfer_s3::sha256_init();
    transfer_s3::sha256_update(st, "0123456789");
    transfer_s3::sha256_update(st, "012345678901234567890123456789012345678901234567890123456789");
    let _ = transfer_s3::sha256_final(st);
    let long_key = "0123456789012345678901234567890123456789012345678901234567890123456789";
    let _ = transfer_s3::hmac_sha256(long_key, "msg");
    assert(transfer_s3::bytes_less("ab", "abc") && !transfer_s3::bytes_less("abc", "ab"));
    var out_c = str("");
    assert(!transfer_s3::confirm("abc", transfer_s3::sha256("xyz")[..], out_c));
    assert(transfer_s3::parse_http_month("Foo") == 0);

    // parse_s3_response HEAD/204, chunked trailers, Content-Length, close-delimited EOF (lines 702-766)
    var b: u8[>..] = []; var wm = transfer_s3::WireMeta { .. };
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "HEAD", 1024, false, b, wm) == 1 && wm.size == 5);
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nextra", "HEAD", 1024, false, b, wm) == -1);
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-Tr: 1\r\n\r\n", "GET", 1024, false, b, wm) == 1);
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Tr: 1", "GET", 1024, false, b, wm) == 0);
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Tr: 1\r\n\r\nzz", "GET", 1024, false, b, wm) == -1);
    b.clear();
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", "GET", 1024, false, b, wm) == 1 && b[..] == "abc");
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n", "GET", 1024, false, b, wm) == -2);
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab", "GET", 1024, false, b, wm) == 0);
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab", "GET", 1024, true, b, wm) == -1);
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc", "GET", 1024, true, b, wm) == -1);
    b.clear();
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\n\r\nabc", "GET", 1024, false, b, wm) == 0);
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\n\r\nabc", "GET", 1024, true, b, wm) == 1 && b[..] == "abc");
    assert(transfer_s3::parse_s3_response("HTTP/1.1 200 OK\r\n\r\nabcd", "GET", 2, true, b, wm) == -2);

    // XML entities (&apos;, &#x..;, &#..;, errors), xml_find_gt EOF, trailing root text, IsTruncated false
    var rows: transfer_s3::ObjectSummary[>..] = []; var trunc = true; var tok = str("");
    assert(transfer_s3::parse_list_v2_xml("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a&apos;&#x41;&#x6a;&#x4F;&#66;</Key><LastModified>2026-12-13T01:55:00Z</LastModified><ETag>\"e\"</ETag><Size>1</Size></Contents></ListBucketResult>", rows, trunc, tok) && !trunc && rows.len == 1 && rows[0].key[..] == "a'AjOB");
    assert(!transfer_s3::parse_list_v2_xml("<ListBucketResult><IsTruncated>false</IsTruncated><NextContinuationToken>&bogus;</NextContinuationToken></ListBucketResult>", rows, trunc, tok));
    assert(!transfer_s3::parse_list_v2_xml("<ListBucketResult><IsTruncated>false</IsTruncated><NextContinuationToken>&#xZZ;</NextContinuationToken></ListBucketResult>", rows, trunc, tok));
    assert(!transfer_s3::parse_list_v2_xml("<ListBucketResult><IsTruncated>false</IsTruncated><NextContinuationToken>&#x01;</NextContinuationToken></ListBucketResult>", rows, trunc, tok));
    assert(!transfer_s3::parse_list_v2_xml("<ListBucketResult><IsTruncated>false</IsTruncated><NextContinuationToken>&#5;</NextContinuationToken></ListBucketResult>", rows, trunc, tok));
    assert(!transfer_s3::parse_list_v2_xml("junk<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>", rows, trunc, tok));
    assert(!transfer_s3::parse_list_v2_xml("<ListBucketResult", rows, trunc, tok));

    // Line 76: response exceeding 1064964 bytes without completing headers via child flooder
    let probe = net::listen_tcp("127.0.0.1", 0); assert(probe > 0); let bport = net::local_port(probe); net::close(probe);
    let ch = proc_spawn_ex(str("k\0run\0tests/e2e.k\0--\0--flood\0", bport, "\0\0"), "", "", true, "", false, true); assert(ch > 0);
    var rdy = str("");
    for tk in 200 { if (proc_poll(ch, 20) & 2) != 0 { let rn = proc_read_err(ch, rdy, 64); if rn > 0 && find(rdy, "READY") >= 0 { break; } } }
    let ffd = net::connect_tcp("127.0.0.1", bport, 1000); assert(ffd > 0);
    var fout: u8[>..] = [];
    assert(!transfer_s3::get_object(ffd, "local", "/b/k", transfer_s3::sha256("")[..], fout));
    net::close(ffd);
    proc_wait(ch); proc_close(ch);
}

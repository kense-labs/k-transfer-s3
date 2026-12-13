# 对象存储客户端接口

导入名为 `transfer_s3`。

## 预签名校验接口（保留）

- `confirm(body, digest, out) -> bool`：核对正文 SHA-256 与 32 字节期望摘要，失败不修改 `out`。
- `get_object(sock, host, target, digest, out) -> bool`：在已连接套接字上执行 HTTP/1.1 `GET` 并核对摘要。

## AWS Signature V4 与 S3 协议接口

- `S3Client`：包含 `host`、`port`、`server`（SNI/Host）、`region`、`bucket`、`access_key`、`secret_key`、`session_token`、`trust`（DER CA 根或 32 字节原始公钥）、`secure`、`dns_style`、`timeout_ms`、`now`（Unix 秒，0 表示取当前时钟）。
- `sigv4_build(...) -> bool`：按 AWS4-HMAC-SHA256 构造排序规范头与 `Authorization`；非法方法、空密钥、重复元数据名或控制字符返回 `false` 且保留输出不变。
- `bucket_lookup_dns(endpoint, mode) -> i64`：对照 K3s `bucketLookupType` 返回 `1`（虚拟主机）、`0`（路径风格）或 `-1`（非法模式）。
- `endpoint_target(c, key, host_out, uri_out) -> bool`：按 `dns_style` 和端口构造 `Host` 与 RFC 3986 编码路径。
- `bucket_exists(c) -> i64`：`HEAD` 桶，存在返回 `0`，不存在返回 `404`，鉴权失败返回 `403`，TLS 校验失败返回 `-7`。
- `put_object(c, key, content_type, data, meta, etag_out) -> i64`：`PUT` 对象并附带 `x-amz-meta-*` 用户元数据，正文上限 64 MiB，自动按 16 KiB TLS 记录分片发送。
- `head_object(c, key, out) -> i64`：`HEAD` 对象并解析 `Content-Length`、`Last-Modified`、`ETag` 与 `x-amz-meta-k3s-{cluster-id,node-name,token-hash}`。
- `get_object_signed(c, key, limit, out, info_out) -> i64`：`GET` 完整对象（支持 `Content-Length` 与 `Transfer-Encoding: chunked`），仅在 HTTP 200 且帧完整时写入输出。
- `delete_object(c, key) -> i64`：`DELETE` 对象，200/204 返回 `0`。
- `list_objects_v2(c, prefix, max_keys, out) -> i64`：分页调用 `ListObjectsV2`，检测续页令牌循环与截断缺失令牌，全部页完成后才发布 `out`（最多 64 页、4096 项）。
- `folder_contains(folder, key) -> bool`、`object_key`、`metadata_key`、`is_metadata_key`、`retention_prune_plan`：严格目录边界检查、`.metadata` 侧车识别与按修改时间倒序的保留期裁剪计划。

## 边界

不实现分段上传、预签名 URL 生成、代理通道或自动重试。TLS 1.3 仅支持 X25519、ChaCha20-Poly1305 与 P-256/Ed25519 服务端链，依赖调用方提供受信 CA。

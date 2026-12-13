# k-transfer-s3

K0501 · 对象存储客户端 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

纯 K 对象存储（S3）客户端。保留预签名 GET 校验，新增 AWS Signature V4（HMAC-SHA256、会话令牌与排序用户元数据）、TLS 1.3（X25519、ChaCha20-Poly1305、P-256 服务端链校验、分块发送与 NewSessionTicket 跳过）和 HTTP/1.1（Content-Length、chunked 与 HEAD/204 无正文帧）。支持路径与虚拟主机寻址、BucketExists、PutObject、HeadObject、GetObject、DeleteObject、ListObjectsV2 分页及续页环路检测、目录前缀边界和 K3s 快照保留期裁剪计划。未实现分段上传、预签名 URL 生成、自动重传、代理路由或完整 PKIX 吊销检查。

## 使用与验证

在消费项目运行 `k add kense-labs/k-transfer-s3` 和 `k lock`，然后在源码中使用 `import transfer_s3;`。

[实现](transfer_s3.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

保留 abc 摘要及全部单比特错误 257 项；新增 64 项目录边界与元数据路径组合、48 项桶寻址与目标编码组合、64 项 HTTP/1.1 响应帧与走私拒绝组合、64 项 ListObjectsV2 XML 解析与失败保留组合、48 项 SigV4 签名边界组合及 48 项快照保留期排序与裁剪组合，共 593 项。真实 TLS 1.3 与上游 S3 网关互操作另行联测。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。

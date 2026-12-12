# k-transfer-s3

K 语言的对象存储客户端库。**实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按预签名路径读取对象并核对调用方提供的 SHA-256。没有签名生成和续传。调用方管理已连通的套接字及超时。仅本地 HTTP/1.1 模拟，要求 Content-Length，正文上限 1 MiB。无 TLS 或真实服务验证。

## 使用

```k
import transfer_s3 from "kense-labs/k-transfer-s3@main";
```

[实际接口](transfer_s3.k) · [端到端调用示例](tests/e2e.k) · [有限域验证与反例](verification/README.md)

```sh
k run tests/e2e.k
k run verification/model.k
```

验证域为abc 的摘要与其全部单比特错误。 [原始设计](DESIGN.md)、[接口提案](API.md)与[验收规划](ACCEPTANCE.md)用于追踪后续工作，未覆盖的能力不计为已实现。

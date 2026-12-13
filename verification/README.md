# 有限域契约验证

- 实现提交 `c691db6fa2c97f850c9c3179ec33573eadd13182`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为纯 K 对象存储（S3）客户端。保留预签名 GET 校验，新增 AWS Signature V4（HMAC-SHA256、会话令牌与排序用户元数据）、TLS 1.3（X25519、ChaCha20-Poly1305、P-256 服务端链校验、分块发送与 NewSessionTicket 跳过）和 HTTP/1.1（Content-Length、chunked 与 HEAD/204 无正文帧）。支持路径与虚拟主机寻址、BucketExists、PutObject、HeadObject、GetObject、DeleteObject、ListObjectsV2 分页及续页环路检测、目录前缀边界和 K3s 快照保留期裁剪计划。未实现分段上传、预签名 URL 生成、自动重传、代理路由或完整 PKIX 吊销检查。
- [独立判据及枚举](model.k) 生成 593 个观察值，期望为真的有 100 个，为假的有 493 个。
- 输入边界为保留 abc 摘要及全部单比特错误 257 项；新增 64 项目录边界与元数据路径组合、48 项桶寻址与目标编码组合、64 项 HTTP/1.1 响应帧与走私拒绝组合、64 项 ListObjectsV2 XML 解析与失败保留组合、48 项 SigV4 签名边界组合及 48 项快照保留期排序与裁剪组合，共 593 项。真实 TLS 1.3 与上游 S3 网关互操作另行联测。
- 契约文件 SHA-256 为 `d40a9d462e6ebb8501efff8e65be078ed3f28204e9fe9419f4f6313ca53d794a`。

## 结果

```text
states: 1185 generated, 593 distinct, 0 left on queue, depth 2
actions (times enabled): Done=592 Evaluate=592
VERDICT: PASS
states: 1187 generated, 594 distinct, 0 left on queue, depth 2
actions (times enabled): Done=593 Evaluate=593
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `return starts_with(key, str(folder, "/"));` 改为 `return starts_with(key, folder);` 后，第 266 号观察值出现反例。预期 0，实际 1，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。

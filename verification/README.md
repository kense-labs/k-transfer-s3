# 有限域契约验证

- 实现提交 `724279f5736281dd185878ebbb028e0edc3dbd90`，工具 `k v0.2.2-1-gad64ed9-dirty (runtime 2f7840622c2e)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为按预签名路径读取对象并核对调用方提供的 SHA-256。没有签名生成和续传。调用方管理已连通的套接字及超时。仅本地 HTTP/1.1 模拟，要求 Content-Length，正文上限 1 MiB。无 TLS 或真实服务验证。
- [独立判据及枚举](model.k) 生成 257 个观察值，期望为真的有 1 个，为假的有 256 个。
- 输入边界为abc 的摘要与其全部单比特错误。
- 契约文件 SHA-256 为 `cb7945aadcbc55bbf5994e1026eab9fec5514dfb7a524803fc270fcda8816c15`。

## 结果

```text
states: 513 generated, 257 distinct, 0 left on queue, depth 2
actions (times enabled): Done=256 Evaluate=256
VERDICT: PASS
states: 515 generated, 258 distinct, 0 left on queue, depth 2
actions (times enabled): Done=257 Evaluate=257
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    for j in 32 { diff |= digest[j] ^ actual[j]; } if diff == 0 { out.append(body); return true; } return false;` 改为 `    for j in 32 { diff |= digest[j] ^ actual[j]; } if diff != 0 { out.append(body); return true; } return false;` 后，第 0 号观察值出现反例。预期 1，实际 0，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。

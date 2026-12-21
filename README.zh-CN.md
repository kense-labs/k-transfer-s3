# k-transfer-s3

[English](README.md) | 简体中文

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![K >= 0.8.5](https://img.shields.io/badge/K-%3E%3D0.8.5-0f766e.svg)](https://github.com/kense-labs/klang) [![版本](https://img.shields.io/badge/version-v0.2.2-1d4ed8.svg)](CHANGELOG.md) [![端到端覆盖率](https://img.shields.io/badge/E2E%20Coverage-100.00%25-16a34a.svg)](tests/e2e.k) [![形式化验证](https://img.shields.io/badge/TLC%201.7.4-PASS%20x2-16a34a.svg)](verification/README.md)

**K0501** · K 语言 **对象存储客户端** 纯 K 库（所属领域：网络服务 / 文件传输），隶属 [Kense K 语言生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)。

## 功能简介

纯 K 对象存储（S3）客户端。保留预签名 GET 校验，新增 AWS Signature V4（HMAC-SHA256、会话令牌与排序用户元数据）、TLS 1.3（X25519、ChaCha20-Poly1305、P-256 服务端链校验、分块发送与 NewSessionTicket 跳过）和 HTTP/1.1（Content-Length、chunked 与 HEAD/204 无正文帧）。支持路径与虚拟主机寻址、BucketExists、PutObject、HeadObject、GetObject、DeleteObject、ListObjectsV2 分页及续页环路检测、目录前缀边界和 K3s 快照保留期裁剪计划。未实现分段上传、预签名 URL 生成、自动重传、代理路由或完整 PKIX 吊销检查。

## 架构设计

- **公开门面**：[`transfer_s3.k`](transfer_s3.k)（`namespace transfer_s3;`）对外提供稳定的领域类型、错误诊断与核心 API。
- **隔离内部层**：[`internal/`](internal/)（`s3_civil.k, s3_crypto_ecdsa.k, s3_crypto_tls.k, s3_crypto_x509.k, s3_digest_sha2.k, s3_modular.k`）采用包级唯一命名空间封装核心算法与不变量，确保多包联合导入零命名冲突。
- **纯 K 零原生依赖**：100% 纯 K（`>=0.8.5`）实现，零 FFI / 零外部非 K 源码，支持 `k.kcl` + `k.lock` 离线确定性锁定。

## 安装与使用

通过最新版 K 语言包管理器（`k >= 0.8.5`）按 SemVer 语义化版本范围安装：

```sh
k add kense-labs/k-transfer-s3 --version "^0.2.2"
k lock
k audit
```

在 K 源码中直接导入根模块使用：

```k
import transfer_s3;
```

完整的可运行端到端调用示例（含正常流程、错误诊断与隔离重放）请参见 [`tests/e2e.k`](tests/e2e.k)。

## 测试覆盖率与形式化验证

| 质量门禁 | 状态 | 证据文件 |
| --- | --- | --- |
| 纯 K 纯净度 | **PASS**（零 FFI、零外部非 K 代码） | [`transfer_s3.k`](transfer_s3.k) |
| 端到端测试 | **PASS**（`clang --coverage` + `llvm-cov` 实测 `.k` 源码行覆盖率 **100.00%**） | [`tests/e2e.k`](tests/e2e.k) |
| 形式化验证 | **PASS x2**（593 项有限域观察值，TLC 1.7.4 `Prefix`/`Full` 双规模通过、`able-to-fail` 与 `escape-hatches: 0`） | [`verification/README.md`](verification/README.md) |
| 源码变异测试 | **KILLED**（单点语义变异被独立判据捕获并记录反例） | [`verification/contract.json`](verification/contract.json) |
| 包管理与演进 | **PASS**（`k lock`、`k audit`、`k build -O3 --lto --cpu=native`、`k publish --dry-run` 与消费方安装全通过） | [`k.kcl`](k.kcl) · [`CHANGELOG.md`](CHANGELOG.md) |
| 性能优化 | **PASS**（`-O3 --lto --cpu=native` 原生 LTO 编译与 BCE 边界检查消除） | [`k.kcl`](k.kcl) |


在仓库根目录执行一键本地验证：

```sh
k task ci
```

形式化验证域：保留 abc 摘要及全部单比特错误 257 项；新增 64 项目录边界与元数据路径组合、48 项桶寻址与目标编码组合、64 项 HTTP/1.1 响应帧与走私拒绝组合、64 项 ListObjectsV2 XML 解析与失败保留组合、48 项 SigV4 签名边界组合及 48 项快照保留期排序与裁剪组合，共 593 项。真实 TLS 1.3 与上游 S3 网关互操作另行联测。

## 版本演进与文档

本仓库严格遵循 [SemVer 2.0.0](https://semver.org/) 与 [K 生态版本演进规范](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。

- [变更日志](CHANGELOG.md) · [设计文档](DESIGN.md) · [接口契约](API.md) · [验收标准](ACCEPTANCE.md)

## 开源协议

本项目采用 [MIT 协议](LICENSE) 开源。

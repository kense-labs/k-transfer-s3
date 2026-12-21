# k-transfer-s3

English | [简体中文](README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![K >= 0.8.5](https://img.shields.io/badge/K-%3E%3D0.8.5-0f766e.svg)](https://github.com/kense-labs/klang) [![Version](https://img.shields.io/badge/version-v0.2.2-1d4ed8.svg)](CHANGELOG.md) [![E2E Coverage](https://img.shields.io/badge/E2E%20Coverage-100.00%25-16a34a.svg)](tests/e2e.k) [![TLC Verified](https://img.shields.io/badge/TLC%201.7.4-PASS%20x2-16a34a.svg)](verification/README.md)

**K0501** · Pure-K **对象存储客户端** library (`网络服务 / 文件传输`) for the [Kense K Language Ecosystem](https://github.com/kense-labs/kense/tree/main/ecosystem).

## Overview

纯 K 对象存储（S3）客户端。保留预签名 GET 校验，新增 AWS Signature V4（HMAC-SHA256、会话令牌与排序用户元数据）、TLS 1.3（X25519、ChaCha20-Poly1305、P-256 服务端链校验、分块发送与 NewSessionTicket 跳过）和 HTTP/1.1（Content-Length、chunked 与 HEAD/204 无正文帧）。支持路径与虚拟主机寻址、BucketExists、PutObject、HeadObject、GetObject、DeleteObject、ListObjectsV2 分页及续页环路检测、目录前缀边界和 K3s 快照保留期裁剪计划。未实现分段上传、预签名 URL 生成、自动重传、代理路由或完整 PKIX 吊销检查。

## Architecture

- **Public Facade**: [`transfer_s3.k`](transfer_s3.k) (`namespace transfer_s3;`) exposes stable domain types, diagnostics, and primary APIs.
- **Isolated Internals**: [`internal/`](internal/) (`s3_civil.k, s3_crypto_ecdsa.k, s3_crypto_tls.k, s3_crypto_x509.k, s3_digest_sha2.k, s3_modular.k`) encapsulates core algorithms and invariants in package-scoped namespaces for collision-free multi-package imports.
- **Zero Native/FFI Dependencies**: 100% pure K (`>=0.8.5`), offline-lockable via `k.kcl` + `k.lock`.

## Installation & Usage

Install via the K package manager (`k >= 0.8.5`) with SemVer range resolution:

```sh
k add kense-labs/k-transfer-s3 --version "^0.2.2"
k lock
k audit
```

Import the root module in your K source file:

```k
import transfer_s3;
```

See [`tests/e2e.k`](tests/e2e.k) for complete runnable end-to-end examples covering normal flows, error diagnostics, and isolated replay.

## Verification & Quality Gates

| Gate | Status | Evidence |
| --- | --- | --- |
| Pure-K Purity | **PASS** (zero FFI / foreign code) | [`transfer_s3.k`](transfer_s3.k) |
| End-to-End Tests | **PASS** (**100.00%** `.k` line coverage via `clang --coverage` + `llvm-cov`) | [`tests/e2e.k`](tests/e2e.k) |
| Formal Verification | **PASS x2** (593 bounded observations, TLC 1.7.4 `Prefix` & `Full`, `able-to-fail`, `escape-hatches: 0`) | [`verification/README.md`](verification/README.md) |
| Mutation Testing | **KILLED** (single-site source mutant caught with recorded counterexample) | [`verification/contract.json`](verification/contract.json) |
| Package & SemVer | **PASS** (`k lock`, `k audit`, `k build -O3 --lto --cpu=native`, `k publish --dry-run`, consumer install verified) | [`k.kcl`](k.kcl) · [`CHANGELOG.md`](CHANGELOG.md) |
| Performance | **PASS** (`-O3 --lto --cpu=native`, BCE-optimized pure K) | [`k.kcl`](k.kcl) |


Run all checks locally:

```sh
k task ci
```

Verification domain: 保留 abc 摘要及全部单比特错误 257 项；新增 64 项目录边界与元数据路径组合、48 项桶寻址与目标编码组合、64 项 HTTP/1.1 响应帧与走私拒绝组合、64 项 ListObjectsV2 XML 解析与失败保留组合、48 项 SigV4 签名边界组合及 48 项快照保留期排序与裁剪组合，共 593 项。真实 TLS 1.3 与上游 S3 网关互操作另行联测。

## Versioning & Documentation

This package follows [SemVer 2.0.0](https://semver.org/) and the [K Ecosystem Versioning Policy](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md).

- [CHANGELOG](CHANGELOG.md) · [Architecture & Design](DESIGN.md) · [API Specification](API.md) · [Acceptance Criteria](ACCEPTANCE.md)

## License

Licensed under the [MIT License](LICENSE).

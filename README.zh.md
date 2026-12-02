<div align="center">

# mistsign

**面向 Web 应用的电子签名、信任评估与多方合议**

[![npm](https://img.shields.io/npm/v/@tik-choco/mistsign?logo=npm&logoColor=white&label=npm&color=cb3837)](https://www.npmjs.com/package/@tik-choco/mistsign)
[![release](https://img.shields.io/github/v/release/tik-choco-lab/mistsign?label=release&color=2f6feb)](https://github.com/tik-choco-lab/mistsign/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/tik-choco-lab/mistsign/ci.yml?branch=main&label=CI)](https://github.com/tik-choco-lab/mistsign/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE)

[English](README.md) · [日本語](README.ja.md) · 简体中文

</div>

---

mistsign 是基于 Go CLI [tc-sign](https://github.com/tik-choco/tc-sign) 的
浏览器端 TypeScript 库，目前仍在开发中。目标是让任何 Web 应用都能集成文件和数据的
电子签名、签名验证、信任评估以及多方合议。

接受与 [mistseed](https://www.npmjs.com/package/@tik-choco/mistseed) 兼容的
DidSigner、DelegationV1 类型，实现与 tc-sign 兼容的规范化 JSON，并计划通过
[mistlib](https://github.com/tik-choco-lab/mistlib) 请求和收集签名。mistlib 节点由宿主应用注入，
本库不直接依赖 mistlib 节点的具体实现。

## 特性

|  |  |
| --- | --- |
| **签名** | 对文件和数据进行签名和验证 |
| **信任** | 评估签名和签名者的可信度 |
| **合议** | 收集签名并按 M-of-N 策略进行判定 |
| **传输** | 通过 mistlib 请求和收集签名 |
| **可移植 UI** | 不依赖框架的 Web Components 与可选的 Preact 集成 |

## 安装

软件包尚未发布。计划发布后的安装命令为：

```sh
npm install @tik-choco/mistsign
```

## 用法

第一阶段支持 tc-sign 的 `.tcsig` v1 格式（`type: tc-sign:signature`）。
新格式将使用 `mistsign:*` 类型名称。

```ts
import { signFile, verify, type DidSigner } from '@tik-choco/mistsign'

async function signAndVerify(file: File, signer: DidSigner, expectedDid: string) {
  const signature = await signFile(file, signer) // .tcsig bytes
  const outcome = await verify({
    signature,
    content: file,
    options: { expect: expectedDid },
  })
  return { signature, outcome }
}
```

宿主应用提供签名者（例如 mistseed 的 DidSigner），验证者通过独立的可信渠道获取
`expectedDid`。mistsign 不负责保存私钥。`signFile` 也支持 Blob、Uint8Array 和
ReadableStream<Uint8Array>，此时需显式传入 `{ name: 'report.pdf' }` 等文件名选项。
文件内容采用增量哈希计算。

`verify` 返回机器可读的 `status`（`verified`、`signer-unconfirmed`、`invalid` 或
`error`）、`exitCode`（0、2 或 1）和详细的 `result`（输入错误则返回 `diagnostic`）。
若未指定 `expect` 或允许签名者列表，即使签名有效，状态也是 `signer-unconfirmed`。
允许签名者列表、委托和撤销检查可通过 `@tik-choco/mistsign/trust` 使用。

支持提供 Web Crypto Ed25519 的浏览器和 Node.js 22 及以上版本。
RFC 3161 验证尚未实现，签名时间视为自行声明；`requireTimestamp: true`
会拒绝未验证的时间戳，同时提供令牌和 TSA 信任根时也会安全地拒绝验证。

## API

软件包入口（第一阶段已实现 `.`、`./trust` 和 `./testing`）：

| 子路径 | 作用 |
| --- | --- |
| `.` | 签名和验证 |
| `./trust` | 信任评估 |
| `./agreement` | M-of-N 合议 |
| `./transport` | 签名请求与收集 |
| `./timestamp` | 时间戳证据及验证 |
| `./elements` | Web Components |
| `./preact` | 可选的 Preact UI 和 Hooks |
| `./testing` | 测试工具 |
| `./ui.css` | UI 样式 |

## 配置

mistlib 节点由宿主应用提供，不强制使用特定的 Web 框架。

## 从源码构建

```sh
npm ci
npm run typecheck
npm test
npm run build
```

仓库内置的共享测试向量无需检出 tc-sign 即可测试。要从相邻的
`../tc-sign` 仓库更新向量，请运行 `npm run vectors:sync`。

## 状态

仍在积极开发中。第一阶段已实现分离签名、验证和信任评估。
时间戳验证、合议、传输与 UI 仍在计划中。

## 许可

[Mozilla Public License 2.0](LICENSE)

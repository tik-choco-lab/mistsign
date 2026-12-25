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

mistsign 是与 Go 版 [mistsign CLI](https://github.com/tik-choco/tc-sign)（原名 tc-sign）共享签名格式的浏览器端
TypeScript 库，为 Web 应用提供文件和数据的电子签名、签名验证、信任评估以及多方合议。

本库自行定义了与 [mistseed](https://www.npmjs.com/package/@tik-choco/mistseed) 结构相同的
`DidSigner` 和 `DelegationV1` 类型（mistseed 本身为可选依赖），支持 Ed25519 `did:key` 和与 tc-sign 兼容的规范化 JSON。

## 特性

|  |  |
| --- | --- |
| **签名** | 创建和验证分离签名（`.tcsig` v1） |
| **信任** | 根据委托、撤销和允许签名者列表进行评估 |
| **时间戳** | 验证 RFC 3161 时间戳令牌 |
| **合议** | 创建提案、签署决定、打包证据，并按 M-of-N 等规则判定是否成立 |
| **传输** | 通过 mistlib 请求和收集签名（计划中） |
| **可移植 UI** | 不依赖框架的 Web Components 与可选的 Preact 集成（计划中） |

## 安装

当前版本见上方的 npm 徽章或 [npm](https://www.npmjs.com/package/@tik-choco/mistsign)。

```sh
npm install @tik-choco/mistsign
```

使用 AI 编程代理？让它读取 [llms.txt](llms.txt)，或安装[代理技能](skills/README.md)。两者也随 npm 包一起发布。

## CLI 与 MISTL

同样的 `.tcsig` 签名也可以用 `mistsign` CLI 创建和验证。身份由
[MISTL](https://github.com/tik-choco/mistl) 提供：MISTL 的根 DID 向 mistsign 密钥签发用途为 `file-sign` 的 Grant 后，
其签名即视为该 MISTL 身份的签名。

```sh
go install github.com/tik-choco/tc-sign/cmd/mistsign@latest
mistsign key generate
mistl key link-mistsign                                  # file-sign Grant（默认 7 天）
mistsign report.pdf                                      # → report.pdf.tcsig
mistsign verify --expect <mistl key did 显示的 DID> report.pdf
```

职责划分、Web 应用中的流程以及为兼容而保持不变的内容，见
[docs/INTEGRATION.md](docs/INTEGRATION.md)（日文）。

## 用法

分离签名采用 tc-sign 的 `.tcsig` v1 格式（`type: tc-sign:signature`）。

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

如果 `did:key` 中的 Ed25519 公钥是小阶点或编码不规范，所有读取 DID 的位置都会拒绝它
（签名者为此类 DID 时返回 `invalid-did`）。

`verify` 返回机器可读的 `status`（`verified`、`signer-unconfirmed`、`invalid` 或
`error`）、`exitCode`（0、2 或 1）和详细的 `result`（输入错误则返回 `diagnostic`）。
若未指定 `expect` 或允许签名者列表，即使签名有效，状态也是 `signer-unconfirmed`。
允许签名者列表、Grant、状态记录和撤销检查可通过 `@tik-choco/mistsign/trust` 使用。

支持提供 Web Crypto Ed25519 的浏览器和 Node.js 22 及以上版本。

要验证 RFC 3161 时间戳，请将 DER 编码的令牌通过 `options.timestamp` 传给 `verify`，
并通过 `options.tsaRoots` 提供时间戳机构（TSA）的受信任根证书。验证过程会检查 CMS 签名、
ESS 属性和 X.509 证书链，并以通过验证的 `genTime` 作为核查 Grant、撤销和允许签名者列表的时间依据。
如果令牌未能通过基于所提供信任根的验证，`verify` 会返回 `invalid`。默认情况下，省略令牌或信任根时，
`verify` 会使用签名者自行声明的签名时间。可设置 `requireTimestamp: true`，要求时间戳通过验证。

### 以另一个 DID 的身份签名

设备密钥附上由本人 root 签发、用途为 `file-sign` 的 [Grant](https://github.com/tik-choco-lab/protocol)，
即可以 root DID 的身份签名。

```ts
const signature = await signFile(file, deviceSigner, { grant })
const outcome = await verify({ signature, content: file, options: { expect: rootDid, states } })
```

- 其他用途（例如 `chat`）的 Grant 会返回 `invalid`（`invalid-grant`），未通过的检查项见 `result.grant.reason`。
  无效的 Grant 不会被忽略，也不会退回为设备自身 DID 的签名。
- `states` 用于传入 root 签名的状态记录，其中列出已撤销的设备和 Grant。没有 24 小时以内的记录时，签名仍然有效，
  但会附带 `revocation-unchecked` 提示；设置 `requireState: true` 则会拒绝（`invalid-grant`，`reason` 为 `state-unavailable` 或 `state-stale`）。
- 已过期的 Grant 对过期前日期的签名仍然有效，而该日期由签名者自行声明。如需防范过期密钥泄露，请使用
  `requireTimestamp: true`。
- 设置 `directOnly: true` 时，只接受签名者本人密钥的签名（`delegation-not-allowed`）。

旧的 `DelegationV1` 不包含用途信息，因此附带它的签名会返回 `invalid`（`legacy-delegation-not-allowed`），
`signFile` 也不再创建此类签名。仅在核查 Grant 出现之前签名的文件时，才设置 `allowLegacyDelegation: true`，
此时结果会附带 `legacy-delegation` 提示。

合议 API 支持创建 `mistsign:agreement` v1 提案，为接受、拒绝或撤回决定签名，将决定和相关证据
打包，再通过 `verifyAgreement` 判定是否满足提案的成立条件。
设备代表当事方作出决定时，需要用途为 `agreement` 的 Grant（最长 24 小时）和该当事方的状态记录；
旧格式的委托不计入，也没有允许它的选项。详见 [合议规范](docs/AGREEMENT.md)。

## API

软件包入口

| 子路径 | 作用 |
| --- | --- |
| `.` | 签名、验证、Ed25519 `did:key` 和规范化 JSON |
| `./trust` | Grant、状态记录、撤销、允许签名者列表，以及旧格式的委托 |
| `./agreement` | 提案、签署决定、证据打包和成立判定 |
| `./transport` | 签名请求与收集（计划中，仅预留入口） |
| `./timestamp` | RFC 3161 时间戳验证 |
| `./elements` | Web Components（计划中，仅预留入口） |
| `./preact` | 可选的 Preact UI 和 Hooks（计划中，仅预留入口） |
| `./testing` | 测试工具 |
| `./ui.css` | UI 样式（计划中，样式表为空） |

## 配置

核心功能不依赖 Web 框架。计划中的签名请求与收集功能将使用由宿主应用提供的
[mistlib](https://github.com/tik-choco-lab/mistlib) 节点。

## 从源码构建

```sh
npm ci
npm run typecheck
npm test
npm run build
npm run test:package  # 打包构建产物，按安装后的状态检查类型和运行（离线）
```

仓库内置的共享测试向量无需检出 tc-sign 即可测试。要从相邻的
`../tc-sign` 仓库更新向量，请运行 `npm run vectors:sync`。

### 发布准备

在 `develop` 分支运行 `just publish status`，查看当前版本和下一版本。
运行 `just publish beta` 或 `just publish stable` 更新版本，通过检查后将发布提交推送到 `develop`。
添加 `--dry-run` 可以预览版本和命令。添加 `--push` 会接着运行 `guru merge main`，也可以稍后在
`develop` 分支运行该命令。CI 将 npm 上的 beta 版以 `next`、稳定版以 `latest` 暂存待发布，并创建 `v<version>` 标签。
维护者可在 npmjs.com 的 **Staged Packages** 页面或通过 `npm stage approve <id>` 批准发布。

## 状态

仍在开发中。已实现分离签名的创建与验证、信任评估、RFC 3161 时间戳验证和合议。
传输与 UI 仍在计划中。

## 许可

[Mozilla Public License 2.0](LICENSE)

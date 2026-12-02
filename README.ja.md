<div align="center">

# mistsign

**Web アプリ向けの電子署名・信頼判定・複数人の合意**

[![npm](https://img.shields.io/npm/v/@tik-choco/mistsign?logo=npm&logoColor=white&label=npm&color=cb3837)](https://www.npmjs.com/package/@tik-choco/mistsign)
[![release](https://img.shields.io/github/v/release/tik-choco-lab/mistsign?label=release&color=2f6feb)](https://github.com/tik-choco-lab/mistsign/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/tik-choco-lab/mistsign/ci.yml?branch=main&label=CI)](https://github.com/tik-choco-lab/mistsign/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE)

[English](README.md) · 日本語 · [简体中文](README.zh.md)

</div>

---

mistsign は Go 製 CLI [tc-sign](https://github.com/tik-choco/tc-sign) を基にした、
開発中のブラウザ向け TypeScript ライブラリ。ファイル・データへの電子署名、署名の検証、
信頼の判定、複数人の合意を、どの Web アプリにも導入できることを目指す。

[mistseed](https://www.npmjs.com/package/@tik-choco/mistseed) 互換の DidSigner・DelegationV1 型を受け付け、
tc-sign 互換の正規化 JSON を実装する。署名の依頼・回収には
[mistlib](https://github.com/tik-choco-lab/mistlib) を前提とする。mistlib ノードは
アプリ側から注入し、ライブラリは mistlib ノードの実装に直接依存しない。

## 特徴

|  |  |
| --- | --- |
| **署名** | ファイル・データへの署名と検証 |
| **信頼** | 署名・署名者の信頼判定 |
| **合意** | 署名の収集と M-of-N ポリシーによる判定 |
| **通信** | mistlib 経由の署名の依頼・回収 |
| **ポータブルな UI** | フレームワーク非依存の Web Components と任意の Preact 連携 |

## 導入

パッケージは未公開。公開後の導入コマンドは次の予定。

```sh
npm install @tik-choco/mistsign
```

## 使い方

フェーズ 1 では tc-sign の `.tcsig` v1 形式（`type: tc-sign:signature`）に対応している。
新しい形式には `mistsign:*` という type 名を使う。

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

署名者（例えば mistseed の DidSigner）はホストアプリが提供し、検証者は別の信頼できる経路で
`expectedDid` を入手する。mistsign は秘密鍵の保存を扱わない。
`signFile` は Blob、Uint8Array、ReadableStream<Uint8Array> も
`{ name: 'report.pdf' }` のように名前を明示すれば利用できる。ファイル内容は逐次ハッシュ化する。

`verify` は機械可読の `status`（`verified`、`signer-unconfirmed`、`invalid`、`error`）、
`exitCode`（0、2、1）と詳細な `result`（または入力エラーの `diagnostic`）を返す。
`expect` も署名者一覧もなければ、有効な署名でも `signer-unconfirmed` となる。
署名者一覧・委任・失効の判定は `@tik-choco/mistsign/trust` でも利用できる。

対応環境は Web Crypto Ed25519 を備えたブラウザと Node.js 22 以上。
RFC 3161 の検証は未実装で、署名時刻は自己申告として扱う。
`requireTimestamp: true` は未確認の時刻証明を拒否し、トークンと TSA の信頼ルートが
指定された場合も安全側に倒して拒否する。

## API

パッケージのエントリポイント（フェーズ 1 では `.`、`./trust`、`./testing` を実装）:

| サブパス | 役割 |
| --- | --- |
| `.` | 署名・検証 |
| `./trust` | 信頼判定 |
| `./agreement` | M-of-N の合意 |
| `./transport` | 署名の依頼・回収 |
| `./timestamp` | タイムスタンプの証拠と検証 |
| `./elements` | Web Components |
| `./preact` | 任意の Preact UI とフック |
| `./testing` | テスト用ユーティリティ |
| `./ui.css` | UI スタイル |

## 設定

mistlib ノードはアプリ側から提供する。特定の Web フレームワークは必須としない。

## ソースからのビルド

```sh
npm ci
npm run typecheck
npm test
npm run build
```

リポジトリに同梱した共通ベクタは tc-sign のチェックアウトなしでテストできる。
隣接する `../tc-sign` から更新する場合は `npm run vectors:sync` を実行する。

## ステータス

開発途上。フェーズ 1 の分離署名・検証・信頼判定は実装済み。
時刻証明の検証、合意、通信、UI は今後の予定。

## ライセンス

[Mozilla Public License 2.0](LICENSE)

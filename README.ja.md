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

mistsign は、Go 製の [mistsign CLI](https://github.com/tik-choco/tc-sign)（旧名 tc-sign）と署名形式を共有する、
ブラウザ向けの TypeScript ライブラリ。ファイル・データへの電子署名、署名の検証、
信頼の判定、複数人の合意を Web アプリに組み込める。

[mistseed](https://www.npmjs.com/package/@tik-choco/mistseed) と構造が同一の `DidSigner`・`DelegationV1` 型を
自前で定義しており（mistseed の導入は任意）、
Ed25519 の `did:key` と tc-sign 互換の正規化 JSON に対応している。

## 特徴

|  |  |
| --- | --- |
| **署名** | 分離署名（`.tcsig` v1）の作成と検証 |
| **信頼** | 委任・失効・署名者一覧に基づく判定 |
| **時刻証明** | RFC 3161 の時刻証明トークンの検証 |
| **合意** | 提案の作成、意思表示への署名、証拠の取りまとめ、M-of-N などの成立条件の判定 |
| **通信** | mistlib 経由の署名の依頼・回収（予定） |
| **ポータブルな UI** | フレームワーク非依存の Web Components と任意の Preact 連携（予定） |

## 導入

現在の版は上の npm バッジと [npm](https://www.npmjs.com/package/@tik-choco/mistsign) で確かめられる。

```sh
npm install @tik-choco/mistsign
```

AI コーディングエージェントには [llms.txt](llms.txt) を読ませるか、[エージェントスキル](skills/README.md) を導入する。どちらも npm パッケージに含まれる。

## CLI と MISTL

同じ `.tcsig` 署名は `mistsign` CLI でも作成・検証できる。本人の DID は
[MISTL](https://github.com/tik-choco/mistl) が担い、MISTL の root DID が mistsign の鍵に用途 `file-sign` の Grant を渡すと、
その署名は MISTL の本人の署名として扱われる。

```sh
go install github.com/tik-choco/tc-sign/cmd/mistsign@latest
mistsign key generate
mistl key link-mistsign                                  # file-sign の Grant（既定 7 日）
mistsign report.pdf                                      # → report.pdf.tcsig
mistsign verify --expect <mistl key did の DID> report.pdf
```

役割の分担、Web アプリでの手順、互換のために変えないものは
[docs/INTEGRATION.md](docs/INTEGRATION.md) にまとめた。

## 使い方

分離署名には tc-sign の `.tcsig` v1 形式（`type: tc-sign:signature`）を使う。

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

Ed25519 公開鍵の位数が小さい、または符号化が正規でない `did:key` は、DID を読むすべての箇所で
拒否する（署名者の場合は `invalid-did`）。

`verify` は機械可読の `status`（`verified`、`signer-unconfirmed`、`invalid`、`error`）、
`exitCode`（0、2、1）と詳細な `result`（または入力エラーの `diagnostic`）を返す。
`expect` も署名者一覧もなければ、有効な署名でも `signer-unconfirmed` となる。
署名者一覧・Grant・状態記録・失効の判定は `@tik-choco/mistsign/trust` でも利用できる。

対応環境は Web Crypto Ed25519 を備えたブラウザと Node.js 22 以上。

RFC 3161 の時刻証明を検証するには、DER 形式のトークンを `options.timestamp`、時刻認証局
（TSA）の信頼ルート証明書を `options.tsaRoots` として `verify` に渡す。CMS の署名、ESS 属性、
X.509 の証明書チェーンを検証し、確認できた `genTime` を Grant・失効・署名者一覧の判定時刻に使う。
指定した信頼ルートでトークンを検証できなければ、`verify` は `invalid` を返す。
既定では、トークンか信頼ルートを省略すると自己申告の署名時刻を使う。検証済みの時刻証明を必須にするには
`requireTimestamp: true` を指定する。

### 別の DID として署名する

端末の鍵は、本人の root が用途 `file-sign` で発行した [Grant](https://github.com/tik-choco-lab/protocol) を添えると、
root DID として署名できる。

```ts
const signature = await signFile(file, deviceSigner, { grant })
const outcome = await verify({ signature, content: file, options: { expect: rootDid, states } })
```

- `chat` など別の用途の Grant では `invalid`（`invalid-grant`）になる。落ちた検査は `result.grant.reason` に入る。
  無効な Grant を無視して、端末自身の DID の署名として扱うことはない。
- `states` には、失効した端末と Grant を載せた root の署名付き状態記録を渡す。24 時間以内の記録がなくても署名は有効だが、
  `revocation-unchecked` の注意が付く。`requireState: true` を指定すると拒否する（`invalid-grant`。`reason` は `state-unavailable` か `state-stale`）。
- 期限の切れた Grant も、期限前の日時の署名には有効で、その日時は署名者の自己申告である。
  期限切れの鍵の漏えいまで防ぐには `requireTimestamp: true` を使う。
- `directOnly: true` を指定すると、本人の鍵による署名だけを認める（`delegation-not-allowed`）。

以前の `DelegationV1` には用途の指定がない。これが付いた署名は `invalid`（`legacy-delegation-not-allowed`）になり、
`signFile` も新しく作らない。Grant 以前に署名したファイルを確かめるときだけ `allowLegacyDelegation: true` を指定する。
結果には `legacy-delegation` の注意が付く。

合意 API では `mistsign:agreement` v1 の提案を作成し、承認・拒否・撤回の意思表示に署名できる。
意思表示と関連する証拠を束ね、`verifyAgreement` で提案の成立条件を満たすか判定する。
端末が当事者として意思表示するには、用途 `agreement` の Grant（最長 24 時間）と当事者の状態記録が要る。
旧形式の委任は算入せず、認める設定もない。
詳細は [合意の仕様](docs/AGREEMENT.md) を参照。

## API

パッケージのエントリポイント

| サブパス | 役割 |
| --- | --- |
| `.` | 署名・検証、Ed25519 の `did:key`、正規化 JSON |
| `./trust` | Grant・状態記録・失効・署名者一覧と、旧形式の委任 |
| `./agreement` | 提案、意思表示への署名、証拠の取りまとめ、成立判定 |
| `./transport` | 署名の依頼・回収（予定、エントリのみ） |
| `./timestamp` | RFC 3161 の時刻証明の検証 |
| `./elements` | Web Components（予定、エントリのみ） |
| `./preact` | 任意の Preact UI とフック（予定、エントリのみ） |
| `./testing` | テスト用ユーティリティ |
| `./ui.css` | UI スタイル（予定、空のスタイルシート） |

## 設定

コア機能は Web フレームワークに依存しない。今後の署名の依頼・回収には、アプリ側が提供する
[mistlib](https://github.com/tik-choco-lab/mistlib) ノードを使う予定。

## ソースからのビルド

```sh
npm ci
npm run typecheck
npm test
npm run build
npm run test:package  # ビルドを npm pack し、インストールした状態で型と動作を確かめる（オフライン）
```

リポジトリに同梱した共通ベクタは tc-sign のチェックアウトなしでテストできる。
隣接する `../tc-sign` から更新する場合は `npm run vectors:sync` を実行する。

### リリース準備

`develop` で `just publish status` を実行し、現在と次のバージョンを確認する。
`just publish beta` または `just publish stable` でバージョンを更新し、検証後にリリースコミットを
`develop` に push する。予定のバージョンとコマンドを確認するには `--dry-run` を付ける。
`--push` を付けると続けて `guru merge main` を実行する。後から `develop` 上で実行することもできる。
CI は npm に beta 版を `next`、安定版を `latest` として公開待ちにし、`v<version>` タグを作成する。
メンテナは npmjs.com の **Staged Packages** または `npm stage approve <id>` で承認する。

## ステータス

開発途上。分離署名の作成と検証、信頼判定、RFC 3161 の時刻証明の検証、合意は実装済み。
通信と UI は今後の予定。

## ライセンス

[Mozilla Public License 2.0](LICENSE)

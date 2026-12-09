# mistsign と MISTL の連携

ファイルの電子署名は、`mistsign` の名前で次の 2 つの実装が担う。本人の DID と委任は MISTL が担う。
3 つは同じ署名形式を使うので、どれで作った署名も、ほかの 2 つで検証できる。

| 名前 | 置き場所 | 担当 |
| --- | --- | --- |
| mistsign CLI | Go 製。リポジトリは [tik-choco/tc-sign](https://github.com/tik-choco/tc-sign)（旧名 tc-sign） | 署名鍵の保管、署名、検証、時刻証明、失効、署名者の一覧、合意 |
| mistsign ライブラリ | [`@tik-choco/mistsign`](https://www.npmjs.com/package/@tik-choco/mistsign)（このリポジトリ） | Web アプリと Node.js での署名、検証、信頼の判定、合意。鍵は持たず、ホストが渡す `DidSigner` で署名する |
| MISTL | [tik-choco/mistl](https://github.com/tik-choco/mistl) | 本人のルート DID、leaf への委任の発行（`mistl key delegate`・`mistl key pair`） |

MISTL は署名の機能を持たず、本人を表す DID と委任だけを渡す。
署名は mistsign の鍵（leaf）で作り、MISTL の root から受けた委任を署名に添付する。
検証する人は MISTL の root DID を `--expect`（ライブラリでは `options.expect`）に指定する。
委任が有効な間、leaf の署名は root の署名として扱われる。

MISTL の `mistl sign`・`mistl verify` は、同じ引数で `mistsign sign`・`mistsign verify` を実行する入口で、
署名・検証の処理は mistsign が行う。MISTL は PATH 上の `mistsign`（なければ旧名 `tc-sign`）を使い、
環境変数 `MISTL_MISTSIGN` で場所を指定できる。見つからなければインストール手順を表示して終了コード 1 で終わる。
時刻証明、失効、署名者の一覧、合意は `mistsign` を直接使う。

## 互換のために変えないもの

名前は mistsign に統一するが、署名の互換を保つため次のものは変えない。

- 署名ファイルの形式: `type` の `tc-sign:signature`・`tc-sign:revocation`、拡張子 `.tcsig`、`v: 1`
- 委任の形式: mistseed・MISTL の `DelegationV1`（`v`・`root`・`leaf`・`iat`・`exp`・`sig`）
- 正規化 JSON と Ed25519 `did:key`
- mistsign CLI の鍵ストアの既定の場所と、旧名の環境変数 `TC_SIGN_HOME`・`TC_SIGN_TSA`・`TC_SIGN_TSA_ROOTS`（`MISTSIGN_` で始まる同名の変数を優先）

## インストール

```sh
# CLI（Go 1.26 以上）
go install github.com/tik-choco/tc-sign/cmd/mistsign@latest
mistsign --help

# Web アプリ・Node.js 22 以上
npm install @tik-choco/mistsign
```

MISTL の導入は [MISTL の README](https://github.com/tik-choco/mistl) を参照する。

## MISTL の DID で署名する（CLI）

```sh
# 1. MISTL の root DID を確かめる（検証する人に別の経路で伝える）
mistl key did

# 2. mistsign の署名鍵（leaf）を作る
mistsign key generate

# 3. MISTL の root から leaf へ委任し、mistsign に登録する（既定の期限は 60 日、--ttl で 1〜365 日）
mistl key delegate --leaf "$(mistsign key did)" > link.json
mistsign key link link.json

# 4. 署名する → report.pdf.tcsig（委任が添付される）
mistsign report.pdf

# 5. root DID を指定して検証する
mistsign verify --expect did:key:z6Mk... report.pdf
```

MISTL に `mistl key link-mistsign` がある版では、3 を 1 つのコマンドで行え、4・5 は
`mistl sign report.pdf`・`mistl verify --expect did:key:z6Mk... report.pdf` でも同じ結果になる。

委任が切れる前に 3 をもう一度実行して更新する。`mistsign key show` で委任の期限を確かめられる。
委任を添付せずに leaf として署名するには `mistsign sign --no-delegation` を使う。

## MISTL の DID で署名する（Web アプリ）

ブラウザーの鍵（leaf）への委任は、`mistl key pair` か `mistl key delegate --leaf` で受け取る。
受け取った `DelegationV1` を `signFile` に渡すと、委任を添付した署名になる。

```ts
import { signFile, verify, type DidSigner } from '@tik-choco/mistsign'
import type { DelegationV1 } from '@tik-choco/mistsign/trust'

async function signAsMistlIdentity(file: File, leaf: DidSigner, delegation: DelegationV1) {
  return signFile(file, leaf, { delegation }) // delegation.leaf は leaf.did と一致させる
}

async function checkMistlSignature(signature: Uint8Array, file: File, mistlRootDid: string) {
  const outcome = await verify({ signature, content: file, options: { expect: mistlRootDid } })
  return outcome.status === 'verified' // 0: verified、2: invalid、1: error（exitCode）
}
```

`signFile` は署名の前に委任を確かめ、期限外や leaf の不一致なら `invalid-delegation` で失敗する。

## 失効と時刻

- 委任の有効期間は署名日時（`signedAt`）で判定する。時刻証明がない場合、`signedAt` は署名者の自己申告になる。
  期限内の時刻を証明するには、mistsign CLI の `--timestamp` か `mistsign timestamp` で RFC 3161 の時刻証明を付け、
  ライブラリでは `options.timestamp` と `options.tsaRoots` を渡す。
- 失効文書（`tc-sign:revocation`）は root の鍵で署名する。MISTL は今は失効文書を作れないので、
  MISTL の root から出した委任は短い `--ttl` で範囲を限る。
- 検証では、失効文書を `--revocations`（ライブラリでは `options.revocations`）で渡す。
  root が失効させた leaf の署名は、失効より前の時刻を時刻証明で示せない限り無効になる（`revoked-without-timestamp`）。
  root 以外が出した失効文書は無効にせず、`revocationNotices` に載るだけになる。
- MISTL の root が出す失効文書は、次の形を root の鍵で署名したものになる。`signature` は `signature` を除いた正規化 JSON への
  Ed25519 署名（base64url）で、時刻はミリ秒 3 桁の UTC で書く。`src/interop.fixture.ts` が同じ文書を作り、
  `src/interop.test.ts` と `src/interop-cli.test.ts` がライブラリ・mistsign CLI・`mistl verify` で同じ判定になることを確かめる。

```json
{
  "type": "tc-sign:revocation",
  "v": 1,
  "fromId": "did:key:z6Mk...（MISTL の root DID）",
  "issuedAt": "2026-12-09T14:00:00.000Z",
  "revoked": [{ "leaf": "did:key:z6Mk...（leaf）", "revokedAt": "2026-12-09T14:00:00.000Z", "reason": "key compromised" }],
  "signature": "..."
}
```

## 連携の確認

[`test/interop/interop.json`](../test/interop/README.md) に、MISTL（`mistl key delegate`・`mistl key link-mistsign`・`mistl sign`）、
mistsign CLI、このライブラリで実際に作った署名と委任を置いている。鍵はすべて、公開したラベルの SHA-256 を種にしたテスト専用の鍵である。
`src/interop.test.ts` は、どの署名も MISTL の root DID の署名として検証でき、改変した内容と別の DID では無効になることを確かめる。

インストール済みの CLI でも確かめる場合は、実行ファイルを指定してテストを実行する。
CLI は検証（`verify`）だけを実行し、鍵ストアやデーモンには触れない。

```sh
MISTSIGN_CLI="$(command -v mistsign)" MISTL_CLI="$(command -v mistl)" npx vitest run src/interop-cli.test.ts
```

どちらか一方だけを指定してもよい。`MISTL_CLI` には `mistl verify` を含む版を指定し、
`mistl verify` が使う mistsign が PATH にない場合は `MISTL_MISTSIGN` も指定する。
mistl 0.4.0-beta.1 までの公開版には `mistl verify`・`mistl sign`・`mistl key link-mistsign` がなく、
テストは最初の確認で「`verify` がない」と示して失敗する。

公開する npm パッケージは `npm run build` のあと `npm run test:package` で確かめる。
`npm pack` した内容を一時的なプロジェクトに入れ、すべての `exports` の型と読み込み、署名と検証を、
インストールした利用者と同じ形で確かめる（ネットワークは使わない）。CI とリリースの前にも実行する。

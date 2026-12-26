# mistsign と MISTL の連携

ファイルの電子署名は、`mistsign` の名前で次の 2 つの実装が担う。本人の DID と Grant の発行は MISTL が担う。
3 つは同じ署名形式を使うので、どれで作った署名も、ほかの 2 つで検証できる。

| 名前 | 置き場所 | 担当 |
| --- | --- | --- |
| mistsign CLI | Go 製。リポジトリは [tik-choco/tc-sign](https://github.com/tik-choco/tc-sign)（旧名 tc-sign） | 署名鍵の保管、署名、検証、時刻証明、失効、署名者の一覧、合意 |
| mistsign ライブラリ | [`@tik-choco/mistsign`](https://www.npmjs.com/package/@tik-choco/mistsign)（このリポジトリ） | Web アプリと Node.js での署名、検証、信頼の判定、合意。鍵は持たず、ホストが渡す `DidSigner` で署名する |
| MISTL | [tik-choco/mistl](https://github.com/tik-choco/mistl) | 本人のルート DID、leaf への Grant の発行（`mistl key link-mistsign`・`mistl key delegate`・`mistl key pair`）、端末の一覧と失効を載せた状態記録 |

MISTL は署名の機能を持たず、本人を表す DID と Grant だけを渡す。
署名は mistsign の鍵（leaf）で作り、MISTL の root から受けた用途 `file-sign` の Grant を署名に添付する。
検証する人は MISTL の root DID を `--expect`（ライブラリでは `options.expect`）に指定する。
Grant が有効な間、leaf の署名は root の署名として扱われる。

MISTL の `mistl sign`・`mistl verify` は、同じ引数で `mistsign sign`・`mistsign verify` を実行する入口で、
署名・検証の処理は mistsign が行う。MISTL は PATH 上の `mistsign`（なければ旧名 `tc-sign`）を使い、
環境変数 `MISTL_MISTSIGN` で場所を指定できる。見つからなければインストール手順を表示して終了コード 1 で終わる。
時刻証明、失効、署名者の一覧、合意は `mistsign` を直接使う。

## 互換のために変えないもの

名前は mistsign に統一するが、署名の互換を保つため次のものは変えない。

- 署名ファイルの形式: `type` の `tc-sign:signature`・`tc-sign:revocation`、拡張子 `.tcsig`、`v: 1`
- 旧形式の委任 `DelegationV1`（`v`・`root`・`leaf`・`iat`・`exp`・`sig`）の読み方。既定では拒否し、明示したときだけ読む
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

# 3. MISTL の root から file-sign の Grant を受け取り、mistsign に登録する（既定は 7 日、--ttl で最長 14 日）
mistl key link-mistsign

# 4. 署名する → report.pdf.tcsig（Grant が添付される）
mistsign report.pdf

# 5. root DID を指定して検証する
mistsign verify --expect did:key:z6Mk... report.pdf
```

Grant に対応した版の MISTL と mistsign CLI が要る。4・5 は
`mistl sign report.pdf`・`mistl verify --expect did:key:z6Mk... report.pdf` でも同じ結果になる。

`file-sign` の Grant は自動では更新されない。切れる前に 3 をもう一度実行する。
3 が渡すのは `file-sign` だけで、合意書に使う `agreement` の Grant（最長 24 時間）は `--agreement` を付けたときだけ渡す。
Grant を添付せずに leaf として署名するには `mistsign sign --no-delegation` を使う。

## MISTL の DID で署名する（Web アプリ）

ブラウザーの鍵（leaf）への Grant は、`mistl key pair` か `mistl key delegate --leaf <DID> --use file-sign` で受け取る。
`file-sign` は既定では渡されず、利用者が用途を明示したときだけ発行される。
受け取った `GrantV1` を `signFile` に渡すと、Grant を添付した署名になる。

```ts
import { signFile, verify, type DidSigner } from '@tik-choco/mistsign'
import type { GrantV1, StateV1 } from '@tik-choco/mistsign/trust'

async function signAsMistlIdentity(file: File, leaf: DidSigner, grant: GrantV1) {
  return signFile(file, leaf, { grant }) // grant.use は file-sign、grant.aud は leaf.did
}

async function checkMistlSignature(signature: Uint8Array, file: File, mistlRootDid: string, states: StateV1[]) {
  const outcome = await verify({ signature, content: file, options: { expect: mistlRootDid, states } })
  return outcome.status === 'verified' // 0: verified、2: invalid、1: error（exitCode）
}
```

`signFile` は署名の前に Grant を確かめ、用途違い、期限外、leaf の不一致なら `invalid-grant` で失敗する。

### Grant の検証

形式と検証の順序は protocol の `docs/plans/auth/grant.md` と `state.md` に従う。`.tcsig` での扱いは次のとおり。

- 署名文書の `grant` に、Grant を JSON オブジェクトのまま 1 つ入れる。外側の署名が `sig` を含む Grant 全体を保護する。
  `type` と `v` は変えない。`grant` を知らない版は leaf の直接署名と読むので、root を `expect` に指定すれば拒否する。
- 正規化 JSON で 8,192 バイトまで。`rel` は `device`、`par` は `null` に限る。`lim` があれば、検証者の間で使用量を数えられないので拒否する（`reason` は `limit`）。`grant` と `delegation` の両方があれば拒否する。
- 求める用途は `file-sign`、操作は `sign`、資源は `*`。判定時刻は、時刻証明があればその時刻、なければ `signedAt`。
- 満たさなければ署名全体を `invalid`（`invalid-grant`）にする。leaf の直接署名としては扱わない。落ちた検査は `result.grant.reason` に入る。
- `to` のある Grant は、検証者の DID を `options.verifier` に渡したときだけ照合できる。

root の状態記録は `options.states` に渡す。端末と Grant の失効、番号の衝突、root 鍵の引き継ぎを判定する。

| 状態 | 結果 |
| --- | --- |
| 24 時間以内の記録がない | 有効のまま `revocation-unchecked` の注意が付く。`requireState: true` なら `invalid-grant` で拒否し、`reason` は `state-unavailable` か `state-stale` |
| 端末か Grant が失効している、root が引き継がれている | 拒否。時刻証明で失効より前と示せる署名だけは有効 |
| 番号が衝突している | 拒否 |
| root の直接署名で、記録に衝突か引き継ぎがある | `state-conflict`、`root-retired` で拒否 |

本人の root の鍵による署名だけを認めるアプリは `directOnly: true` を渡す（`delegation-not-allowed`。CLI では
`mistsign verify --direct-only`）。mistsign の鍵による署名は Grant によるものなので、認められない。

### 旧形式の委任

`DelegationV1` には用途の欄がなく、チャットのために委任した鍵でも root の署名を作れた。そのため、`DelegationV1` が付いた
署名は既定で拒否し（`legacy-delegation-not-allowed`）、`signFile` と `signDecision` も新しく作らない。

- Grant 以前に署名したファイルを確かめるときだけ、`options.allowLegacyDelegation: true` を渡す。結果には必ず
  `delegation.legacy: true` と `legacy-delegation` の注意が付くので、利用者に「旧形式の委譲」と示す。この設定では以前と同じく、委任が無効なら leaf の直接署名として扱う。
- 合意書では旧形式の意思表示を算入しない。認める設定はない。
- root の鍵による直接署名は、この変更の影響を受けない。

## 失効と時刻

- Grant の有効期間は署名日時（`signedAt`）で判定する。時刻証明がない場合、`signedAt` は署名者の自己申告になる。
  期限の切れた鍵でも、日時を過去に偽れば有効と判定される。防ぐには `requireTimestamp: true` を使う。
  期限内の時刻を証明するには、mistsign CLI の `--timestamp` か `mistsign timestamp` で RFC 3161 の時刻証明を付け、
  ライブラリでは `options.timestamp` と `options.tsaRoots` を渡す。
- 失効文書（`tc-sign:revocation`）は root の鍵で署名する。MISTL の root が Grant を渡した leaf は、
  `mistl key revoke` がある版の MISTL で失効させる（後述）。ルート鍵を MISTL の外に書き出して
  `mistsign key revoke` で署名する方法は、鍵の置き場所を増やすので使わない。`mistsign key revoke` は
  mistsign 自身の鍵が root のとき（leaf への委任を mistsign で出したとき）に使う。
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

## 失効の発行・配布・取得・検証

失効文書は署名済みの JSON ファイルで、配布の仕組みは mistsign にも MISTL にもない。
発行した人が、署名を確かめる人に配る。新しい仕組みは足さず、次の役割で扱う。

| 段階 | 担当 | 方法 |
| --- | --- | --- |
| 発行 | MISTL（root の鍵を持つ） | `mistl key revoke --leaf <leaf DID> [--at <時刻>] [--reason <理由>] -o revocations.json`。署名は MISTL のデーモンが行い、ルート鍵は外に出ない |
| 発行 | mistsign CLI（mistsign の鍵が root のとき） | `mistsign key revoke --leaf <leaf DID> ... -o revocations.json` |
| 配布 | 発行した人 | 署名と一緒に置く、Web サイトや共有フォルダーに置くなど、root DID を伝えたのと同じ信頼できる経路で渡す。文書は root の署名で守られるので、置き場所自体は改変から守らなくてよい |
| 取得 | 検証する人・ホストアプリ | 受け取ったファイルを読む。ライブラリはネットワークから取りに行かないので、取得するかどうかと取得元はホストアプリが決める |
| 検証 | mistsign CLI・ライブラリ・`mistl verify` | `--revocations FILE`（ライブラリでは `options.revocations`）に渡す。3 つとも同じ判定になる |

- `mistl key revoke` が出す文書には、その root が以前に失効させた leaf もすべて含まれ、同じ leaf の `revokedAt` は最初の時刻のまま残る。
  そのため、配るのは最新の 1 つでよく、古い文書を渡しても失効が取り消されることはない。別の端末で作った文書は `--from` で引き継ぐ。
- 検証では複数の文書を渡せる。同じ leaf について root の文書が複数あれば、最も早い `revokedAt` を使う。
- 形式や署名が正しくない文書が 1 つでもあると、検証全体が `invalid-revocation` のエラー（終了コード 1）になる。
  取得した文書をまとめて渡すホストアプリは、先に `@tik-choco/mistsign/trust` の `verifyRevocation` で確かめ、
  正しくない文書を除いてから渡す。
- `--at` に過去の時刻を指定すると、それ以降の署名を無効にできる（鍵が漏れた時刻が分かっている場合）。
  それより前の署名を有効に保つには、署名に RFC 3161 の時刻証明が必要になる。
- 失効文書はファイル署名の検証だけで使う。P2P では状態記録を使う。失効文書は Grant の
  `id` ごとの失効を表せないので、ファイル署名でも状態記録（`options.states`）を渡せるなら併用する。

```ts
import { verify } from '@tik-choco/mistsign'
import { verifyRevocation } from '@tik-choco/mistsign/trust'

async function verifyWithRevocations(signature: Uint8Array, file: File, rootDid: string, fetched: string[]) {
  const revocations = []
  for (const doc of fetched) if (await verifyRevocation(doc)) revocations.push(doc)
  return verify({ signature, content: file, options: { expect: rootDid, revocations } })
}
```

## 連携の確認

[`test/interop/interop.json`](../test/interop/README.md) に、MISTL（`mistl key delegate`・`mistl key link-mistsign`・`mistl sign`）、
mistsign CLI、このライブラリで実際に作った、旧形式の委任による署名を置いている（検証には `allowLegacyDelegation` が要る）。
Grant による署名の事例は [`test/auth/file-sign.json`](../test/auth/README.md) にあり、CLI と共有する。鍵はすべて、公開したラベルの SHA-256 を種にしたテスト専用の鍵である。
`src/interop.test.ts` は、どの署名も MISTL の root DID の署名として検証でき、改変した内容と別の DID では無効になることを確かめる。

`mistlRevoke` には、`mistl key revoke`（作業中の MISTL develop を `--state-dir` で隔離して実行）が実際に発行した失効文書 2 通と、
`mistl key link-mistsign` で紐づけた mistsign CLI の鍵の署名を置いている（[tik-choco/tc-sign](https://github.com/tik-choco/tc-sign) の
`testdata/mistl-interop` と同じデータ。ルート鍵は使い捨てのインスタンスが作り、外に出さず、保存していない）。
テストは、失効文書がどちらも `verifyRevocation` に通り、2 通目が 1 通目の項目を引き継いでいること、
失効前は root の署名として有効で、どちらの文書を渡しても `revoked-without-timestamp` で無効になること、
別の root の失効文書は通知だけになり、項目を書き換えた文書は `invalid-revocation` になることを確かめる。

インストール済みの CLI でも確かめる場合は、実行ファイルを指定してテストを実行する。
CLI には旧形式を読む `--allow-legacy-delegation` が要る。CLI は検証（`verify`）だけを実行し、鍵ストアやデーモンには触れない。

```sh
MISTSIGN_CLI="$(command -v mistsign)" MISTL_CLI="$(command -v mistl)" npx vitest run src/interop-cli.test.ts
```

どちらか一方だけを指定してもよい。`MISTL_CLI` には `mistl verify` を含む版を指定し、
`mistl verify` が使う mistsign が PATH にない場合は `MISTL_MISTSIGN` も指定する。
CLI のテストも、`mistlRevoke` の署名が失効文書なしで有効（終了コード 0）、失効文書ありで無効（終了コード 2）になることを確かめる。
mistl 0.4.0-beta.1 までの公開版には `mistl verify`・`mistl sign`・`mistl key link-mistsign` がなく、
テストは最初の確認で「`verify` がない」と示して失敗する。

公開する npm パッケージは `npm run build` のあと `npm run test:package` で確かめる。
`npm pack` した内容を一時的なプロジェクトに入れ、すべての `exports` の型と読み込み、署名と検証を、
インストールした利用者と同じ形で確かめる（ネットワークは使わない）。CI とリリースの前にも実行する。

## 0.2.0 安定版の公開条件

`@tik-choco/mistsign` の次期安定版を npm の `latest` にするのは、Grant に対応した
mistsign CLI（tc-sign）と MISTL（mistl）の両方が公開されてからとする。
0.2.0 ベータ版は旧形式の `DelegationV1` を既定で拒否するため、利用者が公開版の組み合わせで
Grant に移行できるまではベータ版を `next` に留め、`latest` を変更しない。

1. [tc-sign](https://github.com/tik-choco/tc-sign/releases) と [mistl](https://github.com/tik-choco/mistl/releases)
   それぞれの公開リリースを確認し、版番号と公開先の URL を記録する。両方ともその版を指定して導入する。
   開発ブランチのビルドや公開待ちの成果物は条件を満たさない。
2. テスト専用の環境で、上の「MISTL の DID で署名する（CLI）」に従い、`mistl key link-mistsign` で
   `file-sign` の Grant を発行し、CLI でテストファイルに署名する。`.tcsig` に `grant` が含まれ、
   同じ root DID を期待値にして `mistsign verify` と `mistl verify` がともに終了コード 0 を返すことを確かめる。
3. 同じ署名とファイルを 0.2.0 候補のライブラリで検証する。上の Web アプリの例に従い、
   `options.expect` に同じ root DID を指定し、旧形式の許可を有効にせずに `verified` になることを確かめる。
4. `npm ci`、`npm run typecheck`、`npm run build`、`npm run test`、`npm run test:package` を実行する。
   「連携の確認」の CLI テストも両方の公開版を指定して実行し、両方の結果を確認する。
   旧形式の署名を使うこのテストだけでは、手順 2・3 の Grant の確認はできない。

未確認の項目や失敗があれば公開を見送る。すべて通ったら、両方の版番号・公開先と検査結果を依頼者に示し、
**0.2.0 を `latest` として公開する明示的な承認を改めて得る**。
承認を得てから [README の公開手順](../README.ja.md#ソースからのビルド)（`just publish stable`）に進む。
npm の Staged Packages での承認は、この事前承認とは別に必要となる。

# mistsign:agreement v1 — 合意文書・意思表示・合意証拠束（仕様草案）

- 状態: **Draft 0.2**（§12 の推奨案をすべて採用。フェーズ3の TypeScript 参照実装と再生用ベクタを含む。wire の版候補は v1）
- 日付: 2026-12-02
- 対象: @tik-choco/mistsign / agreement
- 本文の「必須」「禁止」「推奨」は採用時の規範案を表す。末尾の未決事項にはこの草案で採用した暫定判断を明記する。

## 1. 目的・範囲・用語

### 1.1 目的と非目的

mistsign を、mistlib を利用するアプリに複数の当事者の署名による合意形成を追加する npm ミドルウェアとする。mistvault（分散保管）、mistai（AI の共有）と同じく、アプリが既存のノードや鍵を注入する。合意の生成・検証・集約は `@tik-choco/mistsign/agreement` で完結し、`mistlib`、配送サーバー、DID リゾルバ、ブラウザ UI を必須にしない。鍵管理はホストアプリが担い、既存の `DidSigner` を使う。

新規文書は `mistsign:*` の type で分離する。既存の `tc-sign:signature` v1（.tcsig）、`tc-sign:revocation`、protocol の Grant v1・状態記録 v1 と相互運用するが、それらの既存形式・意味・受理規則は変更しない。署名済みファイルを新たな合意の対象として組み込めるが、従来のファイル署名だけで合意への同意を意味しない。

この形式は、内容への承諾を証拠化するものであって、法的な契約成立、実在人物の本人性、法的代理権、支払・財産移転、業務の実行、完全な配送、分散合意アルゴリズム（Raft 等）による一意な履歴や不可逆の最終性を保証しない。電子契約にも使えるが、法令適合性の判断は別途必要。検証者が持っていない意思表示・失効情報の不存在も証明できない。

### 1.2 用語

| 用語 | 定義 |
| --- | --- |
| 提案 (proposal) | 対象・条件・当事者・成立条件等を固定した不変の JSON（`mistsign:agreement`）。これ自体は未署名。 |
| 提案者 (proposer) | 提案を提示する DID。提案内での宣言は署名者の認証を代替せず、作成だけで同意とはならない。 |
| 当事者 (party) | 提案に列挙された一意の主体 DID。原則 root DID（委任を使わない場合は署名鍵自身）。人・組織・独立したエージェントを表し得る。 |
| 役割 (role) | 当事者に提案内で割り当てられた役割。権限証明ではない。v1 では当事者につき一つ。 |
| 合意 ID | 提案の全内容を拘束する内容アドレス。版・当事者・条件等を一つでも変更すると変わる。 |
| 意思表示 (decision) | 特定の合意 ID に対して、当事者が署名した決定。leaf の署名を有効な委任により root へ帰属できる。 |
| 同意 (accept) | 提案全体への肯定。条件付き同意・一部同意は v1 では不可。 |
| 拒否 (reject) | 当該提案には同意しない旨。全体の拒否権とは限らず、成立条件に従う。 |
| 取り下げ (withdraw) | 自分の当該提案への同意・参加を取り下げる旨。v1 では当該 DID の全 accept に優先し、その提案中は再同意不可。提案全体の撤回とは別。 |
| 成立 (formed) | 検証者が所持する有効な証拠集合について成立条件が満たされた状態。後から反証、失効、証拠追加等で評価が変わり得る。 |
| 失効 (revocation) | 鍵・委任の使用停止に関する root の署名文書。合意そのものの取り消し・解除や期限切れとは異なる。 |
| 期限切れ (expired) | 成立に足りる期限内の証拠がなく、評価時刻が期限を超えた状態。成立済みの証拠を期限だけで無効にしない。 |
| 改訂 (revision) | 新しい提案として前版を参照すること。前版の同意を引き継がず、前版の法的効力も自動で消さない。 |
| 証拠束 (bundle) | 提案、意思表示、任意の補助証拠を一ファイルで運べる未署名のコンテナ。成立状態は保存値ではなく再計算する。 |

### 1.3 ユースケース

どの用途も同じ提案・意思表示・判定器で扱う。条件・特定用途の実行はホストアプリに任せる。

| ユースケース | purpose の例 | 対象・条件 | 当事者・成立条件 |
| --- | --- | --- | --- |
| 電子契約 | `mistsign:contract` | 契約 PDF の SHA-256 とサイズ、別紙、締結条件・対価・有効期間を terms に明示。 | 発注者 buyer・受注者 seller、all。双方の accept で成立。 |
| 利用許諾 | `mistsign:license` | 配布物・ライセンス文のハッシュ、利用範囲・期間・再配布・対価を明示。 | licensor と licensee、roles で各 1。許諾の発行・更新は新提案。 |
| 共同作業の承認 | `mistsign:collaboration-approval` | ファイル集合・編集後のスナップショット・コミット等の固定バイト列。条件に公開／マージの承認対象を記載。 | author 1、reviewer 3 の例では author 1 + reviewer 2 の roles。全員不要なため reviewer 1 名の拒否でも成立し得る。 |
| AI エージェント間の取引 | `mistsign:agent-transaction` | タスク仕様・成果物の形式・価格・通貨・数量・期限・取引固有参照を terms または名前空間付き extension に固定。金額は整数最小単位／10 進文字列。 | requestor と provider の root（又は独立エージェント DID）、all。v1 の leaf 委任は用途を制限しないので、現実の支払等はホストで承認・上限管理を別途行い、フェーズ6で権限を限定する。 |

納品・検収は、tc-sign DESIGN.md §7.5 と §8（フェーズ4）の問題意識に対応する。例: 納品ファイルと納品者の .tcsig のバイト列（必要なら別々の subject）を指定し、`purpose: "mistsign:delivery-acceptance"`、supplier/customer 各 1 を要件にする。supplier はこの納品・検収提案に同意、customer は検収条件に同意して accept。発注時と検収時で条件の異なる提案を分けられる。単なるファイル署名と検収意思は別 type・別署名である。tc-sign の `tc-sign:acceptance` は将来の別形式案であり、本仕様で定義・改名したり自動変換したりしない。

## 2. ワイヤ形式の共通規則

### 2.1 種別・正規化・型

| type | v | 意味 |
| --- | --- | --- |
| `mistsign:agreement` | 1 | 提案 |
| `mistsign:agreement-decision` | 1 | 意思表示（署名付き Mist wire） |
| `mistsign:agreement-bundle` | 1 | 証拠束 |
| `tc-sign:revocation` | 1 | 既存の失効文書をそのまま添付（新規定義ではない） |

`v` は JSON 整数で厳密に 1。type と v の組をディスパッチに用い、未対応の組を他形式として解釈してはならない。ファイル拡張子案は提案 .msagreement、意思表示 .msdecision、証拠束 .msbundle。拡張子は表示上の便宜であり、判定は type/v。いずれも UTF-8（BOM なし）の JSON オブジェクト。

**正規化プロファイル `tc-sign-stablejson/1`（本草案上の識別名）を新形式 v1 に固定する。** 実装の関数名、ライブラリの更新、送信者が指定するアルゴリズムで切り替えない。式 `C(x)` は tc-sign stablejson の結果を UTF-8 にしたバイト列であり、次を満たす。プロファイル名フィールドは wire に設けない。

- 全階層のオブジェクトキーを、デコード後の文字列の **UTF-8 符号なしバイト辞書順**で並べ、キー・値を個別に出力する。数値風キーも例外なし。配列は入力の順序を保持する。
- 余分な空白・改行なし。文字列は JSON.stringify と同じ最小エスケープ（引用符、バックスラッシュ、制御文字。その他の U+0000〜001F は小文字16進の \u00xx）。U+2028/U+2029 や <>&、/ はそのまま。Unicode の NFC/NFKC や改行変換はしない。
- tc-sign stablejson の数値表記は有限 binary64 の JS Number 最短表現（-0 → 0、1e-6 以上 1e21 未満の絶対値は十進表記、それ以外は指数表記等）。ただし **agreement v1 の受理値は下記の厳格な整数部分集合のみ**。整数はその十進表記に一意に決まる。
- `true`、`false`、`null` はそのまま。省略フィールドと null は別であり、任意フィールドに指定なく null を入れてはならない。既定値の補完、正規化前の配列ソート、文字列の trim は行わない。

入力は JSON 抽象値に変換する前に生バイト／トークンの検査を必須とする。（以下は **新 agreement 形式の追加制約**。既存 .tcsig のパーサを変更しない。）

1. 正しい UTF-8、BOM なし、JSON 構文、孤立サロゲートなし（文字リテラル・エスケープ双方）。重複キーは、エスケープをデコードした同一キーを全階層で拒否する。
2. すべての数値トークンは `^(?:0|-?[1-9][0-9]*)$` かつ厳密な整数範囲 −9007199254740991〜9007199254740991（±(2^53−1)）。-0、1.0、1e0、NaN/Infinity、範囲外は拒否し、丸めて受理しない。正負・上限等のフィールド個別制約はさらに適用する。
3. ネスト深さ最大128（最外オブジェクトを深さ1と数える）。JS API から直接構築する場合も同等の値検査（-0、穴のある配列、undefined、非プレーンオブジェクト、孤立サロゲート、循環、BigInt 等を拒否）を行う。生 JSON の重複キーはすでに JSON.parse 済みの値からは検出できないため、外部入力は原則バイト列で受ける。
4. 新形式の各オブジェクトは明記されたフィールドのみ許可する（extensions のデータ内部を除く）。組み込む Grant・状態記録・旧形式の DelegationV1・失効文書も agreement v1 の生 JSON 入力検査を満たすこと。Grant と DelegationV1 のフィールドは §4.2、状態記録は protocol の仕様、失効文書のフィールド・署名は既存 tc-sign 仕様に従い、それらを単独で検証する従来仕様は変えない。

| 論点 | tc-sign stablejson／既存署名入力 | mistseed envelope の canonicalJson／parseStrictJson | agreement v1 |
| --- | --- | --- | --- |
| キー順 | UTF-8 | UTF-16 コード単位 | UTF-8 |
| BMP 外のキー例 U+E000 と U+10000 | U+E000 が先 | U+10000 が先 | tc-sign と同じ |
| -0 | 正規化で 0、署名モードでも -0 を受理 | 拒否 | 入力時に拒否 |
| 重複キー | パースは後勝ち（ただし数値等の事前検査あり） | デコード後の重複を拒否 | 拒否 |
| 数値の境界 | 汎用 canonical は有限 binary64、小数等も可。署名入力は安全整数かつ整数の字句に限定 | 最短字句の安全整数のみ | 安全整数かつ最短字句のみ |

根拠: `tc-sign/docs/DESIGN.md` §1・§2、`tc-sign/testdata/vectors/README.md` と `stablejson.json`（utf8-order、negative-zero、duplicate-key、signature-safe-integers 等）、`mistsign/src/json.ts`、`mistseed/src/envelope/json.ts`。mistseed の別の旧 identity/stableStringify.ts（localeCompare を用いる）とも区別する。mistseed の canonicalJson を import して代用したり、複数方式を順番に試して成功したものを認めたりしてはならない。tc-sign と合う mistsign の canonicalJson を再利用し、合意専用の厳格入力検査を追加する。署名の payload とハッシュの正規化は常に同じプロファイル。

| 共通型 | 形式 |
| --- | --- |
| DID | Ed25519 did:key（did:key:z + base58btc(0xed 0x01 + 32 byte 公開鍵)、正規表記56文字）。復号と再符号化も検査し、位数の小さい公開鍵と正規でない符号化の公開鍵は拒否する。DID URL、did:web 等は v1 の署名鍵には不可。 |
| Digest | SHA-256 の小文字16進64桁。 |
| ContentId | `sha256:` + Digest（合意 ID・意思表示 ID）。 |
| Signature | Ed25519 64 byte の厳密なパディングなし Base64URL。非正規表記を拒否。 |
| Base64 | 標準 Base64 (+ /、必要な = を含む)、空バイト列は空文字列。非正規表記、余分な空白を拒否。 |
| Timestamp | UTC RFC 3339 の厳密な YYYY-MM-DDTHH:mm:ss.sssZ（実在する暦日、年0001〜9999、秒00〜59、ミリ秒3桁）。TSA の genTime は別途 tc-sign に従う精度で比較しミリ秒へ丸めない。 |
| Label | 大文字小文字を区別する ASCII `^[a-z][a-z0-9-]{0,63}$`（role、subject ID 等）。 |
| MediaType | ASCII 小文字の MIME type/subtype、各部分は `^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`、パラメータなし（例 application/pdf、application/vnd.example+json）。文字コード等が必要なら terms の条件や用途別仕様に明示。 |

### 2.2 サイズ制限（暫定の相互運用上限）

生の JSON バイト数と復号後サイズを検査し、無制限の割当て・再帰・署名検証を避ける。提案 1 MiB、単体意思表示 64 KiB、束 16 MiB（1 MiB = 2^20 byte）。束内部の提案・意思表示は C(x) のサイズも単体上限以下とする。対象 256 件以下、当事者 2〜256 件、束の意思表示 2048 件以下、失効文書 256 件以下（各 1 MiB、既存の revoked 10000件上限も適用）、時刻証明 2048 件以下（復号後 token 各64 KiB）、その他の証拠 256 件以下。束の全バイト上限も同時に満たす。外部ファイルはストリームで検証し、size は安全整数以下。文字列の長さは特記がない限りバイト数。リソース上限超過はエラーであり一部を黙って切り捨てない。大規模合意用の分割束は将来版。

## 3. 提案 — mistsign:agreement

### 3.1 JSON 例

以下の DID は既存 didkey.json の公開テスト鍵 Alice/Bob を使用。対象バイトは改行なしの ASCII "hello"（5 byte）。固定 nonce は例示用で、実運用では乱数生成する。後続の意思表示例の ID/署名はこの提案に対する実際の計算例。

```json
{
  "type": "mistsign:agreement",
  "v": 1,
  "nonce": "00112233445566778899aabbccddeeff",
  "purpose": "mistsign:collaboration-approval",
  "createdAt": "2026-12-02T00:00:00.000Z",
  "expiresAt": "2026-12-10T00:00:00.000Z",
  "proposer": "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH",
  "subjects": [
    {
      "id": "report",
      "name": "report.txt",
      "size": 5,
      "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
      "mediaType": "text/plain",
      "inlineBase64": "aGVsbG8="
    }
  ],
  "terms": {
    "mode": "inline",
    "mediaType": "text/plain",
    "text": "Approve publication of the report."
  },
  "parties": [
    {
      "did": "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH",
      "role": "author",
      "displayName": "Alice"
    },
    {
      "did": "did:key:z6MkomQfNpdiDe4CJNDKZ5aHqbexP4rqtb2TzohYkxkAzsXT",
      "role": "reviewer",
      "displayName": "Bob"
    }
  ],
  "formation": { "mode": "all" },
  "timePolicy": "self-declared-ok"
}
```

### 3.2 フィールド定義

表の「必」は必須、「任」は任意（省略可）。条件付き必須は欄内に記す。

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| type | 必 | string、`mistsign:agreement` |
| v | 必 | int、1 |
| nonce | 必 | string、暗号学的乱数16 byte の小文字16進32桁。独立の取引・改訂ごとに新規生成。 |
| purpose | 必 | string、§3.5 の用途識別子 |
| createdAt | 必 | Timestamp。提案者の申告時刻であって証明された作成時刻・開始時刻ではない。 |
| expiresAt | 任 | Timestamp、createdAt より後。意思表示の締切（包含）。省略は期限なし。 |
| proposer | 任 | DID、parties 内の一つ。単なる所属宣言であり投票・全体撤回権を付与しない。 |
| subjects | 必 | Subject[]（0〜256）。inline terms だけなら空配列可。id は配列内で一意。 |
| terms | 必 | Terms。本文を埋め込むか、固定 subject を参照する。 |
| parties | 必 | Party[]（2〜256）。DID 重複不可。 |
| formation | 必 | Formation（§3.4）。空の要件/実現不可能な要件を拒否。 |
| timePolicy | 必 | string、`self-declared-ok` または `timestamp-required`（§6.2）。 |
| supersedes | 任 | ContentId、直前の提案 ID 一つ。 |
| extensions | 任 | §3.5 の Extensions |
| criticalExtensions | 任 | string[]、一意、extensions 内に実在する名前だけ。 |

**Subject**: byte 単位で対象を拘束する。ファイル・任意データ・署名済み文書等を区別なく扱う。

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| id | 必 | Label、提案内識別子 |
| sha256 | 必 | Digest、実際の対象バイト列のハッシュ |
| size | 必 | int、0〜2^53−1、バイト数 |
| mediaType | 必 | MediaType |
| name | 任 | string、表示用の名前（最大255 byte、制御文字・パス区切り禁止）。保存パスとして使用しない。 |
| inlineBase64 | 任 | Base64、対象の生バイト列。復号後に size と sha256 が一致すること。 |

対象が JSON の場合も v1 はそのデータの「生バイト列」をハッシュする。JSON 内容の再正規化を暗黙に行わない（必要ならアプリが合意に先立ち canonical bytes を生成し、条件でそのスキーマ／形式を識別する）。ファイル名・メディアタイプは署名対象だが、実際の OS のファイル名や MIME 推定結果が違うだけでハッシュ不一致とはしない。メディアタイプは実ファイルの安全性を保証しない。

**Terms**: mode による排他的な union。

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| mode | 必 | `inline` 又は `subject` |
| mediaType | inline で必 | `text/plain` 又は `text/markdown`。文字列は UTF-8 として解釈。subject では存在禁止。 |
| text | inline で必 | string、空でない（最大256 KiB）。原文の改行等を保持する。subject では存在禁止。 |
| subjectId | subject で必 | Label、subjects 内の id と一致。inline では存在禁止。 |

参照例: `{"mode":"subject","subjectId":"contract-pdf"}`。URL だけの可変参照を条件そのものにすることは禁止。URL を terms 内に書くことはできるが、取得先・取得時点の内容を固定する必要がある資料は別の Subject にする。外部の取得先はホストの保存・配送設定とし、検証器は自動取得しない。inline terms または inlineBase64 は提案署名前に含め、後から実データだけを追加する場合は束に添付する（§5）。

**Party**:

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| did | 必 | DID、一意の根本的な当事者識別子 |
| role | 必 | Label、一人一役 |
| displayName | 任 | string、非空・最大200 Unicode スカラー、制御文字禁止。表示用の自己申告ラベル。 |

displayName は **提案の署名／ハッシュ対象に含める**。契約者名の見かけの差し替えを防ぎつつ、真正な本人性は別の信頼設定で確認する。署名対象外のローカル連絡先名（署名者一覧で照合した名前等）は UI が別欄で表示し、提案内の表示名と混同しない。表示名を修正する場合は新提案が必要。DID と役割も含む。DID は暗号鍵を識別するが、一つの DID = 一人の実在人物とは保証しない。

### 3.3 合意 ID と改訂

```text
P = strictParseAndValidate(proposalBytes)
agreementId = "sha256:" + lowerHex(SHA-256(C(P)))
```

全フィールドを対象にし、除外フィールドはない。type/v が含まれるため用途のドメイン分離となる。提案自体に agreementId や signature、成立状態を入れて自己参照を作らない。例の ID:

```
sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6
```

整形（インデント・行末・外側の空白・オブジェクトキーの並べ替え）だけでは変化しない。値・配列順序・任意フィールドの有無・Unicode の表現の実質的な文字列差・nonce は変化を起こす。比較は再計算した ID で行う。

提案を変更したいときは新規 nonce を発行し、supersedes に旧 ID を書く。新旧の意思表示は別々に署名する。自分自身の ID 参照は拒否し、旧提案を同時に持つときは参照と循環を確認する。旧提案を持たないオフライン検証でも現 proposal は検証できるが、改訂関係は未確認とする。旧 ID を参照するだけで旧合意の失効、相手の承認、最新版の唯一性は証明できない。旧版への参照を入れた改訂が並行分岐する場合はアプリが選択する。

### 3.4 成立条件 Formation

排他的 union。N = parties.length、n(r) = role r の当事者数。すべての数は正の安全整数。追加フィールドは禁止。

| mode | 必須の追加フィールド | 制約・成立条件 |
| --- | --- | --- |
| all | なし | N 名全員が有効な accept |
| threshold | minAccept: int | 1 ≤ minAccept ≤ N、異なる DID が minAccept 名以上 |
| roles | required: object (role → int) | 空不可、role は parties に存在、各 1 ≤ required[r] ≤ n(r)、列挙された **すべて** の役割の必要数を満たす。未列挙の役割は必須数 0。 |

例:

```json
{"mode":"threshold","minAccept":2}
```

```json
{"mode":"roles","required":{"author":1,"reviewer":2}}
```

役割別条件は当事者の DID が複数の役割を兼務しないため計数が単純になる。all は threshold N と意味上同じでも別 JSON の別提案。M-of-N で少数の拒否を無条件の veto にしない。特定当事者の拒否権が必要なら一人だけの専用 role を必須とするか all を使う。AND/OR の再帰式、重み付き投票、複数役割、別個の全体 veto は v1 の非対象。

### 3.5 用途分類・拡張

purpose は `<namespace>:<label>`（namespace は `mistsign` 又は小文字 ASCII の逆 DNS 名（2セグメント以上、各セグメントは英数字で始終し内部に "-" 可、namespace 全体は255 byte 以下）、label は Label）。v1 の推奨予約値は §1.3 の4種類と `mistsign:delivery-acceptance`。用途は提案 ID 経由で署名に拘束される。未知の分類も汎用合意として構文検証できるが、その業務上の意味は解釈しない。ホストは実行前に purpose の許可リスト、利用文脈、条件を必ず照合する。type は署名行為の種類、purpose は合意の用途という別の層であり、type の検査だけで特定の取引を許可しない。

extensions は object。名前は小文字 ASCII の逆 DNS ベース（少なくとも2セグメントの組織ドメインを逆順にした接頭辞 + "." + Label、各セグメントは英数字で始終し内部に "-" 可、全長255 byte 以下）。例 `com.example.payment`。例外として `mistsign.<label>` を予約し、mistsign プロジェクト以外は使わない。名前の登録・ドメイン所有が暗号的に証明されるわけではないのでアプリが管理する。

各値の型は `{"v": <正の整数>, "data": <JSON値>}`。data も §2 の制約を受ける。criticalExtensions は理解しなければ検証を完了してはならない拡張名のリスト。未知の名前または未対応の拡張 v が critical なら `unsupported-critical-extension`（error、成立扱い不可）。非 critical の未知拡張はハッシュ・署名対象のまま保持し、計数・本人性・権限・条件の実行に解釈を加えない。必須の安全条件やユーザーが理解しなければならない条項は安易に非 critical にしない。v1 コアは拡張ハンドラなしなら全 critical 拡張を拒否する。意思表示にも同じ型の extensions/criticalExtensions を用意する（§4）。提案が要求する拡張を意思表示側が外しても免除にはならない。

```json
{
  "extensions": {
    "com.example.payment": {
      "v": 1,
      "data": {"currency":"JPY","minorUnits":12000}
    }
  },
  "criticalExtensions": ["com.example.payment"]
}
```

これはフィールド抜粋で、当該拡張を実装しない検証者には成立を主張できない。

## 4. 意思表示 — mistsign:agreement-decision

### 4.1 JSON 例と署名対象

§3 の提案に Alice の root 鍵自身が同意した例（テスト鍵の署名）。

```json
{
  "type": "mistsign:agreement-decision",
  "v": 1,
  "agreementId": "sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6",
  "party": "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH",
  "fromId": "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH",
  "decision": "accept",
  "signedAt": "2026-12-02T00:01:00.000Z",
  "signature": "-fn75wHXDp2QKx0PnLEc06MykCEJXoeZKzDlA1sEO1S2gmjLw5DYsYu2VRNytIYr_ez9LBOG2eJmqo6eB_TdCA"
}
```

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| type | 必 | string、`mistsign:agreement-decision` |
| v | 必 | int、1 |
| agreementId | 必 | ContentId、対象提案の再計算 ID と完全一致 |
| party | 必 | DID、parties に存在し、検証後に帰属した当事者と一致 |
| fromId | 必 | DID、実際に署名した root 又は leaf |
| decision | 必 | string、`accept` / `reject` / `withdraw` のいずれか |
| signedAt | 必 | Timestamp、署名者の自己申告。時刻証明とは別。 |
| comment | 任 | string、最大4 KiB。説明に留め、条件の追加・変更や条件付き同意を表せない。 |
| grant | 任 | Grant v1（用途 `agreement`）、§4.2。正規化 JSON で最大 8,192 byte |
| stateDigest | 条件付き | lowerHex(SHA-256(C(状態記録)))、64 文字。grant があるときだけ必須 |
| delegation | 任 | 旧形式の DelegationV1、§4.2。読めるが算入しない。grant と同時には使えない |
| extensions | 任 | Extensions、§3.5 |
| criticalExtensions | 任 | string[]、§3.5 |
| signature | 必 | Signature |

```text
unsigned = D からトップレベルの signature だけ除外したもの
payload  = C(unsigned)
D.signature = base64url_no_padding(Ed25519.Sign(fromId の秘密鍵, payload))
decisionId  = "sha256:" + lowerHex(SHA-256(C(D)))
```

decisionId は派生値であり D 自体に入れない。signature を含めた文書全体のハッシュなので、署名も固定する。既存 wire.ts の signingPayload/signWire/verifyWire（全フィールドから signature だけ除外）の方法と揃える。署名対象の type/v/decision/agreementId/party は全て必須。別の合意、別の用途の署名、同意から拒否又は取り下げへの置換は検証に通らない。提案への署名もどき、.tcsig の署名の引用、配送メッセージ署名だけを意思表示として数えない。

作成時は不変の提案を厳格検査して ID を計算し、対象・条件・当事者・成立条件・期限・要求される拡張を当事者に提示してから決定に署名する。署名直前に snapshot を取り、署名者・party の一致と委任を署名時刻で確認し、期限後の新規の意思表示を作らない。外部 DidSigner の返した署名を fromId の鍵で自己検証する。署名後に comment 等を追加変更してはならない。

### 4.2 委任と当事者の帰属

- 直接署名: grant も delegation も存在しなければ署名鍵 DID = fromId = party が必須。
- 端末の署名: grant に、当事者の root が端末へ出した Grant v1（protocol の `docs/plans/auth/grant.md`）を 1 つ入れる。iss=party、aud=fromId が必要で、違えば party-mismatch。grant 全体（sig も含む）は外側の意思表示署名で拘束される。
  - 用途 `agreement`、操作 `accept`、資源は agreementId（`*` も可）。`accept` の Grant は、同じ合意への reject と withdraw にも使える。`rel` は `device`、`par` は null、期間は最大 24 時間。`lim` は使えない。`to` があればローカル方針の verifier を含むこと。判定時刻 t は nbf−2分 ≤ t < exp。
  - stateDigest は、意思表示の時点で最新の、当事者の状態記録 v1 の digest。意思表示の署名と、decisionId を対象とする時刻証明の両方で固定される。記録そのものは束の states に入れる。
  - 検証では、束と検証者の手元の状態記録を合わせて使う。stateDigest が指す記録そのものが、無いか t + 5 分より後の発行なら `state-unavailable`、t の 24 時間前より古ければ `state-stale`、devices に fromId を載せていなければ `device-unlisted`。ほかに、t + 5 分までに発行された最新の記録が t から 24 時間以内で、devices に fromId を載せていること、番号の衝突が無いことを確かめる。
  - 満たさない Grant は票の除外理由 invalid-grant になり、落ちた検査を `grant.reason` に入れる。
- 無効な Grant は root 帰属を絶対に認めない。**明示した party が厳密な投票主体であるため、添付した Grant が無効なら票を採用しない**。leaf 自身の暗号署名の有効性は診断に残す。leaf 自身を当事者として投票するなら grant なしの意思表示が必要。
- 旧形式: DelegationV1（`{"v":1,"root":DID,"leaf":DID,"iat":Timestamp,"exp":Timestamp,"sig":Signature}`、6 フィールドのみ）には用途が無く、チャット用に委任した鍵でも合意できてしまう。以前の束を読めるように形と party=root・fromId=leaf の対応だけを検査し、**委任の有効性にかかわらず算入しない**（legacy-delegation）。算入を認める設定は置かない。新しく作ることもしない。
- 既存 tc-sign §7.2 と同様、失効文書は主張された root と fromId の組に適用し、Grant や委任が無効だからといって無視しない。失効の扱いは §6.3。
- 複数端末の fromId が異なっても、有効な Grant による同じ party は一人と数える。root 自身の署名も同じ集合に属す。閾値計数に使うキーは leaf ではなく party。同じ leaf が別 root から正当に Grant を受けることはあり得るため、実世界の主体の一意性はローカル信頼方針で確認する。root とその leaf を別々の当事者として列挙しないことを推奨する（全委任情報を知らなければ検出不能）。
- Grant が制限するのは用途・合意書・期間・検証者であり、価格などの条件は制限しない。権限限定が必要な取引では直接 root 署名に限定するか、§8 の将来拡張を必須にする。

### 4.3 複数の決定の意味（順序に依存しない v1 案）

同じ agreementId + party のすべての有効な意思表示を集合として扱う。完全に同じ decisionId は何度来ても1件。単に更新時刻の遅い署名に上書きしない。

| 当事者の有効証拠集合 | 有効票 |
| --- | --- |
| accept が1件以上あり、reject/withdraw がない | A（同意、1人分） |
| reject 又は withdraw が1件以上ある | B（拒否側、0票、当該提案では再同意不可） |
| どちらもない | U（未回答／適格な証拠なし） |

reject と withdraw の意味上の理由は区別して返す。withdraw は参照先の accept が未到着でも適用し、当事者の全 accept を対象とする。時刻順を証明せず競合を解決するためである。accept と否定側の両方があれば `conflicting-decisions` の注意を付け、後者を優先する。負の票は当人にだけ効き、他人の票を消さない。同意を取り下げたが撤回をさらに撤回したい／交渉をやり直したい場合は改訂した新しい提案を作る。

v1 は不可逆の「成立イベント」を定義しない。成立を見たピアが取り下げを受信する前後で異なる判定を持ち得る。既知の集合が同じで、同じ検証時刻・信頼設定なら同じ結果になるが、未知の証拠は存在しないとは断言できない。署名を含む束を保存して「当時持っていた証拠では成立していた」ことと、後から得た証拠による再評価を区別する。期限内の取り下げが後着した場合も再計算する。合意後の解除・提案全体の取り消しは新提案による別の合意又は将来の明示的な手続に委ねる。

## 5. 証拠束 — mistsign:agreement-bundle

### 5.1 JSON 例

一つのファイルを渡せば、提案とその合意 ID に束縛された意思表示の署名を検証できる。以下は §3 の proposal と Alice/Bob の同意を収録した完全な小サイズ例。固定検証時刻を 2026-12-03T00:00:00.000Z とすると formed、内容も内包されているため contentStatus=verified。ただし時刻・本人性は未確認。

```json
{
  "type": "mistsign:agreement-bundle",
  "v": 1,
  "agreementId": "sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6",
  "proposal": {
    "type": "mistsign:agreement",
    "v": 1,
    "nonce": "00112233445566778899aabbccddeeff",
    "purpose": "mistsign:collaboration-approval",
    "createdAt": "2026-12-02T00:00:00.000Z",
    "expiresAt": "2026-12-10T00:00:00.000Z",
    "proposer": "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH",
    "subjects": [
      {
        "id": "report",
        "name": "report.txt",
        "size": 5,
        "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        "mediaType": "text/plain",
        "inlineBase64": "aGVsbG8="
      }
    ],
    "terms": {
      "mode": "inline",
      "mediaType": "text/plain",
      "text": "Approve publication of the report."
    },
    "parties": [
      {
        "did": "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH",
        "role": "author",
        "displayName": "Alice"
      },
      {
        "did": "did:key:z6MkomQfNpdiDe4CJNDKZ5aHqbexP4rqtb2TzohYkxkAzsXT",
        "role": "reviewer",
        "displayName": "Bob"
      }
    ],
    "formation": { "mode": "all" },
    "timePolicy": "self-declared-ok"
  },
  "decisions": [
    {
      "type": "mistsign:agreement-decision",
      "v": 1,
      "agreementId": "sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6",
      "party": "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH",
      "fromId": "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH",
      "decision": "accept",
      "signedAt": "2026-12-02T00:01:00.000Z",
      "signature": "-fn75wHXDp2QKx0PnLEc06MykCEJXoeZKzDlA1sEO1S2gmjLw5DYsYu2VRNytIYr_ez9LBOG2eJmqo6eB_TdCA"
    },
    {
      "type": "mistsign:agreement-decision",
      "v": 1,
      "agreementId": "sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6",
      "party": "did:key:z6MkomQfNpdiDe4CJNDKZ5aHqbexP4rqtb2TzohYkxkAzsXT",
      "fromId": "did:key:z6MkomQfNpdiDe4CJNDKZ5aHqbexP4rqtb2TzohYkxkAzsXT",
      "decision": "accept",
      "signedAt": "2026-12-02T00:02:00.000Z",
      "signature": "Vfny7xG86PpeCs92zzXVAK3TLp8IotkGRrXKJo0mlWaHA3eEJMlomsgh1eqLYEZ5ivU3XrTyrdBwADRDEaqyAw"
    }
  ],
  "contents": [],
  "timestamps": [],
  "revocations": [],
  "proofs": []
}
```

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| type | 必 | string、`mistsign:agreement-bundle` |
| v | 必 | int、1 |
| agreementId | 必 | ContentId、proposal から算出した値と一致 |
| proposal | 必 | mistsign:agreement v1 オブジェクト、1件 |
| decisions | 必 | mistsign:agreement-decision v1[]（0件以上）。全て同じ agreementId。完全重複は計数しない。 |
| contents | 任 | ContentAttachment[]。対象の生バイトを後で添付できる。 |
| timestamps | 任 | TimestampAttachment[]、RFC 3161 の時刻証明（署名後取得）。 |
| revocations | 任 | `tc-sign:revocation` v1[]、署名を含む既存形式の完全なオブジェクト。変換しない。 |
| states | 任 | 状態記録 v1[]（protocol の `docs/plans/auth/state.md`）、最大 256 件、1 件 48 KiB まで。Grant による意思表示の stateDigest が指す記録を含める。空なら省略する（Grant を知らない実装が空の束を読めるように）。 |
| proofs | 任 | ProofAttachment[]、将来の型付き補助証拠（§8）。 |

省略された各任意配列は空集合と同じ扱い（束自体は署名対象ではない）。`formed`、票数、本人確認済みフラグ、信頼ルートなどの権威ある判定値は束に入れない。自己申告値によって検証を省略してはならない。

**ContentAttachment**

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| subjectId | 必 | Label、proposal.subjects の id を参照 |
| dataBase64 | 必 | Base64、対象の生バイト列 |

contents は一 subjectId につき高々1件（inlineBase64 もあるなら両方とも一致を検査）。内容が提案の size と sha256 に厳密に一致すること。添付がなければホストから渡されたローカル対象ファイルも照合できる。埋込み本文と添付を含む束なら資料確認も一ファイルで可能。分離対象がある場合、束だけで署名と合意 ID の検証はできるが、対象バイト列と条件資料の確認には実データが必要となる。

**TimestampAttachment**

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| decisionId | 必 | ContentId、束内の意思表示を signature 込みでハッシュした ID |
| tokenBase64 | 必 | Base64、RFC 3161 TimeStampToken（CMS ContentInfo DER、TimeStampResp ではない）、復号後最大64 KiB |

messageImprint = SHA-256(C(D))、つまり decisionId の sha256: 以降の値を16進から復号した32 byte。tc-sign の .tst の対象ハッシュと同じ考え方。束 JSON や署名を除いた決定に対するタイムスタンプではない。対象を明示するので再整形・他の証拠追加で壊れない。例（構造のみ、tokenBase64 はプレースホルダー）:

```json
{
  "decisionId": "sha256:5fd030eacb8233422e6ee209cd61dce1f4b1a360f6901f43e69f8bef370355b7",
  "tokenBase64": "<TimeStampToken の標準 Base64>"
}
```

**失効文書**: §6.3 に従い、tc-sign DESIGN.md §7.2 と同じ形式、署名・全フィールドを保持する。構造例（DID・署名はプレースホルダー）:

```json
{
  "type": "tc-sign:revocation",
  "v": 1,
  "fromId": "<root DID>",
  "issuedAt": "2026-12-02T00:00:00.000Z",
  "revoked": [
    {
      "leaf": "<leaf DID>",
      "revokedAt": "2026-12-01T12:00:00.000Z",
      "reason": "端末変更"
    }
  ],
  "signature": "<root の署名>"
}
```

**ProofAttachment**（将来の証拠を収録する汎用容器）:

| フィールド | 必/任 | 型・制約 |
| --- | --- | --- |
| type | 必 | string、§3.5 の purpose と同じ名前空間構文（例 mistsign:identity-proof） |
| v | 必 | 正の安全整数、証拠形式の版 |
| target | 必 | `{"kind":"proposal","id":agreementId}` 又は `{"kind":"decision","id":decisionId}`。存在する対象だけ。 |
| mediaType | 必 | MediaType |
| sha256 | 必 | Digest、dataBase64 復号後バイト列のハッシュ |
| dataBase64 | 必 | Base64、不透明な証拠バイト列 |

ハッシュが一致しても発行者の署名や本人性は検証されたことにならない。v1 コアは proof を安全条件の充足に使用しない。将来の critical 拡張が内容・対象拘束・信頼を検証する。証拠の型/版が未知なら未検証として保持する。既存用途を暗黙に拡大しない。署名後に得る証拠をここに置けば提案 ID や意思表示署名を変更せず添付できる。

### 5.2 保存・合成

同一束にある contents の subjectId 重複は構造エラー（invalid-format）。別々の束にある同一内容は1件にまとめる。件数上限は入力束ごとに重複排除前、合成結果では和集合に適用する。contents の件数上限は subjects と同じ256。参照先のない proof、timestamp、content は attachment-target-mismatch、proof 自体の digest 不一致は content-mismatch。revocations の未知フィールドは既存形式どおり署名対象のまま保持する。

束に独自の署名を必須にしない（収集者の署名がなくても個々の意思表示を検証可能）。未署名のコンテナに順序や集約者の権威を付与しない。改ざんされた署名・対象は検出できるが、有効な意思表示や失効文書・時刻証明の除去は、それが元々存在したと別経路で知っていなければ検出できない。

同じ合意 ID について、再計算結果と C(proposal) が一致する場合のみ、収集時の決定集合を和集合にする。

- decisions は decisionId、timestamps は (decisionId, SHA-256(token DER))、revocations と states は SHA-256(C(document))、proofs は SHA-256(C(attachment)) で重複排除。contents は subjectId により照合し、矛盾はエラー。ハッシュが同一でバイト列が異なる場合は衝突として拒否する。
- merge 前に型・署名・参照・資源上限を検証する。未確認の署名や不正な添付を既存の有効束に取り込まない。一時的に不足する参照（提案未到達等）は別キューに保留。失効情報があるからといって過去の正しく署名された決定を削除せず、対象の時刻で再評価する。
- 書き出しは stablejson のキー順、2スペース、末尾 LF を推奨。決定や添付の配列は上記識別キーのバイト順、contents は subjectId 順を推奨（提案・意思表示内部の配列には適用禁止）。束の検証・票数は収録順に依存しない。

## 6. 検証・判定

### 6.1 オフライン検証の入力と出力

入力は束の生 JSON バイト列、任意のローカル対象バイト列（subjectId → 流し込み可能なバイト列）、検証者自身が選ぶ trust policy、評価時刻 now。now は防御の基準となる信頼可能な時計を使い、テスト・監査再現時は固定する（過去時刻を渡しても当時の証拠集合が再現されるわけではない）。

trust policy は **提案外** のローカル設定で、束が宣言・緩和できない。例:

| オプション（案） | 意味 |
| --- | --- |
| expectedAgreementId | 信頼できる別経路から得た合意 ID と照合。 |
| previousProposals | 手元にある旧提案を ID → 提案として渡す。各 ID を再計算し、supersedes の鎖を確認する。途中の旧提案が欠けた場合は supersedes-unchecked。旧版の票は引き継がない。 |
| expectedParties | 期待する DID/role の集合。指定時は提案と完全一致を要求。purpose のローカル許可リストも別途設定可能。 |
| signers | 既存の allowed signers 一覧をローカルから指定して本人照合を要求（§6.4）。 |
| requireTimestamp | 全意思表示の確認済み時刻証明を要求。提案の timePolicy を強化できるが緩和不可。 |
| tsaRoots | 信頼できる別経路で入手した PEM の TSA ルート証明書集合。束からの供給を盲信しない。 |
| revocations | 検証者が知っている失効文書の生 JSON バイト列。束内のものと和集合。 |
| states | 検証者が持つ状態記録。束内のものと合わせて使う。 |
| verifier | 検証者自身の DID。Grant の `to` と照合する。 |
| requireContent | true のとき全対象の実バイト確認必須。false/省略では内容が欠けても署名・票の検証は可能。 |
| directOnly | true のとき Grant による意思表示は算入しない。root の鍵の直接署名だけを認める。 |

検証は HTTP、mistlib、TSA、OCSP、DID の外部解決、可変の外部条件 URL などに一切アクセスしない。外部バイト入力を取得するのは検証呼出し前のホストの責務。

### 6.2 時刻と期限

tc-sign DESIGN.md §7.0、§7.1、既存 time.ts の考え方と整合する。意思表示ごとに判定時刻 t を一つ算出する。未来署名の検査、委任期間、一覧の期間、失効前存在の比較は同じ t を使う。

| ケース | t / 扱い |
| --- | --- |
| 時刻証明なし | t=signedAt。source=self-declared、status=none。 |
| 添付あり、ローカルで信頼する TSA ルート未指定 | トークン内容を未検証のまま扱い、t=signedAt。source=self-declared、status=unverified。 |
| 信頼するルートを指定し、時刻証明を確認できた | t=TSTInfo.genTime (T)。source=timestamp、status=verified。署名は遅くとも T に存在したことの証明。 |
| ルート指定あり・添付ありだが全て検証不成功 | t を自己申告に戻さず、その意思表示を算入不可（timestamp-invalid）。source=none、status=invalid、t は省略。 |
| 実装が RFC 3161 検証をサポートしないのにルートとトークンを渡された、又は確認済み証明が必須 | 検証能力不足として error（timestamp-unsupported）。成功や自己申告への暗黙の格下げをしない。 |

`timePolicy="timestamp-required"` 又は requireTimestamp が true なら全ての accept/reject/withdraw の算入に確認済み証明が必要。検証実装が対応していても欠落・未確認ならその票は算入しない（timestamp-required）。不足を新たな証拠で補える場合は未成立となり得る。

RFC 3161 の検証は tc-sign §7.1 の受理方式に従う（SHA-256 messageImprint の一致、CMS 署名と署名属性、ESS signingCertificate/V2、critical な専用 timeStamping EKU、指定ルートまでの X.509 チェーン、genTime 時点の証明書有効期間、許可された署名/ダイジェスト方式、時刻検査等）。システム CA による暗黙の信頼はしない。CRL/OCSP にオンラインアクセスしない。TSA の信頼性や失効確認方針は検証者が管理。

複数のトークンを付けられるため、ルートありの場合は適用可能な全トークンを検証し、確認済みのうち最も早い genTime を採用する（同時刻なら DER の SHA-256 バイト順の最小。早期の存在証明を後付けの証明で上書きしない）。不合格トークンが混在した場合は個別に診断する。ただし確認済みのものまで消さない。全て不合格なら自己申告に戻さない。添付の構造違反、存在しない対象への参照等は束自体のエラーとする。

時刻に関する厳密な規則:

- signedAt > now + 5 分なら不適格（future-signed-at）。T > now + 5 分の証明は未確認ではなく不合格。
- T が確認済みで signedAt > T + 5 分なら不適格（timestamp-time-conflict）。signedAt が T より古いこと自体は認め、T−signedAt ≥ 1 時間で注意（timestamp-late）。古い意思表示に後で取得した証明では判定時刻が遅くなる。
- Grant は §4.2 の nbf−2分 ≤ t < exp（24 時間上限）。署名者一覧の有効期間は t に対し包含、失効前は厳密に t < revokedAt。証明の accuracy は tc-sign 同様表示のみ、計算に使わない。時刻比較は精度を落とさない。
- expiresAt=E がある場合、意思表示は **signedAt ≤ E かつ t ≤ E** の場合だけ算入（境界包含）。自己申告の時計や通信遅延があっても締切自体には5分の猶予を付けない。5分は時計矛盾・委任判定等にのみ適用。高信頼目的は timestamp-required とし、TSA の取得完了も締切に間に合うようにする。
- createdAt は提案に束縛された自己申告。開放時刻の下限を意味しない。実際の提案提示時刻・受領時刻・承諾時刻を証明せず、署名が作られた瞬間を確定しない。開始期間等の業務上の条件を terms に明記するか、将来の必須拡張で扱う。
- now > E でも期限内の十分な合意証拠があれば formed とできる（保管後の検証）。期限を過ぎて届いた証拠でも t と signedAt が期限内なら算入する。成立できる実データ集合の締切と、ネットワークでの受領締切を混同しない。証明なしでは期限後に過去の signedAt を捏造できることを明示する。

判定では署名者の申告時刻による「最後の決定勝ち」を採らない。T も存在時刻の上界であって、複数人の署名の発生順や相互に知った時点を保証しない。

`verifyAgreement` と `verifyDecision` は既定で `@tik-choco/mistsign/timestamp` の `verifyTimestamp` を使う。TSA roots は呼び出し側が渡す（不正なルート証明書は invalid-policy）。ローカルオプション `timestampVerifier` で検証器を差し替えられる。明示的に `null` を指定した場合は検証能力なしとして扱い、確認が必要なときは timestamp-unsupported を返す。

### 6.3 失効と trust の評価

tc-sign DESIGN.md §7.2 と同じ失効の単位 (root DID, leaf DID)。束にある全失効文書とローカル文書について形式・署名を確認し、最も早い revokedAt を用いる。発行者は root の鍵自身。既存の最大件数、leaf 重複不可・root≠leaf、revokedAt≤issuedAt+5分、理由最大1000 Unicode スカラー等を適用する。ローカル側は現行の tc-sign 形式検査を使い、束内に収録するときは §2 の新形式入力制約も満たす文書に限る。

- decision.grant（旧形式では delegation）が主張する root と、decision.fromId が失効文書の issuer/revoked の組に一致すると適用（無効な Grant や委任でも確認）。
- 状態記録に載った端末と Grant の失効、root の引き継ぎも同じ時刻の規則で判定する（invalid-grant、reason は revoked）。root の直接署名でも、root の記録に番号の衝突があるか、引き継ぎがあって時刻証明でそれより前と示せなければ、signer-stopped として除外する。
- 束の状態記録が不正か、発行時刻が now + 5 分より後なら、invalid-state で束全体を拒否する。当事者以外の root の記録は attachment-target-mismatch で拒否する。引き継ぎ先の記録などは、検証者が states で渡す。
- 確認済み time.source=timestamp かつ t < revokedAt なら算入可能。他の条件も満たす必要がある。同時刻・以後・自己申告の signedAt しかない場合は適用された意思表示を算入しない（revoked-at-or-after / revoked-without-timestamp）。
- 直接署名、他 root の Grant には適用不可。fromId が別の root の失効対象なら注意を表示（revocation-reported-by-other-root）。
- 一度検証した失効はローカルアプリが保存し、再同期で消去しない。古い文書が来ても最も早い時刻を保持。失効文書の完全性・最新性はオフラインで分からない。issuedAt/revokedAt は root の自己申告（root が事後に時刻証明のない署名を無効化し得る）。
- root の鍵自体の失効・ローテーションは v1 の tc-sign:revocation では扱えない。ローカル信頼設定の変更と新提案を必要とする。主体 DID の移行は別仕様。
- 不正な失効文書を黙って無視したり、それに基づき他人の票を否認したりしない。束内なら invalid、ローカル入力なら error とする。

失効で除外するのは特定の委任された意思表示であり、提案そのものではない。別の有効な端末／root の意思表示が残っていれば、その party の票を規則通りに評価する。否定側の意思表示も同等に検証する（失効で否定側の証拠が除外された場合は再計算結果が変わることに注意）。

### 6.4 署名者の一覧・本人性

提案内の party は「誰の鍵が同意すべきか」を指定するもので、「この鍵が実在の誰か」の独立した根拠ではない。expectedAgreementId や expectedParties のような信頼済み期待値をローカルで設定可能とするが、DID 照合をもって公的本人確認済みとは表示しない。displayName は署名で固定された申告名であり、ローカルの allowed signers の名前とは別物。

tc-sign DESIGN.md §7.3、§7.5 と mistsign/src/trust/signers.ts を再利用する。一覧の例:

```text
"Alice" root,types="mistsign:agreement-decision" did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH
"Bob" types="mistsign:agreement-decision" did:key:z6MkomQfNpdiDe4CJNDKZ5aHqbexP4rqtb2TzohYkxkAzsXT
```

- 既存一覧で types が省略された行は従来通り tc-sign:signature のみを認める。合意には mistsign:agreement-decision という新 type を明示する。purpose ごとのさらに細かな制限はホストの別の trust policy で行う（既存一覧の書式に未対応のオプションを追加しない）。
- direct の場合は party 自身の DID に合う行（root の有無は問わない）。委任の場合は主体の DID (=party=root) の `root` 行が必要。tc-sign の一般的な leaf 照合だけでは当事者 root の本人性確認に不足するため、合意の party 用に範囲を絞る。
- valid-after ≤ t ≤ valid-before（指定時）、最初に適合した行を使用。自己申告 t で期間照合したことは注意として返す。
- ローカルの signers が指定されているのに適合しない意思表示は算入不可。指定なしなら暗号学的に有効であっても identity.checked=false とし、当事者の DID と申告名を区別して表示する。ローカル本人照合を要求するアプリは適合する一覧や、将来の本人証明拡張を指定する。
- 署名者一覧は束に載せず外部信頼入力にする（署名者自身が作った一覧を信用する循環を避ける）。

### 6.5 検証の擬似コード

署名・内容・投票適格性・成立判定の各層を混同しない。以下では invalid は「提示された証拠束の完全性／要求された proposal 照合に失敗」、error は「検証を実行・完了できない」。正しく署名された意思表示であっても、期限・時刻証明・委任・失効・ローカル信頼条件に合わなければ非算入とし、他の適格な証拠は評価できる。

```text
verifyAgreement(bundleBytes, localContents, trust, now):
    validateLocalInputs(trust, now)           // 不正な方針・失効文書は error
    B = strictParse(bundleBytes, profileV1)   // size/depth 超過は error
    validateSchemaTypeVersionAndLimits(B)     // 未対応版/critical は error
    P = validateProposal(B.proposal)
    id = "sha256:" + hex(SHA256(C(P)))
    assert B.agreementId == id                 // 不一致は invalid
    assert expected ID / expected parties / local purpose policy match
    validateRequiredProposalExtensions(P, trust)
    checkTimestampCapability(B, P.timePolicy, trust) // §6.2、未実装なら error

    content = inspectContents(P, B.contents, localContents)
    if content.anyMismatch: return invalid("content-mismatch")
    if trust.requireContent and content.anyMissing:
        return error("missing-content")
    // 本文参照のデータも対象がなければ missing。取得をしない

    R = validateSignedRevocations(B.revocations) UNION trust.revocations
    verifyStructureAndLinksOfAllDecisionsAndAttachments(B, id)
    // malformed / 異なる id / 未登録 party / 参照なし は invalid
    Ds = deduplicateByDecisionId(B.decisions)
    candidates = map(P.parties.did -> empty set)
    decisionResults = []

    for D in sortByDecisionId(Ds):
        if not Ed25519.Verify(D.fromId, C(D without signature), D.signature):
            return invalid("signature-mismatch", decisionId(D))
        // claimed root との一致は shape/party の束縛にも使う。
        assert D.party in P.parties
        assert (D.grant and D.delegation absent and D.party == D.fromId)
               or (D.grant present and D.party == D.grant.iss
                   and D.grant.aud == D.fromId)
               or (D.delegation present and D.party == D.delegation.root
                   and D.delegation.leaf == D.fromId)
        // 署名された不一致は invalid。署名が正しくても偽主体。

        T = evaluateTimestamp(D, B.timestamps, trust.tsaRoots, now)
        // T.hasRootsButAllInvalid では判定時刻を設定せず、票を除外。
        t = T.hasRootsButAllInvalid ? null : (T.verified ? T.genTime : D.signedAt)
        reasons = []
        if D.signedAt > now + 5min: reasons += "future-signed-at"
        if T.hasRootsButAllInvalid: reasons += "timestamp-invalid"
        if T.verified and D.signedAt > t + 5min:
            reasons += "timestamp-time-conflict"
        if (P.timePolicy == "timestamp-required" or trust.requireTimestamp)
            and not T.verified: reasons += "timestamp-required"

        S = B.states UNION trust.states
        if D.grant present:
            if t is not null and not verifyAgreementGrant(D.grant, D.stateDigest, id, t, D.fromId, S):
                reasons += "invalid-grant"
        else if D.delegation present: reasons += "legacy-delegation"
        else if t is not null and rootStopped(S, D.party, T): reasons += "signer-stopped"
        if trust.directOnly and (D.grant or D.delegation present): reasons += "delegation-not-allowed"

        reasons += revocationCheck(R, D, T)    // 失効前は verified T < revokedAt
        if P.expiresAt exists and (D.signedAt > P.expiresAt
                or (t is not null and t > P.expiresAt)):
            reasons += "decision-after-deadline"
        identity = unchecked
        if t is not null:
            identity = matchLocalSignersForParty(trust, D, t)
            if trust.signers provided and not identity.checked:
                reasons += identity.reasons
            reasons += evaluateRequiredDecisionExtensions(P, D, B.proofs, trust, t)
        // 未対応なら error、既知の必須条件を満たさない票は非算入
        decisionResults.push(resultFor(D, T, t, identity, reasons))
        if reasons empty: candidates[D.party].add(D.decision)

    A = { p | "accept" in candidates[p]
              and neither "reject" nor "withdraw" in candidates[p] }
    Bneg = { p | "reject" or "withdraw" in candidates[p] }
    U = allPartyDids - A - Bneg
    requiredSatisfied = satisfies(P.formation, A)
    stillPossible = satisfies(P.formation, A UNION U)
    // all: |A|==N
    // threshold: |A|>=minAccept
    // roles: for each r, |{p in A : role(p)==r}|>=required[r]

    if requiredSatisfied:
        status = "formed"
    else if not stillPossible:
        status = "rejected"
    else if P.expiresAt exists and now > P.expiresAt:
        status = "expired"
    else:
        status = "pending"
    return report(id, status, A, Bneg, U, decisionResults, content, now)
```

検証手順は、前提違反時に当該処理を中断して machine-readable 診断を返す。例: parse/schema の失敗は invalid、未知の type/v や critical 拡張は error。既知だがその位置に許可されない文書 type は invalid-format。ローカルの期待値が一致しなければ invalid。RFC 3161 等の必要機能が未実装の場合は error で終了する（票を勝手に有効化しない）。実装では独立な検査を先に実行できるが、最終的な算入条件は変えてはならない。判定に影響しない未知の非 critical 拡張や未確認 proof は notices に残す。

純粋関数としての検証において、同一の提案、決定・証拠集合、ローカル trust、now なら同じ成立ステータス・当事者分類になる。rejected/expired も観測済み証拠に対する判定で、更新前の時計や後から付く適格証拠・失効情報・ローカル設定変更により結果は変わり得る。

### 6.6 機械可読結果とエラーコード

実装間での判定の境界を次のように定める。

- grant がオブジェクトでない、iss か aud が DID でない、stateDigest の有無が合わない、grant と delegation が両方ある場合は invalid。8,192 byte を超えれば resource-limit。party と iss、fromId と aud の対応違いは party-mismatch。Grant のほかの検査の失敗は、その票だけを invalid-grant で除外する。旧形式の委任は形（6フィールド、DID、Timestamp、Signature の字句）が不正なら invalid、正しければその票を除外する。失効は同じ票にも適用する。
- 時刻証明の確認能力はローカルのオフライン検証関数で供給する。入力は署名込みの digest 32 byte、token DER、独立した TSA roots、評価時刻。検証済み genTime は UTC の秒または小数1〜9桁で受け取りナノ秒で比較する。トークンの不合格と検証器自体の障害を区別する。timestamp-required の提案は意思表示が0件でも検証能力を要求する。merge の前提検査は署名・構造・添付参照までで、票の適格性は合成後にローカル方針で再計算する。
- サイズ上限は原文に適用する。JS 値・束内部の単体については C(x) の長さで検査する。深さはコンテナだけを数え、束の一番外側を含める。上限付き自由文・配列が上限を超えれば resource-limit。制御文字は Unicode の Cc、パス区切りは / とバックスラッシュ。JS 値は自身の列挙可能な文字列キーとデータプロパティだけを持つプレーンオブジェクトまたは密な配列からスナップショットを作る。
- 評価結果の parties と contents は提案順、decisions は decisionId 順。decisionIds はその当事者の適格な全証拠を含む。exclusions、notices、否定の種別は重複を除いたコード順。missingRequirements は all/threshold では不足人数、roles では各要求 role と不足人数（充足なら0）。検査を中断した場合は status と errors を返し、内容照合済みのときは contents と contentStatus も返す。
- ローカル検証者に旧提案がない場合、supersedes は形式と自己参照だけを検査して supersedes-unchecked を返す。期待当事者の照合対象は DID と role の完全な集合であり、表示名は使わない。

| status | 定義 |
| --- | --- |
| formed | 適格な accept が成立条件を満たした。期限を過ぎた後に検証しても可。 |
| pending | 条件未達だが、否定のない未回答当事者の同意があれば条件を満たし得て締切前／期限なし。 |
| rejected | 適格な reject / withdraw を持つ当事者を除いた全員が accept したとしても条件を満たせない。 |
| expired | 条件未達、拒否による不可能が確定したわけではないが、now > expiresAt。 |
| invalid | 束の形式・署名・ID・内容・期待値などの不一致。構造的な侵害を有効票だけに選別して隠さない。 |
| error | 上限超過、ローカル入力異常、未知の形式/版/critical 拡張、検証機能非対応など。判定を完了していない。 |

例: N=3、M=2 なら A=2/B=1 は formed、A=1/B=2 は rejected、A=1/B=1/U=1 は pending（期限後は expired）。全員要件で1人でも適格な拒否を持てば rejected。期限後に A が必要数あるなら formed を優先し、ない場合は rejected を expired より優先する（期限の状態は別フィールドでも返す）。

結果の提案（構造の例、配列を省略せず空なら空配列とする）:

```json
{
  "agreementId": "sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6",
  "status": "formed",
  "evaluatedAt": "2026-12-03T00:00:00.000Z",
  "deadlinePassed": false,
  "contentStatus": "verified",
  "counts": { "total": 2, "accepted": 2, "negative": 0, "unanswered": 0 },
  "roleCounts": {
    "author": {"total":1,"accepted":1,"negative":0,"unanswered":0},
    "reviewer": {"total":1,"accepted":1,"negative":0,"unanswered":0}
  },
  "timeAssurance": "self-declared",
  "identityAssurance": "unchecked",
  "errors": [],
  "notices": ["self-declared-time", "identity-unchecked"]
}
```

実際の result にはさらに `parties[]`（did、role、vote: accepted/negative/unanswered、採用された decisionId 群、reject/withdraw の区別、conflict）、`decisions[]`（decisionId、party、fromId、signatureValid、eligible、grant/identity/time/失効の情報、exclusions[]）、`contents[]`（subjectId、status: verified/missing/mismatch）、`missingRequirements`（all/threshold の不足人数、又は role ごとの不足人数）を付ける。timeAssurance は算入可能な意思表示が0件なら none、全て時刻証明済みなら timestamp、全て自己申告なら self-declared、混在なら mixed。identityAssurance も同様に none/checked/unchecked/mixed とする（公的本人性ではない）。要件の充足だけを表す formed と独立に確認できるようにする。deadlinePassed は now > E のみ（E なしなら false）。

contentStatus は全 Subject を実際に照合済み（又は subjects が空）なら verified、不足があれば missing、不一致なら mismatch。formed + missing はハッシュに対する合意証拠の成立であり、資料の実体を確認していない。アプリが契約の実行等を許すときは条件の可読性、時間・本人性・目的等のローカル要件もチェックする。単一の valid:bool で全てをまとめない。

**エラーコード案**: 既存 mistsign/src/errors.ts のコードは意味が同じものを再利用し、追加コードは agreement サブパスに定義する。表示用の日本語は機械可読値と別にする。下の「票除外」は result.decisions[].exclusions に記録し、署名が暗号学的に無効とは区別する。

| コード | 層・意味 |
| --- | --- |
| invalid-json / invalid-utf8 / invalid-surrogate / invalid-number / duplicate-key | invalid: 入力の構文と字句検査（BOM は invalid-json） |
| document-too-large / resource-limit | error: サイズ・件数・入れ子上限 |
| unsupported-type / unsupported-version / unsupported-critical-extension | error: 意味を安全に理解できない |
| invalid-format / invalid-did / invalid-time | invalid: 必須、型、日時、識別子の不正 |
| duplicate-party / invalid-formation / duplicate-subject / invalid-reference | invalid: 提案内の構造制約 |
| agreement-id-mismatch / decision-agreement-mismatch | invalid: 提案のハッシュ不一致／他の提案への署名 |
| party-unlisted / party-mismatch | invalid: 意思表示の当事者・委任の宣言が一致しない |
| missing-signature / signature-mismatch | invalid: 意思表示署名の欠落、不正 |
| missing-state | invalid: 署名時に、grant に必要な当事者の状態記録が渡されていない |
| invalid-revocation / invalid-state | invalid 又は error: 束内／ローカルの失効文書・状態記録の不正 |
| attachment-target-mismatch / content-mismatch / digest-collision | invalid: 添付参照／対象バイト／ID 衝突 |
| missing-content / content-read-error | error: 必須（ローカル方針）の対象データ不足／読込失敗 |
| expect-mismatch / purpose-not-allowed | invalid: 外部で期待した対象・party・用途と異なる |
| invalid-signers / invalid-policy / crypto-error | error: ローカル信頼入力不正／暗号機能利用不可 |
| timestamp-unsupported | error: 必要な確認能力が未実装 |
| timestamp-invalid / timestamp-required / timestamp-time-conflict / future-signed-at | 票除外: 時刻証明・時刻矛盾 |
| invalid-grant / legacy-delegation / delegation-not-allowed | 票除外: root に帰属できない／旧形式の委任／directOnly で禁止 |
| signer-stopped | 票除外: 直接署名した root の状態記録に、番号の衝突／鍵の引き継ぎがある |
| revoked-without-timestamp / revoked-at-or-after | 票除外: 適用された失効と時刻 |
| decision-after-deadline | 票除外: 締切より後の意思表示 |
| signer-root-required / signer-type-mismatch / signer-outside-period / signer-unlisted | 票除外: ローカル署名者一覧に不適合 |
| extension-requirement-failed | 票除外（提案全体に対する条件なら invalid）: 対応済み必須拡張の条件違反 |
| conflicting-decisions / self-declared-time / identity-unchecked / timestamp-late / timestamp-token-rejected / revocation-reported-by-other-root / supersedes-unchecked / unknown-noncritical-extension / unverified-proof | notice: 注意。単独では invalid にしない。 |

構造検査失敗は場所（JSON Pointer 等）を、意思表示の診断には decisionId と party を併記することを推奨。複数の異常を検出する場合は安定順（コード、対象ID等）で返す。失敗時の得られなかった項目は省略できるが、未検証を成功で埋めない。tc-sign CLI の今後の対応で終了コードを割り当てるなら、0=formed、2=pending/rejected/expired/invalid、1=error を候補とする（既存 tc-sign:signature のコードは変更しない）。


## 7. セキュリティ・プライバシーの考察

| 脅威・限界 | 対策と残る問題 |
| --- | --- |
| 再送 (replay)・二重計数 | 署名は合意 ID に束縛、decisionId で完全同一の再送を排除、party ごとに計数。独立した同じ内容の取引は新しい nonce で区別。アプリで合意 ID を業務処理の冪等キーとして保存し、formed の再検出をそのまま二重支払にしない。 |
| 別用途・別取引・別バージョンへの転用 | type/v/decision/agreementId/party の全てを署名。合意IDに purpose と条件を含む。検証器は type/v を厳密にルーティングし、ホストは期待 ID・用途・DID を別経路で確認。署名依頼・配送署名・古い .tcsig を票に算入しない。 |
| 対象・当事者・役割・成立条件・表示名のすり替え | 提案の全内容のハッシュに同意する。既存の決定を維持したまま改変できない。攻撃者が全く別の提案と自分の当事者で「成立」させることはできるので、検証者はアプリが期待する相手・目的・文脈を照合する。 |
| JSON の解釈不一致 | raw の重複キー拒否、安全整数、UTF-8順、版固定。JS オブジェクトは own property を扱い、__proto__ などをプロトタイプへ代入しない。未知の必須条件・版は安全側に拒否。文字の見た目（同形字・双方向文字等）と文字列一致は別であり UI で警告する。 |
| 条件表示のすり替え・署名時の競合 | 条件本文の参照先はハッシュで固定。署名画面が確認した提案と同一の snapshot を署名し、ホストの編集・外部 signer の返却時に変わらないようにする。Markdown/HTML/ファイルは信頼できない入力として安全に描画し、自動スクリプト実行をしない。 |
| 期限・時刻の偽装 | 未来時刻の5分検査、期限には猶予なし。自己申告は過去日時を偽れる。高信頼用途で確認済み RFC 3161 を必須化し、TSA ルートは独立供給。T は存在上界であり発生・受領時刻ではない。 |
| 委任の悪用 | 既存委任の署名・有効期間・expected leaf・root 帰属、失効適用、当事者の一意計数。秘密鍵の漏えい、過去日時偽装、委任の権限過大は残る。root の直接署名、短い委任期限、時刻証明、外部信頼、将来の範囲限定委任で強化する。 |
| 取り下げと成立の競合 | 受信順・自己申告時刻による LWW を避け、同じ証拠集合では拒否側優先。互いに違う束は違う結果になり得る。署名・失効を削除せず保持し、消費アクションは適切な最終化プロトコル／人の確認に従う。 |
| 不利な証拠の省略・巻き戻し | 束は未署名で、署名・失効・時刻証明の欠落を一般には検出不能。アプリは既知の証拠を和集合で同期し、必須時刻証明等の削除による方針降格を拒否する。非必須証明が抜かれて判定時刻が変わることにも注意。完全性が必要なら外部の監査・確定手続を使う。 |
| 資源枯渇・悪意ある添付 | 生バイト・深さ・件数上限、Base64 復号前後の上限、対象ファイルの逐次ハッシュ。暗号検証前の参照・構造検査。受信側で個別に検査した不正メッセージを隔離し、既存束を破壊しない。署名の検証、解析、レンダリングを分離する。 |
| 第三者又は別 root の失効詐称 | 失効発行者の署名と root/leaf の組に適用を限定。無関係の失効では無効にしない。オフラインの最新性と root 自体の事故はローカル trust に依存。 |

### 7.1 プライバシー

v1 の平文 bundle は **全当事者に提案全体が開示される設計**。署名の正しさを独立確認するには少なくとも提案の正規化バイト列と決定が必要で、任意に DID や条件を塗りつぶした版では元のハッシュと一致しない。署名は暗号化ではない。

- 配送・保管は当事者限定のチャネル、必要に応じて受信者ごとにアプリ層の認証付き暗号化・鍵管理を利用する。保管庫への暗号化保存を mistvault で担うなど、保管・アクセス制御の方針はホストが選ぶ。ハッシュや room ID のみを秘密扱いしない。
- 氏名、住所、口座情報、旅券、個人番号、認証情報などを標準の提案フィールドに要求しない。必要最小限の DID／役割／条件のみ含め、displayName を省略する。業務文書のハッシュだけを提案に載せ、実物は別の暗号化経路で送ることもできる。ただしハッシュから低エントロピー内容を推測され得る。提案 nonce は取引間の ID 相関を減らすが、Subject の平文ハッシュや DID の相関を隠さない。
- 取引ごとに独立 DID を使う等で相関を減らせるが、root を公開する Grant と、端末の一覧を含む状態記録はリンク可能であり、既存の本人照合や長期識別子とのトレードオフがある。
- TSA へ送るのは署名済み決定の digest（と RFC 3161 の要求用情報）だけ。本文・DID 一覧を送らない。TSA 利用時刻やアクセス元のメタデータの露出はあり得る。
- 署名の検証はオフラインのため検証相手や資料が通信先へ漏れない。将来の選択的開示・ZK 本人証明は別仕様とし、現 v1 の JSON の一部分をハッシュし直すだけで実現したとはみなさない。開示せずに条件そのものの充足を証明する仕組み、暗号化された束の標準相互運用形式は未規定。

## 8. 将来フェーズの拡張点

本節は設計予約・非規範案。現フェーズで配送・capability・本人確認を実装することは要求しない。コアの v1 を後から無断で強化・緩和せず、未知の必須要件は criticalExtensions で旧実装を安全に停止させる。v1 コアのみで新要件が満たされたと認めない。

### 8.1 フェーズ4 — mistlib 上での配送・収集

`@tik-choco/mistsign/transport` にノードを注入し、`agreement` に直接 mistlib の API を依存させない。mistai の注入型 Consumer/Provider、mistvault のルームストレージ注入と同じ考え方。物理配送のピア ID、ルーム、再送カウンタは署名した当事者の同一性そのものではない。

メッセージ案（すべて type を `mistsign:*` とする。wire 形式はフェーズ4で別仕様化）:

| type（候補） | 主な payload | 用途 |
| --- | --- | --- |
| mistsign:agreement-request | requestId（配送冪等キー）、agreementId、proposal 又は束の参照、対象 party | 署名依頼。対象の確認と同意・拒否を人やエージェントに求める。 |
| mistsign:agreement-response | requestId、agreementId、署名済み decision、任意で timestamp 等 | 同意・拒否・取り下げの返送。requestId のない独立した取り下げ通知も可能にする。 |
| mistsign:agreement-sync | agreementId、既知 decisionId／補助証拠の ID 列、欠落分要求または bundle/差分 | 再接続時や別端末での束同期。 |

配送メッセージの相手確認・改ざん防止・アプリの文脈束縛は transport 層で実施する（外部エンベロープを使う場合はそのエンベロープ規定の正規化を用い、中の合意形式の正規化と区別）。合意の証拠は必ず本仕様内側の署名で検証する。既存の `requestId` や配送署名は合意 ID や意思表示署名に置き換わらない。適格性判定に P2P の認証済みセッションの存在を要求しない。

依頼は対象 party に宛て、同じ agreementId/requestId の再送を抑止（delivery ACK は accept ではない）。大容量ファイルはコンテンツアドレス指定 blob 等で運べるが、取得先の信頼ではなく proposal の SHA-256 と size で検査。受信順に依存せず知っている証拠集合を合成し、競合を表示。欠落、重複、順不同、オフライン、新規端末参加、配送再試行を前提にする。配送の安全・プライバシー・帯域制限は別途設計。将来の監査や確定サービスが生成した証拠も、オフラインに必要な材料を束に添付する。

### 8.2 フェーズ6 — mistai 連携・権限付き委任

現在の DelegationV1 と mistl の権限付き capability は別物。前者は root → leaf の鍵のリンク。後者は限られたサービス権限の委譲であり、同じ署名方法に見えても `mistl-cap-v1` をそのまま agreement 用の権限として受理しない。

確認した mistl の設計（mistl/docs/authorization.md Stage 3、mistl/src/authz/capability.rs）: `t:"mistl-cap-v1"`、id、fromId、aud、svc、act、res、nbf/exp（epoch ms）、任意の lim/to/prf、signature。既存 parser は type/v/kind の付加を拒否。prf が親 capability を保持し、子の issuer = 親の aud、サービス同一、操作の部分集合、リソース範囲の包含、期間の縮小、宛先の部分集合、上限の非緩和、深さ制限（3リンク）がある。信頼した root に辿り、受信側が aud と用途等を照合する。既存 mistl の権限は AI infer / escrow 等で、合意行為にはそのまま適用できない。

将来は例えば新規の `mistsign:capability` として別 type/v を定義し、mistsign の正規化プロファイルを明記する。mistl-cap-v1 の既存 wire 自体は変更しない。UCAN の capability と attenuation の考え方も採用する方向。

| 拡張箇所 | 候補とセキュリティ条件 |
| --- | --- |
| proposal.extensions["mistsign.authorization"] | critical として要求できる。v1 候補 data に、直接 root 署名のみ／権限付き委任可、用途、必要な act、上限などへの要求。旧コアは停止。 |
| decision.extensions["mistsign.authorization"] | 対応する capability の content hash/ID とチェーン参照を署名対象にする。署名者から差し替えできないよう、署名した decision に一致する証拠を要求する。 |
| bundle.proofs | type=mistsign:capability 等の型・版とバイト列、署名・証明チェーン、失効証拠を添付。上記署名済み参照に一致させて全リンクを検証。 |
| 評価 | issuer/root、最後の aud=fromId、対象 party/root の一致、svc/purpose、act（accept/reject/withdraw を区別）、res（agreementId / 取引識別子/用途）、nbf/exp、to（適用可能な相手・検証文脈）、lim（金額・数量・モデル等）、prf による権限の縮小を確認。時刻の根拠を本仕様と接続する。 |

将来 draft の能力証明では有効期間、署名を許した相手・目的、条件に拘束された操作、数値上限等の制約を親から子へ狭める。親権限を超える子は拒否し、チェーンの循環や欠落、失効したリンク、未知の制約、欠けた証拠も拒否する。DelegationV1 が本人の鍵をリンクするだけでは、critical capability 要件を満たさない。子がより広い権限の別旧形式を添付しても要件を回避できない。直接 root が同等の条件に従うかどうかは拡張の規範で確定する。

例えば、mistai を使うエージェント A が「指定の業務スコープの推論契約に agree できるが、上限を超える支払や他用途の accept は不可」という署名権限を親から付与される。proposal の条件に金額を整数最小通貨単位で拘束し、capability の許容範囲との比較規則を厳格に定義してから算入する。AI であるという表示名・属性だけで権限を付与しない。

署名のオフライン検証だけでは複数の取引間での累積予算・二重使用・月次利用回数を完全には確認できない（mistl の usage meter もノードローカル）。累積限度、支払実行、残高、ワンタイム使用は別の状態管理／実行サービスの能力として区別する。失効も既存 P2P の mistl-cap-revoke-v1 の受信時点依存とは区別し、署名付きの能力 ID、発行者、適用時刻を含むオフライン検証可能な失効証拠を新形式で設計する（同時刻・過去存在証明の扱いは §6.3 を参考）。埋め込む証拠を自己判断で信頼ルートにしない。

### 8.3 フェーズ7 — 本人確認・ZK-Passport 等

DID を変更せず、DID の主体に関する属性・本人性を別証拠で確認する。W3C Verifiable Credentials（VC）の issuer/holder/subject/verifier 分離と Presentation の考え方を参考にする。証拠発行者と当事者を同一視しない。

- proposal.extensions["mistsign.identity"]（critical 指定可能）に、必要な当事者／役割、要求属性（本人性・年齢区分・居住資格・組織への所属等）、受け入れる証拠プロファイル・有効期間等を記載する候補。DID だけで満たさない。
- decision.extensions に対応する proof の事前発行 credential の digest や証明方式の宣言を署名対象として入れ、後から得る提示・ZK proof は bundle.proofs に型と版、対象 decisionId 等を指定して添付できる。署名前証拠への参照はハッシュが循環しないよう設計し、署名後証拠は decision 自体にそのハッシュを後付けしない。
- 検証時は信頼できる発行者・証明検証鍵・公開入力・資格の有効期間／状態情報を独立ポリシーで指定。証拠が当該 DID（又は holder の鍵支配を通じて party）と agreementId、必要なら decisionId、用途・チャレンジ等に暗号的に束縛されていることを確認。単なる attachment の target 文字列だけで関連性を信頼しない。別取引への proof の転用、リプレイ、信頼ルートの差し替えを避ける。
- ZK-Passport 等により例えば「必要な本人属性を満たす」ことだけを開示し、原旅券画像、旅券番号、生体情報や無関係な属性を保存・送信しない設計を検討する。主体 DID と証拠の対応、検証鍵の配布・更新、必要な失効情報の鮮度、どの証明をどの法域で信頼するかはフェーズ7の課題。オフラインで必要な公開入力や履歴／状態証明を持たない場合は確認を完了できない。公的本人確認を行ったことを単なる暗号署名から推論しない。

既存 v1 の `identityAssurance`（ローカル一覧照合）を公的本人確認済みという意味に再定義しない。拡張結果として別の証明の状態を返し、未知・未確認と確立した属性を分ける。コアに特定の ZK 回路や外部本人確認サービスへの自動接続を組み込まない。

## 9. バージョン管理・実装境界

- type と v は wire のフォーマットと意味（正規化・入力プロファイル・署名対象・ハッシュ算法・決定の合成・期限・成立条件）の組を固定する。異なる v は不明な type と同様に拒否。npm の SemVer、test vector の version、extensions の v は独立。
- v1 は SHA-256、Ed25519 did:key、tc-sign-stablejson/1 に固定する。正規化の方式・入力受理範囲・署名アルゴリズムを wire の自由な alg フィールドやライブラリ更新で自動切替しない。UTF-16 の方式に移行する場合も新規 v/type を使い、既存 v1 の署名・ID は v1 の手順で検証する。別方式への移植は明示的な新署名が必要。
- 非破壊的なアプリ分類・拡張は §3.5 の名前空間を利用。互換性を壊す新しいトップレベル意味、成立ルール、必須フィールドは v 更新又は別 type。古い実装が知らない必須拡張を無視して成立とすることは認めない。文書 type 間の混在も明示的に規定されているものだけ許容。
- .tcsig は従来の署名用 canonical/parse、Verifications、CLI 自動判定、allowed signers の既定 type、共通ベクタをそのまま維持。合意の厳格パースを旧 .tcsig のコードに誤適用しない。tc-sign のフェーズ4の追署名に使う場合も、既存 .tcsig は独立した内容署名として扱う。
- 提案自体は単なる未署名 JSON なので standalone で表示できても「同意」を保証しない。移送された .msbundle の保存形式は MIME/拡張子だけで信用しない。

**サブパスの責務**

| サブパス | 責務 |
| --- | --- |
| @tik-choco/mistsign（既存） | DID、正規化、署名 primitives、旧 .tcsig |
| /trust（既存） | 委任、失効、allowed signers 等の既存信頼評価 |
| /agreement | 提案の作成・厳格検査、意思表示の署名・検証、束の合成、成立判定。公開関数は下表。 |
| /timestamp | RFC 3161 証拠のオフライン検証。証拠の取得・配送はホスト側で行う。 |
| /transport | フェーズ4で注入ノードの配送、依頼と同期。合意検証に通信依存を持ち込まない。 |
| /elements、/preact | 任意の UI（提案プレビュー、署名、証明状態、集計と競合通知）。フレームワーク非依存のコア。 |
| /testing | テスト鍵・固定時刻・共通ベクタの読み込み等。 |

**TypeScript API**（公開元 `@tik-choco/mistsign/agreement`）

| 関数 | 戻り値・意味 |
| --- | --- |
| `createProposal(fields: ProposalFields): Proposal` | fields には type/v/nonce 以外を指定。nonce は Web Crypto の getRandomValues で16 byte を生成する。 |
| `parseProposal(input: ProposalInput): Proposal` / `agreementId(input: ProposalInput): string` | 提案・参照・内包内容を検査し、独立した値または全体の ID を返す。 |
| `signDecision(p: ProposalInput, choice: Choice, signer: DidSigner, options?: DecisionOptions): Promise<Decision>` | options に signedAt（Date または epoch ms）、party、grant、state（grant に必須。現在の状態記録）、comment、extensions、criticalExtensions を指定可能。party の既定は grant の iss、直接署名なら signer.did。 |
| `parseDecision(d: DecisionInput): Decision` / `decisionId(d: DecisionInput): string` | スキーマを検査し、値または署名込みの ID を返す。署名の真偽・適格性は verifyDecision で判定する。 |
| `verifyDecision(p: ProposalInput, d: DecisionInput, options?: AgreementOptions, attachments?: Attachments): Promise<DecisionResult>` | 提案との拘束と署名を検証し、当該意思表示の eligible、exclusions と根拠を返す。 |
| `createBundle(p: ProposalInput, decisions?: readonly DecisionInput[], attachments?: Attachments): Promise<Bundle>` | 各証拠の署名・構造・参照を検査して重複を除き、正規順の束を返す。proof の内容は不透明、時刻証明の信頼検証は成立判定時に行う。 |
| `mergeBundles(inputs: readonly BundleInput[]): Promise<Bundle>` | 1個以上の束を検査して和集合を作る。 |
| `verifyAgreement(input: BundleInput, options?: AgreementOptions): Promise<AgreementResult>` | §6.6 の status を持つ結果を返す。中断理由は errors。ローカル内容は contents の subjectId をキーに Uint8Array、Blob、File または ReadableStream を渡す。 |

各 Input は該当する文書型、JSON テキスト、または UTF-8 の Uint8Array。外部の生 JSON は字句検査までパーサに任せる。文書の生成・parse・単体検査の失敗は `AgreementError.code`、束の判定は `AgreementResult` で扱う。JSON 文書を保存するときは、既存の prettyJson または canonicalJson を使える。上限に近い束は空白を含む書き出しサイズにも注意する。

## 10. 共通テストベクタ計画

### 10.1 ベクタ構造

`test/agreement/agreement.json` は `tc-sign/testdata/vectors/README.md` の言語非依存形式に従う。外側の JSON は UTF-8 BOM なし、LF、2スペース、末尾LF。version はベクタ形式の版。category=agreement、cases は id がカテゴリ内で一意、description は非規範説明、input、expected。既存 vector の seedDerivation と `input.nowMs`、`*Base64`、`*Hex` の規則も踏襲する。

生成は `node scripts/gen-agreement-vectors.mjs`、バイト単位の再生成照合は同コマンドの `--check`。生成器は Node.js 標準ライブラリと既存の公開テスト CA ベクタを使い、agreement 実装を読み込まない。verify の expected.result は照合すべきフィールドの部分集合で、指定された配列は全要素を順に比較する。全項目を記述した all-formed と、時刻証明ケースの完全な time は完全一致で比較する。RFC 3161 は既定の検証器で確認し、`input.timestampCapability="unsupported"` は明示的に検証能力のない場合を再現する。時刻証明の成功ケースにはテスト CA が署名した CMS DER を収録している。`contents[].chunkBase64` と `repeat` の組は同じチャンクを指定回数流すローカル入力の省スペース表現。`signerSeedLabel` は署名者が宣言と異なる鍵を返す負例に使う。

例（提案の ID 検証のケースを抜粋したベクタの形。proposal の実データは §3.1 の内容を JSON 文字列として格納し、下記のプレースホルダーを置換して作成する）:

```json
{
  "version": 1,
  "category": "agreement",
  "seedDerivation": "Ed25519 seed = SHA-256(UTF-8(seedLabel)); test keys only",
  "cases": [
    {
      "id": "proposal-id-basic",
      "description": "Two-party proposal from the draft",
      "input": {
        "mode": "proposal",
        "proposal": "<raw JSON text from section 3.1>"
      },
      "expected": {
        "valid": true,
        "agreementId": "sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6"
      }
    }
  ]
}
```

| mode | input の主な項目（案） | expected の主な項目 |
| --- | --- | --- |
| proposal | proposal（生 JSON 文字列）又は proposalBase64（生バイト・不正 UTF-8 用） | valid、canonical（正規化 JSON テキスト）、agreementId、又は errorCode |
| decision | proposal、seedLabel、signedAtMs、party、decision、任意 grant と state（状態記録の生 JSON）/extension 等（生成ケース）又は decisionDocument 生 JSON/decisionDocumentBase64（検証ケース）と nowMs | valid、payload、signatureDocument（整形済み文書）、decisionId、timestampDigestHex、party/leaf、又は errorCode |
| verify | bundle 又は bundleBase64、nowMs、任意 contents（subjectId/dataBase64）、revocations・states（生 JSON）、signers、rootsBase64（PEM バイト列の Base64 配列）、期待値・ローカル方針 | status、result の機械可読フィールド（票・根拠・各要件・内容状態・errorCode/noticeCode 等） |
| merge | bundles（生 JSON 文字列の配列）、nowMs、方針 | valid、mergedBundle（正規順）、再検証結果、又は errorCode |

raw JSON を格納するフィールドは外側の JSON パースで得た文字列をそのまま UTF-8 にする。内側のパース・JSON.stringify を挟まない。特に重複キー・負ゼロ・丸めの負例が消えないようにする。時刻は nowMs 等の固定入力だけを使う。fixture に秘密鍵を保存せず、既存の公開 seedLabel（例 mistsign-vector/alice,bob,carol）からテスト鍵を導出する。鍵・テスト用 TSA は実運用に使わない。

決定的生成結果（canonical、id、payload、署名済み整形文書、timestampDigest）を byte 単位で比較。verify 結果は機械可読値を比較し、日本語メッセージは言語間で比較しない。採用された時刻証明の tokenDigest は束のトークンから計算できるため、ベクタには書かない。各実装のテストが、採用されるべきトークンの位置（timestamps の添字）を持ち、その SHA-256 と結果を比べる（TypeScript 版は `src/agreement/vectors.test.ts` の `adoptedTokens`）。期限、委任、revocation の境界はミリ秒だけでなく TSA の sub-ms 精度の違いも検査する。未実装 timestamp のケースは対応済み実装の期待値と明確に分離して unsupported をテストし、未検証を verified としない。

### 10.2 ケース一覧

| 分類 | 計画する代表ケース |
| --- | --- |
| 正規化と ID | 例の実 ID、キー順/空白/CRLF の差で ID 不変、UTF-8 vs UTF-16（U+E000/U+10000）、整数風キー、U+2028/U+2029、非 NFC 文字、配列順変更・nonce変更・nullと省略・displayName変更で ID 相違。 |
| 厳格入力 | escape 表現違いの重複キー（全階層含む）、-0、1.0、1e0、±safe integer 境界、境界外、invalid UTF-8、BOM、孤立サロゲート、深さ・サイズ・件数超過。`__proto__` 等の安全な取扱い。 |
| 提案スキーマ | party 重複、役割・subject id 重複（同一 role は可、必要数キー重複は不可）、0名／上限超過、未知 role、M=0、M>N、役割別必要数の超過、terms の無効参照、期限 ≤ createdAt、supersedes の参照なし／自分参照、subject と inline bytes の不一致、未知 type/v。 |
| 署名の境界 | 例の直接署名、有効な leaf、wrong fromId、無効 root 署名、署名の付け替え、party 改ざん、未登録の当事者、別の agreementId/decision/type/v への転用、Base64URL 不正、外部 signer の鍵取り違え。 |
| 計数 | all/threshold/roles の成立・未成立・実現不可能、同じ party の複数端末、root自身とleaf、重複再送、異なる party が同じ role、必須数未指定の role は成立条件を左右しない、否定が少数でも成立。 |
| 順序・競合 | accept/reject/withdraw、withdraw が先着、撤回後の再 accept 不算入、否定側の失効で再評価、配列の全順序の置換、枝分かれした束の可換・結合・冪等な merge、異なる提案の merge 不可。 |
| 期限と時刻 | now=E/E+1ms、signedAt=E/E+1ms、t=E/E+subms、formed の履歴検証、締切内署名の後着、signedAt/T の未来境界+5min と超過、T より5分超後の signedAt、後付け時刻証明、TSA ルートなし、確認済み、壊れた証明、digest の別決定転用、複数 TSA トークン、必須なのに欠落、timestamp-unsupported。 |
| 委任と失効 | iat−5min/exp+5min の境界と外側、400日と超過、root=leaf、別 leaf、無効でも leaf に格下げして投票しない、適用 root と別 root、複数失効の最早時刻、T=revokedAt の拒否、T<revokedAt の許容、過去申告でも未確認なら失効、無効委任への失効適用。 |
| 外部信頼と内容 | signers の types 省略時は旧 .tcsig のみ、明示 type で許可、root 行必須、期間内外、一覧不一致、自己申告名の差異、expectedAgreementId/expectedParties/purpose との不一致、missing/verified/mismatch、空ファイルと大きなファイルのストリーム照合。 |
| 拡張 | criticalExtension の宣言なし／欠落／未知版、未知非criticalの保存・ハッシュへの拘束、proof の target/sha256 不一致、未検証 proof で本人性・権限を満たさない、古い検証器が新しい必須機能で fail-closed。 |
| オフラインと回帰 | ネットワーク API を遮断して同じ結果、mistlib 未導入で import/検証可能、Node/対応ブラウザで一致、tc-sign の既存全7カテゴリのベクタの期待結果が不変。 |

### 10.3 Go 実装を行うか

tc-sign の README・DESIGN.md では共通ベクタは Go 実装を基準に生成し、`just vectors` / `go run ./tools/vectorgen` で再生成、TestGeneratedVectors と TestReplayVectors で固定データと再実行を確認している。mistsign の scripts/sync-vectors.mjs はこれを test/vectors に取り込み SOURCE.json で元コミット・dirty・ハッシュを記録する。この仕組みの拡張を目指す。

| 案 | 利点 | 費用・注意 |
| --- | --- | --- |
| まず TypeScript で仕様・参照データを確定（推奨する着手順） | Web/npm の目標を優先し、既存 mistsign の primitives を活用。Go CLI の UI・運用を変更しない。 | 新カテゴリだけは一時的に Go 基準でないことを明記し、固定テスト鍵から独立計算した期待値をレビュー。Go 側の再現試験を後で行う必要がある。 |
| Go に最小限の agreement parser/検証器を追加 | 同じ stablejson と SHA-256、Ed25519、時刻証明・失効検証を利用、独立実装で差異を検出。CLI を拡張しなくても独立のテスト生成・再生が可能。 | 新形式の厳格パーサ（重複・-0・深さ等）と状態ルール、拡張を追加し二言語で保守。実装が先走ると仕様の誤りを固定する。 |
| さらに CLI の agreement サブコマンドを追加 | ファイルの交換や監査でブラウザ・通信なしのネイティブ検証を提供。tc-sign の従来ユースケースと自然に接続。 | コマンド体系、ファイルの自動判定、診断、TSA、鍵・ポリシー管理、サポート費用が増える。未対応を従来の sign コマンドへ誤判定させない設計が必要。 |

**推奨**: v1 草案 → TypeScript の小さな参照実装と agreement.json 候補 → Go の独立 replay / 生成器（必要なら内部パッケージ）でハッシュ・署名・判定の相互運用を確認 → 必要性が明確なら CLI 対応。正式ベクタを tc-sign の共通ベクタディレクトリに置く段階で生成元を明確にし、mistsign 側の同期・由来記録を使用する。既存 7 ファイルの意味・値を変更しない。Go 側が不要と判断された場合もベクタの形式互換と複数環境の独立検証を維持し、無断で Go 参照と称さない。

## 11. 参考にした設計

本草案では外部情報を取得せず、下記規格・仕組みの一般的な考え方のみを参考にした。完全な規格準拠の宣言ではない。

| 方式 | 取り入れた考え方／異なる点 |
| --- | --- |
| OpenSSH ssh-keygen -Y sign/verify、Git の署名 | 署名と信頼済み署名者一覧（allowed signers）の分離、用途の名前空間、固定バイト列・ハッシュへの拘束。Git コミットの内容アドレス・親参照に類似した改訂のリンク。Git 署名や SSH 署名形式とは互換ではない。 |
| JWS / COSE | 署名対象と未署名メタデータを明確に分け、アルゴリズム・文脈を固定する発想。JWS/COSE のバイナリ・JSON serialization は用いず Mist の Ed25519 wire に統一する。 |
| CMS / PAdES、RFC 3161 | 複数署名・分離された署名証拠・時刻証明を後付け保持する発想。TSA は署名済み決定のハッシュの存在を証明（tc-sign と同じ CMS TimeStampToken を採用）。CMS SignerInfos や PDF の増分署名形式を合意の container として採用するわけではない。 |
| W3C Verifiable Credentials / DID | 署名キーの識別と、発行者が証明する属性・本人性、検証者が選ぶ信頼を分ける考え方。将来の独立 proof と holder の紐付け。VC データモデルの直接実装ではない。 |
| UCAN | capability の発行者・受領者・対象・操作・ポリシー、権限連鎖での縮小、適用文脈と束縛。将来の権限付き委任の設計参考。 |
| Mist エコシステム | type 付き署名 wire、did:key、DelegationV1、tc-sign の §7、mistl の権限、mistlib 注入型ミドルウェア。既存形式を変更しない。 |

ローカル参照資料（読み取り時点。仕様の採択・実装の根拠とするべきファイル）:

- tc-sign/docs/DESIGN.md §1、§2、§7.0–7.6、§8（フェーズ4）
- tc-sign/testdata/vectors/README.md、stablejson.json、didkey.json、delegation.json、revocation.json、verify.json、timestamp.json、signature.json
- mistsign/README.ja.md、package.json、src/{json,wire,sign,verify,time,didKey,content,errors}.ts、src/trust/{delegation,revocation,signers,index}.ts、src/{agreement,transport,timestamp}/index.ts、scripts/sync-vectors.mjs
- mistseed/src/envelope/json.ts、src/identity/stableStringify.ts
- mistl/docs/authorization.md、src/authz/capability.rs（mistl-cap-v1 連鎖の検査）
- mistlib/README.ja.md、mistvault/README.ja.md、mistai/README.ja.md

## 12. 未決事項（レビュー対象）

各項目の推奨案は 2026-12-02 のレビューで採用した（提案は署名しない、拒否と取り下げが同意に優先、成立は手元の証拠に対する判定、無効な委任の票は数えない、表示名も署名対象、正規化は tc-sign の方式）。v1 公開後に意味を変えないことを前提とする。

| ID | 論点 | 草案の推奨案・理由 |
| --- | --- | --- |
| U01 | 正規化と strict parse の境界 | tc-sign-stablejson/1 の UTF-8順を使い、新形式のみ重複キー/-0/非最短数値を拒否。旧 .tcsig との互換を保持しつつ曖昧な入力を排除。mistseed envelope の方式に全面移行しない。 |
| U02 | 提案者の認証・提案全体の撤回 | 提案自体は未署名、proposer は任意の申告。同意に必要な場合は proposer を必須 role にする。依頼者の署名や提案取り消し権を必要とする用途は独立の type/将来拡張。プロトコルを簡素にし、提案の提示を承諾と混同しない。 |
| U03 | 取り下げと再同意・成立の最終性 | v1 は root ごとの否定優先・当該 ID 内で再同意なし、集合スナップショットの評価。信頼時刻による LWW は真の因果順を保証しないため採用しない。不可逆の確定が必要なら別の確定証明（全当事者またはルール上の必要当事者の確定署名、共通ログ等）と直列化の規則を設計する。単に期限到来や束に TSA を付けただけでは欠落・対立を解消できない。 |
| U04 | 成立条件と拒否権の表現 | all / threshold / roles の3方式、一 DID 一役割、否定はその票だけに効く。専用必須 role で veto を表現できる。複数役割・複雑な論理条件・重み付けは将来版にし、二重計数や式評価の不整合を避ける。 |
| U05 | 締切と時計 | expiresAt は任意、signedAt と t の両方が E 以下。締切は猶予なし、委任等の5分は互換維持。期限切れ後の適格な証拠を認める。厳格な用途は timestamp-required、別途受領期限や業務の開始時刻が必要なら明示的なプロファイルを設計。 |
| U06 | 時刻証明機能の段階導入・複数 TSA | RFC 3161 の場所と digest を先に固定、当面は未対応のとき fail-closed。複数添付のうち信頼して検証できた最早 T を選び、無効トークンを診断。複数証明を許すことの運用メリットと不正添付への扱いは test vector で検証。 |
| U07 | 委任と権限・本人の数え方 | 用途 `agreement` の Grant だけを party=root に帰属させ、添付無効なら非算入。用途の無い DelegationV1 は常に非算入。directOnly を提供。root DID を単位とし、人間・組織の一意性は独立証拠。金額・行為を許可する権限付き委任はフェーズ6へ。 |
| U08 | 不正な証拠／適格でない票の扱い | 構造や署名の不正は束 invalid、正しい署名でも時刻・信頼条件・委任・失効不適格なら非算入＋理由。全証拠を無言で無視する実装や、期限外の任意票が他人の成立証拠を破壊する実装を避ける。受信時に隔離してから merge。 |
| U09 | 内容の自足性・表示名 | 署名・当事者・条件・displayName は固定。大きな資料は分離可、束に後付け添付。内容 missing を別軸で報告、requireContent で厳格化。署名対象外の連絡先名は外部 UI。全てを埋め込むと P2P のサイズとプライバシーに不利。 |
| U10 | 合意 ID と改訂／取引の同一性 | nonce 必須の SHA-256 内容アドレス、supersedes は直前の ID 一つ。改訂は再署名。合意同士の系列 ID や分岐の収束方針、旧合意の解除・実行を一意化する必要はアプリ単位で検討。 |
| U11 | 用途の粒度・拡張登録 | type/v を行為種別、purpose を署名で拘束された用途、名前空間付き critical 拡張を必須条件に使う。クローズドな新 type を際限なく増やさず、同時に旧検証器の必須条件無視を防ぐ。登録方法、用途ごとの trust policy、拡張ハンドラ API の詳細は別途決める。 |
| U12 | ファイル形式・上限・proof 格納 | UTF-8 の単一束 JSON、タイムスタンプは decisionId 参照、汎用 proof は型/版/target/ハッシュ/バイト列。拡張子・MIME 名、数や16 MiB 上限は暫定。サイズ計測・負荷試験の後に v1 の正式値を確定。大規模・秘匿束は別プロファイル。 |
| U13 | 失効の完全性・長期保存 | tc-sign 失効文書を再利用し最早時刻の和集合を保持。自己申告の root 失効・最新性不明・TSA 状態の長期評価は明記する。完全な最新性や root ローテーション、監査・長期保存の証拠は別途設計。 |
| U14 | フェーズ4/6/7 の依存関係 | transport はコア非依存のアダプタ、権限・本人証拠は critical 拡張と証拠添付。まず合意の静的形式を固め、後の P2P、スコープ縮小、本人性、累積取引管理を混在させない。 |
| U15 | Go 側の対応とベクタの正本 | TypeScript 参照を先に確定し、Go の検証器／生成器で相互運用確認することを推奨。CLI 対応は需要・保守コスト・.tcsig への影響を判断。既存ベクタは不変とし、agreement.json の生成元を明示する。 |

---

草案の採択後にまず合意 ID・署名対象・入力規則・成立の集合演算・テスト期待値を確定し、通信実装前に mistlib を必要としない検証器の相互運用性を確かめる。


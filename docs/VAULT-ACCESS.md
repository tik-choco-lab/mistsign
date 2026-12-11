# 共有保管庫の認証・認可（mistvault v2 案）— 設計比較と移行方針

- 状態: **検討用の草案（非規範）**。合意前なので、既存の形式・ベクタ・公開 API は何も変えない。
- 日付: 2026-12-11
- 対象: mistvault（暗号化・保管）、mistsign（署名・委任・失効の検証）、MISTL（root DID・escrow 保管・`mistl authz`）
- 前提にした資料: tc-docs `drafts/encrypted-escrow-v1.md`（§7〜§9）、protocol `did-delegation.md`、
  mistl `docs/escrow.md`・`docs/authorization.md`、このリポジトリの [INTEGRATION.md](INTEGRATION.md)・[AGREEMENT.md](AGREEMENT.md)

## 0. 要約

- 今の共有 Vault は「roomId（または保管庫コード）を知っていること」が、**場所・読み・書き**の 3 つの権限を兼ねている。
  これを **(1) 接続識別子（場所）**、**(2) データ暗号鍵（読む力）**、**(3) DID による認証と署名付きメンバー表（書く力・管理する力）** に分ける。
- 推奨は **案 B「署名付きメンバー表 + エポック鍵の端末別封入」**。mistsign は署名・委任・失効の検証とメンバー表の評価（認可）を、
  mistvault は暗号化と鍵の封入を受け持つ。MLS（案 C）は採らない。
- 移行は 5 段階。最初の 3 段階は **mistl・tc-escrow v1 の wire と head 形式を変えずに** 実現できる。
  v1 のデータは利用者が確認するまで消さず、旧クライアントは v1 で読み書きし続けられる。

## 1. 現状と問題

| 項目 | 現行（tc-escrow v1 / mistvault 0.4 系） | 問題 |
| --- | --- | --- |
| 鍵の材料 | `PBKDF2(app + roomId)` → HKDF で slot・encKey・writeSeed | 接続に使う ID が鍵そのもの。短い ID は推測で復号され得る（PBKDF2 で遅らせるだけ） |
| 共有の単位 | 項目ごとの roomId（tc-note のフォルダ、tc-books の帳簿）、個人は `tcv1-` 保管庫コード | 招待リンク・履歴・チャット・同一オリジンの XSS から漏れると、全権限が漏れる |
| 書き込み権限 | mistl が最初の head の writer 公開鍵を固定（TOFU） | writer 鍵は全員共通。誰が書いたか分からない。閲覧だけの相手を作れない |
| 排除 | roomId の付け替え（共有停止） | 個人単位で外せない。付け替え中の変更が混ざる既知の限界（§9.2） |
| 端末 | 端末ごとの区別なし（コードをコピー） | 端末を失くしても、その端末だけを止められない |
| 復旧 | コードを持っていれば復旧可。全員が失うと復号不能 | 復旧手段と漏洩経路が同じもの |

既にある部品のうち、この設計で使うもの:

- **DelegationV1**（root → leaf、`exp` 付き、深さ 1）: 人（root DID）と端末（leaf DID）を結ぶ。
- **`tc-sign:revocation`**: root が leaf を止める署名文書。今はファイル署名の検証にだけ使う。
- **正規化 JSON + Ed25519 `did:key`**、`DidSigner`（鍵はホストが持つ）。
- **mistl の escrow 認可**（`mistl authz`）: `escrow_get`／`escrow_put`／`escrow_delete` を検証済み DID で許可・拒否でき、
  `mistl-cap-v1` で slot 単位の read/write を委ねられる。
- **mistsign:agreement**: 複数の所有者による承認（例: 2/3）を証拠にできる。

## 2. 目標と非目標

目標（優先順）:

1. **データの安全性**: 保管先（mistl）・接続識別子を知る人・外されたメンバーは、外された後に書かれた内容を読めない。
2. **可用性**: 鍵を持つ端末が 1 台でも残る限り、または復旧鍵がある限り、復元できる。鍵の誤配布や操作の競合でデータを失わない。
3. **運用負荷**: 個人 Vault は今と同じく「端末を追加する」操作 1 回で使える。mistl への登録作業を増やさない。
4. 役割: 所有者（owner）・編集者（editor）・閲覧者（viewer）。端末の追加・削除、鍵の更新、復旧。

非目標: 前方秘匿性（MLS 相当）、外されたメンバーが**既に**取得した過去データの回収（原理的に不可能）、
mistl による更新の隠蔽（古い head を返す）の完全な防止、メンバー同士の不正の防止。

## 3. 暗号化と署名の役割分担

| 目的 | 手段 | 担当ライブラリ | 守るもの |
| --- | --- | --- | --- |
| 中身を読ませない | AES-256-GCM（データ暗号鍵 DEK） | mistvault | 機密性 |
| 鍵を正しい端末だけに渡す | X25519 による封入（HPKE、RFC 9180） | mistvault | 機密性（鍵配布） |
| 誰が書いたか・その権限があったか | Ed25519 署名（leaf）+ DelegationV1 + メンバー表 | mistsign（検証・評価） | 真正性・認可 |
| 保管先が受け付けてよいか | slot writer 署名（v1 互換）、mistl authz の DID 認可 | mistl | 可用性（荒らし・容量の防止） |

規則:

- **署名鍵と暗号鍵を兼用しない**。端末は Ed25519 の leaf とは別に X25519 の暗号鍵を作り、leaf の署名で公開する（§5.3）。
  Ed25519 を X25519 に変換する方式は鍵の用途が混ざるので使わない。
- **認可の判断は暗号化に頼らない**。「DEK を持っている」は読めることの証明であって、書いてよいことの証明ではない。
  書き込みはメンバー表に照らした DID 署名で判定する。
- **mistl は機密性の境界ではない**。mistl の認可は可用性と容量を守る追加の防壁で、これが破られても中身は読めない。

## 4. 設計案の比較

### 案 A: 能力トークンの分割（Tahoe-LAFS 型、DID なし）

ランダムな `writeCap` から `readCap = HKDF(writeCap)`、`locator = HKDF(readCap)` を導く。
編集者には writeCap、閲覧者には readCap、保管先には locator だけを渡す。

- 利点: mistl・wire 不変。今のコード共有の操作感のまま、場所と鍵の分離、閲覧者と編集者の区別ができる。
- 欠点: 持参人トークンのまま。個人単位の排除・端末単位の停止・作者の特定ができない。漏洩の経路は今と同じ。

### 案 B: 署名付きメンバー表 + エポック鍵の端末別封入（推奨）

ランダムな Vault ID（場所）と、エポックごとのランダムな鍵（読む力）を分け、
メンバーは root DID で表と役割に載せる。鍵は端末ごとに封入して配る。外すときはエポックを進める。

- 利点: 個人・端末単位の追加と排除、作者の特定、役割の区別。既存の DelegationV1・失効文書・DID がそのまま使える。
  mistl 不変で始められ、後から mistl authz で書き込みを DID に絞れる。
- 欠点: 鍵の封入とエポック更新の実装が要る。メンバー表の競合規則が要る。外すたびに再封入（端末数に比例）。

### 案 C: MLS / TreeKEM（RFC 9420）

- 利点: 前方秘匿性と侵害後の回復、大人数で効率的な鍵更新。
- 欠点: 状態を持つ厳密なプロトコルで、オフラインが多い P2P・保管庫（新しい端末が過去の最新状態を読む用途）と相性が悪い。
  TS と Rust の両実装の相互運用を保つ負担が大きい。保管庫の目的（後から来た人が最新を読む）では前方秘匿性の利点が小さい。

### 案 D: 保管先での認可のみ（mistl がアクセス制御）

roomId は今のまま、mistl authz の DID 許可リストと capability で読み書きを制限する。

- 利点: 実装済みの部品だけで済む。
- 欠点: 鍵は roomId から導けるままなので、機密性は改善しない。保管先が複数（自動複製）だと規則を全員に配る必要があり、
  オフラインの保管先には失効が届かない（authorization.md「Not covered」）。単独では採らず、案 B の補強に使う。

### 比較

| 観点 | A | B | C | D |
| --- | --- | --- | --- | --- |
| 場所と鍵の分離 | ○ | ○ | ○ | × |
| 閲覧者／編集者の区別 | ○（暗号で） | ○（暗号＋署名） | △（別途要） | ○（保管先だけ） |
| 個人・端末単位の排除 | ×（全員の再発行） | ○（エポック更新） | ○ | △（保管先に届けば） |
| 作者の特定 | × | ○ | ○ | △ |
| 外された人が以後のデータを読めない | × | ○ | ○ | × |
| mistl・v1 wire の変更 | 不要 | 段階 3 まで不要 | 不要（ただし新規層） | 不要 |
| 実装・運用負荷 | 小 | 中 | 大 | 小 |
| 可用性の危険 | 低 | 中（封入漏れで読めない端末）→ §7 で対処 | 高（状態不整合） | 低 |

結論: **案 B を採る**。段階 1 で案 A の「場所と鍵の分離」を先に入れ（B の部分集合として設計）、段階 3 で案 D を補強として重ねる。

## 5. 推奨案 B の仕様案

ここでの type 名・フィールド名は案であり、合意後に確定する。新しい形式はすべて `mistvault:*` の新しい type にし、
`tc-sign:*`・DelegationV1・tc-escrow v1 の意味は変えない。

### 5.1 識別子

| 名前 | 作り方 | 秘密か | 用途 |
| --- | --- | --- | --- |
| genesis | 所有者が署名する `{type:"mistvault:genesis", v:1, owner:<root DID>, nonce:<16B 乱数>, createdAt, app}` | いいえ | Vault の出生証明 |
| Vault ID | `"mv2-" + base32(SHA-256(正規化 genesis)[0..16])` | いいえ（ただし公開はしない） | 自己証明型の識別子。別の genesis を同じ ID に結べない |
| mistl room | 既定は個人 Vault の room、なければ `deriveAutoRoom` 相当を Vault ID から導出 | いいえ | 接続先。知られても読めない・書けない |
| slot | `HKDF(VaultID, info="mistvault/v2/slot\n" + 用途 + "\n" + epoch)` | いいえ | escrow の置き場所。エポックごとに変わる |

Vault ID と room は「知られても安全」だが、メタデータ（存在・メンバーの DID・更新頻度）を隠すため、むやみに公開しない。

### 5.2 メンバー表（認可の正本）

`mistvault:acl-op` を順につないだ、追記のみの署名付き記録。各操作は leaf が署名し、DelegationV1 を添付して root に帰属させる
（mistsign の署名 wire と同じ正規化・署名方式）。

```
{ type:"mistvault:acl-op", v:1, vault:<Vault ID>, seq:<10進>, prev:<前の op の hash | genesis hash>,
  op:"add" | "set-role" | "remove" | "rotate" | "device-add" | "device-remove",
  subject:<root DID または leaf DID>, role?:"owner"|"editor"|"viewer", history?:boolean,
  epoch?:<10進>, revocation?:<tc-sign:revocation 文書>, at, fromId:<leaf>, delegation?:DelegationV1, signature }
```

権限:

| 操作 | owner | editor | viewer |
| --- | --- | --- | --- |
| 読む（DEK を受け取る） | ○ | ○ | ○ |
| 書く（checkpoint・parts） | ○ | ○ | × |
| メンバーの追加・役割変更・削除 | ○ | × | × |
| 自分の端末の追加・削除 | ○ | ○ | ○ |
| エポック更新（rotate） | ○ | 自分の端末を削除したときのみ | × |
| 所有者の削除 | 他の所有者の過半数（mistsign:agreement の証拠束を添付、§5.6） | × | × |

検証規則（案）:

1. genesis の署名者が最初の所有者。以後の op は、その時点のメンバー表で権限を持つ root に帰属する署名だけを受理する。
2. 帰属は DelegationV1 で判定し、委任の期限は **op の `at` ではなく、その op を初めて受け取ったときの手元時刻とメンバー表の順序** で見る
   （時刻証明のない `at` は自己申告のため）。
3. root が出した `tc-sign:revocation` に載った leaf の、失効時刻以後の op は無効。
4. **競合**（オフラインの所有者 2 人が同じ `prev` に続けた）: 両方を残して決定的に並べる。
   同じ相手への「削除」と「追加・役割変更」が並んだら削除を優先、所有者同士の相互削除は先に所有者になった方を優先、
   それ以外は op の hash の辞書順。結果が変わる側の端末にはエポック更新を促す。
5. 保管先ではメンバー表を専用 slot（用途 `acl`）に置き、v1 と同じ `parent`/`seq` の CAS で直列化する。
   CAS に負けた所有者は最新を読んで自分の op を付け直す（v1 の conflict → merge → 再送と同じ流れ）。

メンバー表の検証と評価（「この DID はこの時点で editor か」）は暗号鍵を扱わないので、mistsign の新しい入口の候補にする
（例: `@tik-choco/mistsign/access`。合意前なので追加しない）。

### 5.3 端末の暗号鍵（key package）

各端末は X25519 鍵を作り、leaf の署名で公開する。秘密鍵は端末の外に出さず、可能なら non-extractable で保存する。

```
{ type:"mistvault:device", v:1, leaf:<leaf DID>, root:<root DID>, kem:"X25519", pub:<base64url>,
  delegation:DelegationV1, iat, exp, signature(leaf) }
```

- `exp` は委任の `exp` を超えない。委任を更新したら key package も出し直す（鍵は同じでよい）。
- mistl の常駐ノードも、所有者が望めば 1 台の「端末」として加えられる（§7）。既定では加えない。

### 5.4 エポック鍵と封入（keyring）

- エポックごとに 2 つの乱数を作る: `readSecret`（全メンバー）と `writeSecret`（owner・editor のみ）。
  - DEK = `HKDF(readSecret, info="mistvault/v2/enc")`、parts 鍵も同じ readSecret から用途別に導く。
  - slot writer の Ed25519 seed = `HKDF(writeSecret, info="mistvault/v2/writer")`。**v1 の head 署名と mistl の writer 固定はそのまま使える**。
- keyring（`mistvault:keyring`、用途 `keyring` の slot に置く）: エポック番号、メンバー表の hash、端末ごとの HPKE 封入
  （`readSecret`、役割に応じて `writeSecret`）。封入の AAD に Vault ID・エポック・宛先 leaf を入れる。
  keyring は作った owner（または rotate した editor）が署名する。
- 過去エポックの読み取り: 新しいエポックの封入に「直前の readSecret」を暗号化して含める（鍵の連鎖）。
  `add` の `history:false` で加えた人には、加入時点より前の連鎖を渡さない。

### 5.5 checkpoint の形式（v1 head を変えない）

- head は tc-escrow v1 のまま（`{v,type,slot,seq,parent,cid,size,sha256,comp,schema,writer,at,sig}`）。mistl は何も変わらない。
- 暗号化された blob の**中身**を `mistvault:checkpoint` v2 の封筒にする:
  `{vault, epoch, aclHead, seq, schema, payloadSha256, author:<leaf>, delegation, signature}` + payload。
  読み手は復号後に作者の署名・委任・メンバー表上の役割（その `aclHead` 時点で editor 以上）を確かめ、満たさなければ取り込まない。
- AES-GCM の AAD は v1 と同じく `slot|seq` に `epoch` を加える。

### 5.6 主な操作の流れ

| 操作 | 流れ | 誰がオンラインである必要があるか |
| --- | --- | --- |
| 作成 | genesis 署名 → エポック 0 の鍵を作り自分の端末へ封入 → acl・keyring・本体 slot を PUT | 作成者 |
| メンバー追加 | 相手の key package を受け取る（招待リンクには秘密を入れず Vault ID と招待者 DID だけ）→ `add` op → 相手の端末へ現エポック鍵を封入 | 追加する owner（相手は後からでよい） |
| 役割変更 | `set-role`。編集者 → 閲覧者は writeSecret が残るのでエポック更新を伴う | owner |
| 自分の端末追加 | 新しい leaf に root から委任（`mistl key pair` 等）→ key package → `device-add` → 既存の自分の端末（またはオンラインの任意の owner）が封入 | 本人の既存端末 1 台か owner 1 人 |
| 端末削除・紛失 | root の `tc-sign:revocation` を添えて `device-remove` → エポック更新 | 本人（root を持つ MISTL）か owner |
| メンバー削除 | `remove` → エポック更新 | owner |
| エポック更新 | 新しい 2 つの乱数 → 残る全端末へ封入 → 新エポックの slot に最新 checkpoint を書き直す → ACK 後に旧エポックの slot を消す | 実行者 |
| 所有者の削除 | mistsign:agreement で他の所有者の過半数が accept した証拠束を `remove` op に添付 | 過半数の owner（非同期でよい） |

エポック更新では、旧エポックの slot を**新エポックの ACK と全 parts の再暗号化確認の後まで消さない**（v1 の「唯一のバックアップを空で上書き」事故を繰り返さない）。
外された編集者は旧 writer 鍵で旧 slot に書けるが、読み手はメンバー表と keyring に従って新 slot だけを読むので影響しない。

## 6. 個人 Vault と tc-escrow v1 との互換・移行

### 6.1 変えないもの

- tc-escrow v1 の導出（`deriveEscrowKeys`）、head・blob 形式、テストベクタ、mistl の wire（`escrow_*`）。
- `tcv1-` 保管庫コード、`#tc-vault=` リンク、同一オリジン設定 `tc-vault:settings-v1`。
- mistsign の `tc-sign:signature`・`tc-sign:revocation`・`.tcsig`・`v: 1`・DelegationV1。

### 6.2 個人 Vault の扱い

個人 Vault は「メンバー 1 人（自分の root）、端末が複数」の案 B として扱う。端末の追加は §5.6 の「自分の端末追加」1 回で済む。
MISTL を持たない利用者は、ブラウザーの鍵がそのまま root になる（did-delegation の既定と同じ）。
この場合も端末追加は「既存端末で新端末の key package を承認する」操作になる。

### 6.3 移行の手順（1 つの Vault・項目ごと）

1. **二重読み**: v2 対応クライアントは v1 の slot も読める状態を保つ。
2. **v2 の作成**: v1 の最新を復元できた端末だけが v2 を作る（未復元の端末は移行操作を無効にする。§9.2 の「初回復元前は共有停止・削除を無効」と同じ）。
   作成後、v1 の目録・項目設定に「v2 の Vault ID と移行日時」を記録する（v1 の新しい schema 値で表し、旧クライアントは「新しい schema」として既存の扱いで読まない）。
3. **二重書き期間**: v2 を正としつつ、旧クライアントが残る間は v1 にも同じ内容を書く。旧クライアントの書き込みは v1 から取り込んでマージする。
4. **v1 の凍結**: 全端末が v2 に移ったと利用者が確認したら、v1 への書き込みを止める。読み取りは残す。
5. **v1 の削除**: 利用者が明示的に選んだときだけ、v1 の pinned writer で `escrow_delete` する。既定では残す。

共有項目（tc-note のフォルダ、tc-books の帳簿など）では、roomId を知っている参加者を自動でメンバーにはしない。
移行した owner が参加者を明示的に `add` するまで、参加者は v1 で読み書きを続ける（二重書き期間が長くなるが、権限を勝手に広げない）。
移行の完了は「v1 の roomId の漏洩が以後のデータに影響しなくなった」時点で、それは v1 の凍結（手順 4）以後である。

## 7. 鍵の更新と復旧（可用性）

- 鍵を失う原因は「全端末の喪失」「封入漏れ」「keyring の消失」。対策:
  - keyring とメンバー表は小さいので、すべての mistl 保管先へ複製し、各メンバー端末にも写しを置く。
  - 封入後、宛先端末が復号できたことを `device-ack` で返すまで、旧エポック鍵での読み取りを残す。
  - **復旧鍵**: 作成時に、印刷・保管できる復旧コード（X25519 秘密鍵、`tcr2-` + base32 など）を owner 役の擬似端末として加えることを推奨する。
    owner が 1 人・端末が 1 台のときは UI で警告する。
  - **社会的復旧**: 共有 Vault では、残る owner が新しい端末に封入すれば復旧できる（root DID さえ MISTL 等で残っていればよい）。
  - **mistl を端末として加える**（任意）: 常駐ノードが鍵を持つので、全端末を失っても root から復旧できる。
    その代わり mistl の侵害が機密性の侵害になる。個人 Vault の利便性の選択肢として、既定ではなく明示的に選ばせる。
- 定期的な鍵更新は必須にしない（保管データでは前方秘匿性の利点が小さく、更新のたびに可用性の危険が生じる）。
  排除・端末紛失・役割の格下げのときだけ更新する。
- 委任の期限切れ（既定 60 日）は鍵の失効ではない。期限が切れた端末は書き込みを拒否されるだけで、委任を更新すれば戻る。

## 8. mistl 側の補強（段階 3 以降）

- 書き込み: 本体 slot の `escrow_put` を、メンバー表で editor 以上の root に委任された leaf の DID にだけ許す。
  既存の `mistl authz`（DID 許可）と `mistl-cap-v1`（slot 単位の read/write、発行者 = slot の head 署名者を信頼）で表せる見込みで、
  v1 wire 自体は変えない。owner が編集者へ `escrow` の write capability を発行し、排除時に `mistl-cap-revoke-v1` を出す。
- 読み取りは制限しなくても機密性は保たれる。荒らしと容量の対策として、必要な Vault だけ read も制限する。
- 自動複製・Raft の保管先全員に capability と失効を届ける必要があり、オフラインの保管先には遅れて届く（mistl の既知の限界）。
  そのため段階 3 は「防壁の追加」で、正しさを依存させない。

## 9. 段階的な移行計画

| 段階 | 内容 | 変更する場所 | 互換 | 合格条件 |
| --- | --- | --- | --- | --- |
| 0 | この文書で方式を合意。ベクタの雛形と脅威モデルを確定 | 文書のみ | 変更なし | 未決事項（§10）の決定 |
| 1 | 場所と鍵の分離のみ: 新規の Vault は乱数の鍵材料 + 導出した locator（案 A 相当）。共有は鍵材料を封入済みリンクで | mistvault | v1 は無変更、新規のみ | 新規 Vault で roomId だけからは復号できないこと |
| 2 | メンバー表・key package・keyring・エポック更新（案 B）。個人 Vault の端末追加・削除、共有の owner/editor/viewer | mistvault、mistsign（`access` 入口を追加する場合） | mistl 無変更。v1 との二重読み・二重書き | 端末削除後に旧端末で新しい checkpoint を復号できない、残った端末で復元できる、viewer の書き込みが読み手に拒否される |
| 3 | mistl authz・capability で書き込みを DID に絞る | mistl の設定（必要なら小さな追加） | 旧クライアントは対象 Vault 以外で従来どおり | 外した editor の PUT が保管先で拒否される |
| 4 | 所有者の削除・復旧に agreement の多者承認、v1 の凍結・削除の UI | mistvault・各アプリ | v1 は利用者が消すまで読める | 全端末喪失から復旧コードで復元できる |

各段階は、TS（mistvault・mistsign）と Rust（mistl）でベクタを先に作ってから実装する（tc-escrow v1 と同じ進め方）。

## 10. 未決事項（合意が必要）

1. Vault ID・locator・メンバーの DID を保管先から隠すか（メンバー表を暗号化すると、新しい端末が鍵を受け取る前に読めない）。
2. `history:false` を既定にするか（新メンバーに過去エポックを見せない）。
3. editor にエポック更新を許す範囲。
4. mistl を鍵を持つ端末として加える選択肢を UI に出すか。
5. 段階 2 のメンバー表の検証を mistsign の新しい入口に置くか、mistvault の中に置くか。
   入口を加える場合は、README 3 言語・llms.txt・skill を同時に更新する（AGENTS.md の規則）。
6. 招待の受け渡し（相手の key package を受け取る経路）。did-delegation のペアリング（使い捨て room）を流用する案。
7. P2P wire の委任は失効リストを持たない（protocol `did-delegation.md`）。メンバー表に `tc-sign:revocation` を載せる使い方を protocol に追記するか。

## 11. 既知の限界（案 B でも残るもの）

- 外されたメンバーは、外される前に取得したデータと鍵を持ち続ける。
- 保管先は古い head を返して更新を隠せる。ローカルの watermark（既知の最大 seq とメンバー表の hash）で「既知より古い」ことだけ検出する。
- 時刻証明のない署名の時刻は自己申告。失効の前後判定はメンバー表の順序に頼る。
- 端末の X25519 秘密鍵がブラウザーに置かれる限り、そのオリジンの XSS で抜かれ得る（今の保管庫コードと同じ水準）。

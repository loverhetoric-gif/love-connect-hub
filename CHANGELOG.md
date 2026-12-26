# 変更履歴

各バージョンの最初の行「対象のレーン」から、レーンごとのバージョン（`lanes.json`）を作る（`npm run lanes`）。書き方は「全レーン」か、`（key）` のようにレーン名を括弧で書いた並び。

## 2.24.0（2026-12-26）

- 対象のレーン：（api）
- 第18章に、本人確認の時刻（`auth_time` クレーム）を足した。アプリの登録に `auth_time: true` のあるアプリだけ、認可コードの交換で出すアクセストークンに、本人が最後にログイン（Google）を通り終えた時刻が付く。`prompt=login` はブラウザのアドレスから外せるため、送った要求ではなく、返ってきた時刻で判定できるようにする。
- `src/oauth.ts`：`AppClient.authTime`、`hooks.person` の答えの `authTime`、認可コードの形 `<43 字>.<時刻>`（許したアプリだけ）。台帳（`AppTokenStore`）と第19章の形式は変えていない。リフレッシュで出すトークンには付けない。
- 登録に書かないアプリのコード・トークン・動きは変わらない。Swift・Kotlin の実装は、コードの形を見ずにそのまま交換に出すので、直しは要らない。
- 公開の順：アカウントセンター（出す側）が先、PLEATS.（必須にする側）が後。
- 使う所：RhetoricISM の `account-center/web/` と、PLEATS-web の会社の削除の再確認。

## 2.23.0（2026-12-26）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。第19章に、退会のための PLEATS. の形式を 2 つ足した：`record.pleats.person.standing`（会社の唯一の管理者かの答え）・`record.pleats.person.unlink`（完全削除の直前に、PLEATS. 側のひもづけだけを切る）。利用者の指示 2026-12-26「退会機能は作る。マスターアカウントのみ アカウントを削除権限を付与」による。
- `record.account.deletion.request` を呼ぶ前の確かめを、`memberships` と `deletion.ties` から `standing` に替えた。会社に入っているだけの人も断っていたのを、RhetoricISM COMMONS.md §14 のとおり、唯一の管理者と確かめられない人だけにするため。`memberships` の形は変えない。
- 公開の順：PLEATS.（答える側）が先、アカウントセンターの画面の Worker（聞く側）が後。逆の間は断る側に倒れ、誰も消えない。
- 使う所：PLEATS-web の `server/pleats-hub.mjs` と RhetoricISM の `account-center/web/`。ほかのアプリの直しは要らない。

## 2.22.0（2026-12-26）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。第19章に、アカウントセンターの退会と、マスターアカウントによるアカウントの削除の形式を 11 個足した：`record.account.deletion.state`・`find`・`request`・`cancel`・`ties`・`due`・`hold`・`purge`、`record.account.master.find`・`record.account.master.deletion.request`・`cancel`。利用者の指示 2026-12-26「退会機能は作る。マスターアカウントのみ アカウントを削除権限を付与」による。
- どれも呼び手はアカウントセンターの画面の裏側（`account`）だけ。マスターかどうかは台帳の印で判定し、メールアドレスの文字の一致では判定しない。
- `deletion.ties` を足したのは、`record.pleats.person.memberships` の答えが空でも、会社に入っていないとは言い切れないため（所属の行がまだ無い人・パートナー会社の人も空で返る）。
- 公開の順：画面の Worker（聞く側）は設定で止めたまま先に出てよい。台帳の移行 016 → account ハブ（答える側）の公開の後に、Worker の設定を入れて動かす。
- 使う所：RhetoricISM の `account-center/`。ほかのアプリの直しは要らない。

## 2.21.0（2026-12-25）

- 対象のレーン：（api）
- 規格書だけの変更（`src/` の動きは変えていない）。第19章に、Upbeater が、コミットの試験の合格の記録を WORLD ruler. に問い合わせる形式 `api.worldrulers.test.state` を足した。利用者の決定 2026-12-25（`world-rulers/RECORD-484`「合格の証拠があれば、同じ試験を繰り返さない」）による。
- 知らせ（event）ではなく問い合わせ（api）にしたのは、マージの直後に公開が始まるので、知らせが届く前に試験が始まる事があるため。
- 公開の順：WORLD ruler. の中継（答える側）が先、Upbeater（聞く側）が後。逆の間は断られ、今までどおり試験が流れるだけで、公開は止まらない。
- 使う所：WORLD ruler. の中継（`relay/src/teststate.ts`）と Upbeater（`hub/src/tested.ts`）。

## 2.20.0（2026-12-25）

- 対象のレーン：（event）
- 規格書だけの変更（`src/` の動きは変えていない）。第19章に、Upbeater が自動処理の予定の一覧と実行の数を 1 時間ごとに WORLD ruler. へ送る形式 `event.upbeater.schedule.tally` を足した。失敗の知らせ `event.upbeater.run.failed` は変わらない。利用者の決定 2026-12-25（`world-rulers/RECORD-486`）による。
- 失敗の知らせだけでは、動かなかった処理が分からないため。実行ごとではなく 1 時間に 1 通の数え直しにしたのは、1 日に約 500 回の実行を 1 通ずつ送らず、途中の知らせが抜けても次の 1 通で直るようにするため。
- 公開の順：WORLD ruler. の中継（受ける側）が先、Upbeater（出す側）が後。逆だと、許可されていない形式として断られる。
- 使う所：WORLD ruler. の中継（`relay/src/automation.ts`）と Upbeater（`hub/src/tally.ts`）。

## 2.19.1（2026-12-25）

- 対象のレーン：全レーン
- 規格書だけの変更（`src/` の動きは変えていない）。第24章「PR の自動マージ」から、マージの前に WORLD ruler. の release の承認を求める決まりを外した。マージ・公開に本人の承認は要らず、WORLD ruler. が試験の合格・衝突の有無などの事実を確かめた PR をマージする。利用者の決定 2026-12-20・21（`world-rulers/RECORD-242`・`world-rulers/RECORD-248`）に、規格書が追い付いていなかった分の直し。支払いの承認は変わらない。報告から拾えない PR だけは、kind `release` をマージの記録として出す（承認は待たない）。
- 使う所：PR を作る全アプリのセッション。WORLD ruler. の動きはもうこの形なので、アプリ側の直しは要らない。

## 2.19.0（2026-12-24）

- 対象のレーン：（api）
- 規格書だけの変更（`src/` の動きは変えていない）。第19章の `api.commons.patrol.read` の返事に、報告から拾った不具合の今の様子 `bugs_now` を足した（最後のページだけ）。古い受け手は読み飛ばしてよい。公開の順は問わない。利用者の決定 2026-12-24 による。
- 使う所：WORLD ruler. の中継（`world-rulers/SPEC-828`）と Sweeper.（`sweeper/SPEC-050`）。報告の読み残し・直しの立ち残し・閉じ残しを見張る。

## 2.18.0（2026-12-24）

- 対象のレーン：（api）
- 規格書だけの変更（`src/` の動きは変えていない）。`api.lifelive.commons.usage` の返事から、Claude の使用量の割合を外した。利用者の決定 2026-12-24（「総トークン量でしか測れないように直したい」「LIFElive から外せ」）による。
- `seven_day`・`five_hour` は `{resets_at_jst}`、`pace` は `{status, deadline_jst}` だけにした。`used_percent`・`daily_budget_percent`・`projected_at_reset_percent` は `null` も置かず、項目ごと無くす。`advice` にも割合を書かない。`available`・`level`・`stale` は変わらない。
- 中継は、古い形の返事が届いても割合を AI へ渡さず、新しい形も受け取る。公開の順は問わない。
- 使う所：WORLD ruler. の中継（`relay/src/commonsread.ts`）と LIFElive（`api/src/commons/reads.ts`）。どちらも Mac の測定が使えない時の使用量にだけ効く。

## 2.17.1（2026-12-24）

- 対象のレーン：全レーン
- 規格書だけの変更（`src/` の動きは変えていない）。第24章「PR の自動マージ」を今の動きに合わせた：マージは WORLD ruler. だけが行い、Upbeater の自動マージ・`merge_pr`・`ship_change` からのマージは断られる。担当は PR を下書きのまま WORLD ruler. の検査に出す。「現行の Upbeater との食い違い」は無くなったので、経緯に置き換えた。
- 使う所：PR を作る全アプリのセッション（`world-rulers/SPEC-747`）。

## 2.17.0（2026-12-23）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。第19章「Sweeper. の巡回」の「置き場」に、進捗の記録 `record.worldrulers.session.progress` は、作業ごとの最新 1 件を記録箱とは別の置き場だけに置いてよい、と足した。形式・署名・許可表と、読み取りの返事の形は変わらない。利用者の決定 2026-12-23 による。
- 使う所：WORLD ruler. の中継（`world-rulers/SPEC-721`）。作業ごとに 5 分おきに書いていた進捗を 1 つの保存値にまとめ、Durable Objects の行の書き込みを減らす。

## 2.16.0（2026-12-22）

- 対象のレーン：（api）
- 規格書だけの変更（`src/` の動きは変えていない）。`api.worldrulers.approval.state` の返事に、承認か拒否を決めた時刻 `decided_at`（ミリ秒）を足した。`approved`・`denied` の時だけ付き、今までの呼び手はそのまま動く。利用者の決定 2026-12-22 による。
- 使う所：Rhetoric Report. の Version 改訂の予約（`rhetoric-report/SPEC-116`）。午前 2 時を過ぎてからの承認を、結果を問うた時刻ではなく決めた時刻で見分ける。

## 2.15.0（2026-12-22）

- 対象のレーン：（api）（event）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の決定 2026-12-21（HUB 規格書 第19章に結果の状態を足し、WORLD ruler. がそれを送る）による。書く主体は Rhetoric Report. の `RECORD-057`。
- 第19章の「アプリ同士のつなぎの実例」に、すでに動いている `api.worldrulers.operation.request`・`api.worldrulers.operation.cancel`・`event.worldrulers.operation.result` の 3 行を足した（登録の漏れ）。
- `event.worldrulers.operation.result` の `status` に、`usage_limited`（使用量の上限で止まった。書く主体は `worldrulers`）と `needs_human`（人の判断が要る。書く主体は起こされたセッション）を足し、意味・書く主体・`task_id` の決まりを節にした。

## 2.14.0（2026-12-22）

- 対象のレーン：（api）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の決定 2026-12-22（project mark と work mark を付くまで確かめる。WORLD ruler. の正本 `world-rulers/RECORD-318`・`sweeper/SPEC-049`）による。
- 第19章の `api.commons.patrol.read` の返事に、中継が今保存している project mark と work mark の値 `marks_now` を足した（最後のページだけ）。Sweeper. が付与の記録との食い違いと、付与の無い Project を拾うため。古い受け手は読み飛ばしてよい。

## 2.13.0（2026-12-22）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の決定 2026-12-22（「stopフックで拒否だ。markが出るまでやり直しさせる。projectもworkもだ」）による。WORLD ruler. の正本は `world-rulers/RECORD-318`。
- 第19章「project mark と work mark の記録」に、`worldrulers` が出す記録 `record.worldrulers.project.mark` を足した。project mark の付与と遷移のたびに 1 件出し、Sweeper. が読み取り（`api.commons.patrol.read`）で読めるようにする。本文の必須の項目は projectID・project mark の名前・前の名前・日時・根拠・付与者・タイトル・開発アプリもしくは開発名・依頼の発生点。
- 読み取りで返す形式を 9 つから 10 にした。Sweeper. のトークンでこの形式を送る事は受け付けない（Sweeper. は付けも変えもしない）。

## 2.12.1（2026-12-22）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の決定 2026-12-22（「足せ」：Claude Code の中で始まった依頼の発生点に code を足す）による。
- 第19章の `record.commons.project.begin` の行で、依頼の発生点（`origin`）の値を `chat`・`duet`・`muse`・`code` と書いた。`code` は Claude Code の中で始まった依頼で、それまでは決まった値が無く、その Project の親と付与の記録が流れなかった。

## 2.12.0（2026-12-22）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の指示 2026-12-22（Work が閉じた事を Sweeper. が読める記録を足す）による。
- 第19章「Sweeper. の巡回」に、`worldrulers` が出す記録 `record.worldrulers.work.state` を足した。WORLD ruler. が Work を閉じた・開き直した時に 1 件ずつ残し、Sweeper. が読み取り（`api.commons.patrol.read`）で読めるようにする。本文の必須の項目は `work_id`・`dated_at`・`state`（`closed`／`reopened`）・`detail`。この形式より前に閉じた Work は、その Work の異常の知らせを受けた時に `closed` を 1 回だけ補う。
- 読み取りで返す形式を 8 つから 9 つにした（`worldrulers` が流す記録は 6 つから 7 つ）。

## 2.11.0（2026-12-21）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の決定 2026-12-21（第19章に起動の記録の宣告を載せる形式を足してよい）による。
- 第19章「Sweeper. の巡回」に、`worldrulers` が出す記録 `record.worldrulers.session.launch` を足した。WORLD ruler. がセッションを立てるたびに、最初の指示の先頭に入口の宣告を入れたか（`declaration`）を 1 件残し、Sweeper. が読み取り（`api.commons.patrol.read`）で読めるようにする。本文の必須の項目は `work_id`・`dated_at`・`declaration`・`detail`。宣告が無くて起動しなかった時は `tk` を付けずに `declaration` を `false` にして出す。
- 読み取りで返す形式を 7 つから 8 つにした（`worldrulers` が流す記録は 5 つから 6 つ）。

## 2.10.2（2026-12-19）

- 対象のレーン：（api）
- 規格書 第19章（文書だけの変更。コードは変えない）：`api.upbeater.run.request` の許可リストに、WORLD ruler. の Mac アプリの入れ直し（`.upbeater/install.yml` の `target: mac`）を足した。利用者の指示 2026-12-19（WORLD ruler. 設計書 5.131 の 4-3）。マージの後の Mac アプリの入れ替えが漏れて古いまま残った時に、Mac のジョブだけで入れ直すため。
  - `inputs` は値まで固定で、`target` は `mac` だけ。`target` は必須（省くと Mac と iPhone の両方に入れる既定の動きになるため、省いた依頼は断る）。

## 2.10.1（2026-12-19）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の指示 2026-12-19 による。
- 第19章「Sweeper. の巡回」の `record.worldrulers.allot.state` の `result` を、実際に流れている値に合わせて `ok:<理由>`（正常）／`failed:<理由>`（割り振りが回っていない。Sweeper. は異常として拾う）／`unknown:<理由>`（判定の材料が無い。異常にも正常にも数えない）に直した（これまでは `done`／`failed:<理由>` と書いていた）。メモリ・ストレージの黄・赤で新しい作業の開始を断るのは割り振りが回っている状態なので `ok` で、逼迫の知らせは Mac の見張りが受け持つ（WORLD ruler. 設計書 5.170）。

## 2.10.0（2026-12-18）

- 対象のレーン：（api）（record）（event）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の確定 2026-12-18（Sweeper. の記録の読み方・形式名・完了記録の中身）による。
- 第19章「COMMONS. の記録の配達」に「Sweeper. の巡回」を足した。Sweeper. は `commons` の一部として、第18章の端末専用トークンで中継へ送り、会社の署名シークレットを持たない。
- `commons` が出す形式を 3 つ足した：`api.commons.patrol.read`（Sweeper. が中継へ記録を取りに行く読み取り。返事に `markdef.json` の SHA-256 を入れる）、`record.commons.patrol.done`（巡回の完了記録。次の巡回の予定時刻と `markdef.json` の SHA-256 を入れる）、`event.commons.patrol.found`（異常の知らせ。受ける側は `worldrulers`）。
- `worldrulers` が出す記録を 5 つ足した：`record.worldrulers.allot.state`・`agent.select`・`skill.use`・`route.use`・`session.progress`。本文の必須の項目を決めた。
- `record.worldrulers.work.mark` の受ける側を「無い（記録箱に置き、Sweeper. は読み取りで読む）」に直した。

## 2.9.0（2026-12-18）

- 対象のレーン：（record）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の指示 2026-12-18「LOVE connect HUB. 自体の改定はやれ」と、利用者の確定 2026-12-17（project mark・work mark の定義）による。
- 第19章「COMMONS. の記録の配達」：「COMMONS. のための新しいハブ ID は作らない」を外し、LOVE connect Commons. のハブ ID `commons` を足した。今ある `record.worldrulers.commons.begin`・`note`・`end` は移し替えず、`worldrulers` が出し続ける。
- 同じ節に「project mark と work mark の記録」を足した：`record.commons.project.begin`（`commons` が出し `worldrulers` が受ける。親の受け渡し）と `record.worldrulers.work.mark`（`worldrulers` が出す。work mark の付与と遷移のすべて）。どちらもレコードレーンで、日時と次に動く時刻は本文に入れる。署名のキーは会社ごとの 1 本のままで、新しいキーは作らない。

## 2.8.1（2026-12-17）

- 対象のレーン：（api）
- 第18章「アプリ側のクライアント」に 8 を足した：出す側への送信は転送を追わず、転送の応答（3xx、ブラウザでは `opaqueredirect`）は届かなかった扱い（`TemporaryFailure`）にする。
- `createAppTokenClient`：出す側への送信を `redirect: "error"` から `redirect: "manual"` に変え、転送の応答を自分で断るようにした。Cloudflare Workers（workerd。Pages Functions を含む）は `redirect: "error"` を送る前に例外にするため、この部品を Workers の上で使うと、トークンの交換が一度も送られず、いつも `TemporaryFailure` になっていた（PLEATS. の本番で、アカウントセンター経由のログインが通らなかった。2026-12-17 に判明）。転送を追わない動きは今までと同じ。
- `examples/undertalk.ts`：同じ理由で `redirect: "manual"` にし、転送の応答を断るようにした。

## 2.8.0（2026-12-17）

- 対象のレーン：（ai）（event）
- 規格書だけの変更（`src/` の動きは変えていない）。利用者の決定 2026-12-17（PLEATS. MCP接続 D24・D25）。
- 第19章「外とのつなぎ方」：自作アプリの MCP は `mcp.loverhetoric.com/<アプリ名>` に置くのを基本にしたまま、**アプリが自分のホストに置いてもよい**ことにした（第 1 弾は PLEATS. の `https://pleats.loverhetoric.com/mcp`）。その場合は OAuth の各エンドポイントも同じホストに置き、中継の `APP_ROUTES` には載せない。MCP 接続の許可・本人確認の決まりに、自分のホストに置くアプリの例外（人の確認はアカウントセンターのログイン、不透明なトークンを毎回照らす、戻り先は既知の AI の完全一致の表だけ）を足した。表に「外の AI（MCP の受け口）→ AI レーン、記録はイベント」の 1 行を足した。
- 第3章「レーンごとの約束」の AI レーン：向きを「サーバーが外の AI を呼ぶ」に加えて「外の AI がアプリの道具を呼ぶ」まで広げた。後者では、AI レーンの保存（7 日）に業務データの中身を残さず要約だけにする、監査の正本はアプリの DB（PLEATS. は `mcp_audit`）でイベントレーンには要約の写しだけを流す、第18章（利用者向けエンドポイント）は使わずトークンの確かめは MCP の受け口の前段で行い `co`・`by` はサーバーが接続の行から決める、と書いた。
- 第19章の控えの表に、PLEATS. のハブ（`pleats`）の形式 `ai.pleats.mcp.call`（外の AI からの道具の呼び出し）と `event.pleats.mcp.audit`（要約の写し）を足した。

## 2.7.5（2026-12-16）

- 対象のレーン：全レーン
- 文書の名前だけの変更（中身と動きは変えていない）：バージョン 2 の計画書のファイル名を、正式な用語の `docs/Version2_計画.md` に変えた。リポジトリの中にこのファイルを指すリンク・参照は無かった。

## 2.7.4（2026-12-16）

- 対象のレーン：全レーン
- 文言だけの変更（動きは変えていない）：2.7.1 より前の分も含めて、規格書・変更履歴・`src/` のコメントとエラーの文・`test/` の試験の名前とコメントの独自の言い換えを、正式な用語にそろえた（Version・Phase・エンベロープ・受信エンドポイント・中継エンドポイント・送信エンドポイント・スコープ・署名シークレット・署名用の秘密鍵・復帰トークン・ハートビート・マーカー など）。通信の中身に出るフィールド名・関数名・型名・エラーコード・ファイル名は変えていない。

## 2.7.3（2026-12-16）

- 対象のレーン：API（`api`）・AI（`ai`）・イベント（`event`）
- 文言だけの変更（動きは変えていない）：2.6.0〜2.7.1 で足した試験（`test/`）の名前とコメントを、2.7.2 と同じく正式な用語（エンベロープ・署名シークレット・秘密鍵・止めた状態の記録・管理用の項目）にそろえた。

## 2.7.2（2026-12-16）

- 対象のレーン：API（`api`）・AI（`ai`）・イベント（`event`）
- 文言だけの変更（動きは変えていない）：2.6.0〜2.7.1 で足した規格書（第19章・第25章）・変更履歴・`src/` の出口・中継エンドポイント・Webhook の受信エンドポイントの説明とエラーの文を、正式な用語（Version・エンベロープ・受信エンドポイント・署名シークレット・秘密鍵・公開鍵・設定 など）にそろえた。

## 2.7.1（2026-12-16）

- 対象のレーン：全レーン
- 規格書 第25章：試験でも本物の形の秘密の値（API キー・トークン・署名シークレット・秘密鍵）をソースに書かず、必要なら実行時に組み立てる作り物を使う、を足した（GitHub の秘密検出が試験の値を検出したため）。
- 試験：Svix 方式の署名の試験を、説明書の例の値ではなく、試験の中で組み立てた作り物の署名シークレットと、説明書の手順で試験の中で計算した署名で確かめる形にした。別の署名シークレットで作った署名を断る確かめも足した。出口の試験の秘密鍵の見出しも、実行時の連結で作る形にした。`src/` の動きは変えていない。

## 2.7.0（2026-12-16）

- 対象のレーン：API（`api`）・AI（`ai`）
- 規格書 第25章：プラグに HeavyWorker の保管庫と WEB のログイン情報を足した（設計書「HUB. 以外の接続を断る」の 2026-12-16 18:21〜18:24 の追加分）。
  - 置き場所 `vault:名前`：保管庫を持つ HeavyWorker（`heavyworker`）のプラグだけが使える。ほかのハブのプラグに書いたら、配る前の検査 `checkPlugs` が `VAULT_NOT_ALLOWED` で断る。土台は、HeavyWorker が渡す保管庫の読み方（`vault`）で読む。
  - `keyKind`（任意。既定 `apikey`）：`login` は HeavyWorker の kind: login（ログイン画面のアドレス・ID・パスワード・会社コードなどを 1 件にまとめた値）。置き場所の書き方は `env:名前`・`vault:名前` のまま。読めるのは `basic`（ID とパスワード）と `form-login` だけ。
  - 認証の型 `form-login`（9 種目）：`login: { url, fields, session: 'cookie' | 'token' }`。土台がログイン画面へ送り、受け取ったセッションを付けて呼ぶ。セッションは動いている間の記憶にだけ置く。断られたら 1 回だけログインし直し、それでも断られたら（ログイン自体を断られた時も）そのプラグだけ止め、台帳に「ログイン失敗」と残して `onNotice` で知らせる（呼ぶ側が `event.<ハブ>.notice` で送る）。止めたプラグは `resume` まで送らない（`LOGIN_STOPPED`）。止めた状態の記録の置き場所は差し込み式（`stops`）。検査は、`keyKind: 'login'` と一緒か・`login.url` が https で `hosts` に入っているかを見る。
  - `secretBody`（任意）：各アプリの秘密欄へ書き込むプラグの設定。土台はこの設定のプラグの本文と見出しを台帳に残さず、送り直しは呼ぶ側が保管庫から作り直した本文（`refill`）でだけ行う（無ければ `NO_BODY` で送らない）。
  - `allowed` は、保管庫の読み方と止めた状態の記録を確かめるため、待つ形（Promise）にした。
- 規格書 第19章：`api.heavyworker.key.has`（Rhetoric Studio が、HeavyWorker に API キー・ログイン情報が預けてあるかを名前だけで問う。値は返さない）と、`api.rhetoricstudio.plug.host.add`（HeavyWorker で本人が承認した宛先を、Rhetoric Studio のプラグの宛先に 1 行足す。Rhetoric Studio #41 の受信エンドポイントと同じ形）を足した。
- 規格書 第20章：ログイン情報も同じ置き場所の書き方で、HeavyWorker 自身のプラグだけ `vault:名前` で読む、を足した。

## 2.6.0（2026-12-16）

- 対象のレーン：API（`api`）・AI（`ai`）・イベント（`event`）
- 規格書 第25章「外部のクラウドサービスへの出口（共通の土台とプラグ）」を足した（設計書「HUB. 以外の接続を断る」の決める点19・2026-12-16 の決定のうち、HUB. 本体の部分）。外部のクラウドサービスは、サービスごとに送信エンドポイントを作らず、共通の土台＋サービスごとのプラグの宣言でつなぐ。
  - 出口の共通の土台 `createOutbound`：送る前に `NOT_DECLARED`・`HUB_OFF`・`BAD_URL`・`HOST_NOT_ALLOWED`（https・宣言のホスト・パスの頭）・`BAD_ENVELOPE`・`NO_KEY` の順で確かめる。送るたびにエンベロープ（ホスト＋パスと方法だけ）を作って記録する。送り手が付けてきた認証の見出しは捨てる。やり直しは `attempts` とレーンの締め切りまで、`Retry-After`（秒・HTTP の日付）を守る。送り先の回しにはついて行かない。
  - 届かなかった物の台帳（差し込み式 `OutboundLedger`・暗号化は必須）と、API キーを入れ直した後の送り直し `resend`・`resendAll`。
  - 認証の型の一覧（`plug-auth.ts`）：`none`・`header`・`bearer`・`basic`・`google-sa`・`jwt-es256`・`vapid`・`oauth-refresh`。今の N.S Connection の `external` の宣言（`header:名前`・`google:範囲`・`apns`・`vapid`）は、そのまま読む。一覧に無い型は宣言を組む時に落とす。
  - Webhook の受信エンドポイント `createWebhookHandler`（`/lch/v1/hook/<プラグ名>`）と署名の型 `hmac-sha256`（GitHub など）・`svix`（Resend など）。Apple の Webhook の署名は公開の説明で確かめられず未確認のため、型を作らない。
  - 中継エンドポイント `openRelay`（`love-connect-hub/relay`。Node.js 専用）：https の中継（CONNECT を宣言のホスト名にだけ）と Web 以外の中継（宣言のホスト名と番号にだけ）。つなぐたびにエンベロープを 1 通記録する。
  - 配る前の検査 `checkPlugs`：形式・宛先・名前の重なり、認証の型と署名の型、https、API キーの置き場所、Webhook の受信エンドポイントのパスを見て、問題をすべて返す。
- 第20章：外部のクラウドサービスの API キーは、プラグの宣言に `env:名前` で書き、値は HeavyWorker が書き込む、と改めた（前は `ut:` を先に考えるとしていた。今の `ut:` の物はそのまま使ってよい）。iPhone・Android・Mac のアプリには外部サービスの API キーを置かない、を足した。
- `http.ts`：本文をバイト列のまま上限まで読む `readLimitedBytes` を足した（`readLimited` はこれを使う。動きは同じ）。

## 2.5.22（2026-12-16）

- 対象のレーン：（api）
- 規格書 第19章（文書だけの変更。コードは変えない）：`api.upbeater.run.request` の許可リストに、WORLD ruler. の常駐の再起動（`.upbeater/resident-restart.yml`）を足した。LOVE connect Commons. 0.3.19 §4-6 の道 B（G5）。生きているが働けない WORLD ruler. 本体を、Upbeater の Runner から止めてから起こし直すため。
  - `inputs` は値まで固定：`target` は `worldrulers` だけ、`force` は `true`／`false` だけ。ほかの常駐は WORLD ruler. が自分で起こす（道 A）ので、ここには載せない。
  - 再起動の結果の `event`（`event.worldrulers.resident.restarted`）は、受ける側がいないので足さない。

## 2.5.21（2026-12-16）

- 対象のレーン：（api）
- 第18章：招待の受け取り用のスコープ（`invite_accept`）と `email_sha256` クレームを足した。このスコープの付いた認可は必ずログインを通し、Google が確かめたメール（`email_verified`）がある時だけ、認可コードの交換で出すアクセストークンに正規化したメールの SHA-256 を足す（リフレッシュでは付けない・保存しない）。
- `createAppTokenServer`：アプリの登録の `scopes`・`invalid_scope`・`hooks.person` が `{ person, emailSha256 }` を返せる・`AuthorizeFlow.scope`。`AppTokenStore` の `issueCode` に `emailSha256`、`redeemCode` の答えに `emailSha256`。`createAppTokenClient.startAuthorization({ scope })`。
- 第19章：`record.account.app.code.issue`・`app.code.redeem` の `email_sha`、`person.provision`・`person.claim.check` の `email_sha` の正規化（Gmail の `.`・`+`）。

## 2.5.20（2026-12-15）

- 対象のレーン：キー（`key`）
- 規格書 第21章「送るたびの証明」（文書だけの変更。コードは変えない）：2 つの決まりを足した。
  - トークンの代わりの資格（ログイン状態の復帰トークンなど）で入り直す呼び出しは、その資格をトークンとみなして同じ文に署名する。サーバーは、その資格の端末が端末のキーに結び付いていれば、入り直す前に証明を確かめる。ログアウトには求めなくてよい。
  - 同じ呼び出しの中で証明を二度確かめない。本人確認で確かめた結果を後の処理に渡す。
  - 理由：PLEATS. で、結び付いたアプリの復帰トークンだけで（証明なしで）入り直せたこと、結び付け直しで同じ証明を 2 回確かめて `DEVICE_REPLAY` になり、アプリが端末のキーを捨てていたことが分かったため（2026-12-15。PLEATS-web の `docs/LOVE_connect_HUB_当てはめ_設計書.md` 第11章）。

## 2.5.19（2026-12-15）

- 対象のレーン：（api）
- 規格書 第19章（文書だけの変更。コードは変えない）：`api.upbeater.run.request`（出すのは `upbeater`、呼び手は `worldrulers` だけ）の行を足した。WORLD ruler. がマージの後に、Upbeater の手動実行（Mac の常駐の入れ替え `commons-component-update`）を起こすため。
  - 受ける組み合わせは、呼び手・リポジトリ・workflow・`inputs` の値まで固定の許可リストだけ。汎用の手動実行のエンドポイントにしない。
  - 返事は同じ HTTP で `{code, run?}`。実行の結果は返さない。

## 2.5.18（2026-12-13）

- 対象のレーン：（record）
- 規格書 第19章「配達の状態」（文書だけの変更。コードは変えない）：COMMONS. の配達の台帳に 3 つ目の状態 `failed`（配達の失敗）を足し、WORLD ruler. 設計書 5.78.2・5.78.6 の実装に合わせた。
  - 受け手が断り続ける記録（`400`・`401`・`403`・`413` など）は、6 回目で `failed` にして定期の送り直しから外す。届かない物（答えなし・`5xx` など）は今までどおり無期限に送り直す。
  - `failed` は見回りでの立て直し（1・2・4・8・16 時間、以後 24 時間）と、次の記録での立て直しで試し、届けば `pending` に戻して順番どおりに送る。記録・台帳の行は捨てない。
  - `begin` より先に後の記録を送らないこと、見回りでの突き合わせで受け手が持たない番号を `pending` に戻すことを書いた。
  - 理由：断りが無期限に続くと、1 日の書き込みが作業の数に比例して増え続けるため（2026-12-05 の WORLD ruler. の改訂。規格書が「失敗で止まる状態は作らない」のままで、実装と食い違っていた）。

## 2.5.17（2026-12-12）

- 対象のレーン：（record）
- 規格書 第19章（文書だけの変更。コードは変えない）：PLEATS. の「人材と Rhetoricアカウント」の本人の画面と招待の承諾のために、形式を 6 つ足した（2026-12-12 利用者の決定。RhetoricISM アカウントセンター設計書 §21）。
  - account ハブ：`record.account.person.profile`（Rhetoric番号と主・副のアドレス）・`record.account.google.primary`（主の入れ替え）。呼び手は `account`（画面の裏側）だけ。
  - PLEATS. のハブ（`pleats`）：`record.pleats.invitation.open`・`record.pleats.invitation.accept`・`record.pleats.invitation.decline`・`record.pleats.person.memberships`。呼び手は `account` だけ。

## 2.5.16（2026-12-11）

- 対象のレーン：（record）
- 規格書 第19章 account ハブの形式（文書だけの変更。コードは変えない）：新しい形式 `record.account.app.token.state` を足した（2026-12-11 利用者の指示。Rhetoric Studio が横断の閲覧・編集を、ログアウト・接続の解除の直後から閉じるため。Rhetoric Studio 設計書 4-2-1）。
  - 呼び手は `rhetoricstudio` だけ。本文 `{person, grant}`（第18章の部品で確かめたアクセストークンの `sub` と `gid`）、返事 `{code, state}`：`state` は `active`／`revoked`。
  - アクセストークンは台帳に残らないので、トークンやその SHA-256 ではなく接続の ID で引く。期限は呼び手がトークンの `exp` で確かめる。
  - 台帳には書かない（読むだけ）。実装は RhetoricISM のアカウントセンター（台帳の移行・account ハブ）。

## 2.5.15（2026-12-10）

- 対象のレーン：（record）
- 規格書 第19章 account ハブの形式（文書だけの変更。コードは変えない）：アカウントセンターで、ひもづけた Google をメールアドレスで見分けられるようにした（2026-12-10 利用者の指示。仕事用・自社用・個人用の Google を使い分けていて、いまどれでログインしているかが分からないため。RhetoricISM COMMONS.md §14 項 5・8-6 を改めた）。
  - `record.account.google.list` の返事の `items` に `email` を足した（Google が確かめた表示用のメール。無い時は `null`）。
  - 新しい形式 `record.account.google.email` を足した（呼び手は `account` だけ。本文 `{person, auth_sha, email}`、返事 `{code}`：`ok`／`not_found`／`no_person`／`bad_input`）。
  - メールは表示のためだけの値で、照合は今までどおり Google の識別子の SHA-256 だけ。メールは返事（一覧を除く）・記録・ログに出さない。
  - 実装は RhetoricISM のアカウントセンター（台帳の移行 010・account ハブ・画面の裏側）。

## 2.5.14（2026-12-09）

- 対象のレーン：（api）
- 規格書 第19章「使用量と知識の読み取り」（文書だけの変更。コードは変えない）：中継（`worldrulers`）は `commons_begin` で LIFElive の知識（`api.lifelive.commons.knowledge`）を読まず・同梱しないことにした（2026-12-09 利用者の決定「資産になっていなければ無意味。適切に保管されていなければトークンの浪費。一旦保管をやめる」。LIFElive の知識は約 2,700 件に対し閉じたのは 36 件で、毎回同梱した警告・記録は今の作業に関係しない物が多かった）。
  - 使用量（`api.lifelive.commons.usage`）の同梱は今までどおり。
  - 知識の形式・返事の形・上限は変えない。中継は `commons_read` の `context` で求められた時だけ呼ぶ。LIFElive の宣言・中継の許可表（`PEERS`）は変えない。
  - 実装は WORLD-rulers. の relay（設計書 5.78.4）。

## 2.5.13（2026-12-08）

- 対象のレーン：（record）
- 規格書 第19章（文書だけの変更。コードは変えない）：アカウントセンター（`account`）の形式を 3 つ足した。利用者の決定（2026-12-08。PLEATS. のログインをアカウントセンター経由にし、既存の社員の rhetoricアカウントを仮作成して、初回ログインで本登録にする）。
  - `record.account.person.provision`：呼び手は `pleats`（PLEATS. のサーバー）だけ。本文 `{email_sha}`、返事 `{code, id}`。同じメールなら同じ人の ID。メールそのものはエンベロープに入れない。
  - `record.account.person.claim.check`・`record.account.person.claim`：呼び手は `account`（画面の裏側）だけ。Google が確かめたメールの SHA-256 が仮作成と一致し、利用規約に同意した時だけ、その Google を結んで本登録にする（人の ID は変わらない）。一致しなければ結ばない。
  - メールの SHA-256 は `google-email-v1` の改行 メール（前後の空白を除き小文字にしたもの）。仮作成の間だけ台帳に置き、本登録で消す。正本は RhetoricISM `docs/account-center/設計書.md` §19。

## 2.5.12（2026-12-08）

- 対象のレーン：全レーン
- 規格書 第24章を新設（文書だけの変更。コードは変えない）：PR の自動マージを全アプリ・全セッションの決まりにした（利用者の指示。恒久指示 P23・P24）。特定のレーンではなく、すべてのアプリの開発の流れにかかるため、対象を全レーンにした。
  - マージしてよい条件：下書きでない・WORLD ruler. の release の承認が承認済み・マージする head の SHA で `test_run` が通っている・その SHA を渡してマージする・衝突が無い。どの道（WORLD ruler. の `gh`・Upbeater の自動マージ・人）でも同じ。
  - PR を作った担当は、下書きで作って試験を通し、準備完了にしたら間を置かずに Upbeater の自動マージの予約を確かめ、release の承認を依頼する（`steps` にマージで動く公開を含める）。報告は【Workマージ待ち】。
  - 取り消しは下書きに戻す（正式）・`cancel_auto_merge`。下書き・試し・フォーク・知らない人の PR は対象外。GitHub の `--auto` と `.github/workflows` は使わない。
  - 現行の Upbeater の自動の予約（最後のコミットから 30 分でマージし、承認と試験を確かめない）との食い違いと、Upbeater 側で直す点を注記した。
  - 第22章の「ツール・アプリごとの約束」に、PR・予約・承認の依頼へ同じ作業 ID を添える行を足し、冒頭に第24章への案内を足した。

## 2.5.11（2026-12-07）

- 対象のレーン：（event）
- 規格書 第19章（文書だけの変更。コードは変えない）：「アプリ同士のつなぎの実例」に、`worldrulers` → `heavyworker` の `event.worldrulers.task.ended`（作業の終わりの知らせ）の 1 行を足した。WORLD-rulers.（#203）と HeavyWorker（#163）で実装済みの形を、実装を読んで合わせた。既存の形式・項目は変えない。
  - 本文 `{task, origin, title, reason, at}`、エンベロープ `v: 2`・`c: 1`・`id` ＝ `<作業 ID>_e<at>`・`tk` ＝ 作業 ID、署名は必須（会社ごとの 1 本のキー。値は書かない）。
  - Service binding の内部の住所だけで送り、公開のアドレスでは送らず・受けない。1 回だけ送り、送れなくても作業の終了は止めない。
  - 知らせは起動の通知だけで、タブを閉じるかは WORLD ruler. への問い合わせの答えで決める（偽物・送り直しでは閉じない）。予備は 2 分ごとの問い合わせ。

## 2.5.10（2026-12-06）

- 対象のレーン：（api）（event）
- 規格書 第18章・第19章（文書だけの変更。コードは変えない）：利用者が承認した「案 A」（2026-12-06）を書いた。ChottoMatte の収集ツール（Pixel 10a の Termux）の監視を Pixel のハートビートに移すため、会社の署名シークレットを端末に置かずに、運用者の端末から受け取る形を決めた。
  - 第18章に節「運用者の端末（常駐の道具）からの受け取り：端末専用トークン」を足した。認める条件（運用者が持つ端末・端末ごとに 1 本で乱数 32 バイト以上・取り消せる・会社の署名シークレットは持たない・送れる内容はサーバーが許可表で限る）、受けるサーバーの決まり（SHA-256 だけを持ち、定数時間で比べ、中身をサーバーとして扱う。ハートビートは報告・通知にしない）、トークンの預かり（HeavyWorker の保管庫）、禁止（会社の署名シークレットを端末に置く・トークンをリポジトリ・ログ・チャットに書く・アプリで使う）を書いた。
  - 第19章の宣言の写しに、`chottomatte` の収集ツールは端末専用トークンで `worldrulers` の中継に送り、中継が扱う旨を足した（正本は WORLD ruler. 設計書 9.6。中継の担当が書く）。既存の形式・項目は変えない。

## 2.5.9（2026-12-06）

- 対象のレーン：（api）
- 規格書 第19章（文書だけの変更。コードは変えない）：「使用量と知識の読み取り（`commons_begin` の答えに同梱する）」を足した。中継の `commons_begin` が「HUB 規格に読み取りの形が無いため未同梱」と返していた物を、LIFElive から読めるようにする。既存の形式・項目は変えない。
  - `api.lifelive.commons.usage`（本文 `{}`）：`get_usage` から `level`・`advice`（200 字まで）・`seven_day`・`five_hour`（`used_percent`・`resets_at_jst`）・`pace` の要点（`status`・`daily_budget_percent`・`projected_at_reset_percent`・`deadline_jst`）・`stale` だけ。返事は 600 字まで。
  - `api.lifelive.commons.knowledge`（本文 `{topic}`）：未解決の予兆・事故 `alerts` 5 件と、`topic` に前方一致する未解決の知識 `items` 5 件。1 件は `{id, topic, kind, title, body, last_seen}`、`body` は先頭 120 字。返事は 3,000 字まで、外した数は `more`。字数は Unicode のコードポイントで数える。
  - 出すのは `lifelive`、呼び手は `worldrulers` だけ（ほかは `{code: "forbidden"}`）。形の誤りは `{code: "bad_input"}`。エンベロープは `v: 2`・`tk` 付き・`c: 1`、署名は必須。Service binding で `lifelive-api` の `POST /hub`。
  - 中継は 2 つを同時に呼び、それぞれ 2 秒まで待つ。読めなければ項目を入れず「読み取れなかったため未同梱」と返し、`commons_begin` を失敗させない。記録ではないので配達の台帳に載せない。

## 2.5.8（2026-12-05）

- 対象のレーン：（api）（record）（event）
- 規格書 第19章（文書だけの変更。コードは変えない）：「COMMONS. の記録の配達（AI 接続の一本化）」を足した（利用者の決定 2026-12-05、LIFElive 記録 2150・2153・2155・2156。名前は WORLD ruler. 設計書 5.78 の確定（記録 2167）に合わせた）。
  - 記録の番号（重複防止の番号）は作業 ID ＋通し番号。エンベロープの新しい項目は作らず、`tk`（作業 ID）・`sq`（通し番号。begin は 1、note は AI が渡す 2 以上、end は付けない）・`id`＝`seqId(作業 ID, 通し番号)`（end は `<作業 ID>_end`）に載せる。送り直しは同じ番号でエンベロープを作り直し、`at` と `sig` だけ付け直す。
  - 受け手は `co`・`id` を一意のキーにして同じ番号を 1 件にし、`{code: "accepted"}`／`{code: "duplicate"}`（受付済み（重複））を返す。`409 DUPLICATE` も重複と同じに扱う。署名は必須。
  - 配達の状態は `pending`（未配達）・`delivered`（配達済み）の 2 つ。受け手の答えは別の列 `res`（`accepted`・`duplicate`・`refused:理由`）。中継が送り先ごとの配達の台帳を持つ。4xx も `pending` のまま送り直す。送り直しは 1・2・4・8・16・30 分、以後 30 分ごと。記録は捨てない。
  - 送り先は WORLD ruler.（中継の中）と LIFElive（Service binding で `lifelive-api`）。形式は `record.worldrulers.commons.begin`・`note`・`end`、本文 `{tool, kind, accepted_at, data, verdict?}`（`verdict` は WORLD ruler. の判定。報告を含む `note` と `end` は判定の後に LIFElive へ送り、`<作業 ID>_end` は受け付けた 1 回だけ）。突き合わせの `api.lifelive.commons.received` と移行完了の知らせ `event.worldrulers.commons.migrated` を足した。

## 2.5.7（2026-12-05）

- 対象のレーン：（api）（record）（event）
- 規格書 第19章（文書だけの変更。コードは変えない）：MCP 接続の許可・本人確認の 3 つの形式（`api.worldrulers.approval.request`・`api.worldrulers.approval.state`・`record.account.person.find`）の呼び手に、`hisohiso`・`lifelive`・`rhetoricstudio`・`worldorder` を足した（利用者の決定 2026-12-05：Google ログイン → 本人照合 → Face ID 承認）。ハブ ID の綴りは各アプリの main のコードで確かめた（HisoHiso `connector/src/commons/hub.ts`・LIFElive `api/src/commons/hub.ts`・Rhetoric Studio `connector/src/hub.js`・WORLD order. `connector/src/hub.js`）。WORLD order. の提案（`docs/提案_HUB規格書第19章_worldorder.md`）を取り込んだ。
- アプリ同士のつなぎの実例に、共通の知らせ `event.<出す側のハブ ID>.notice`（受ける側 `worldrulers`）を足した。出す側に `chottomatte`（ChottoMatte `tools/hub/notice.mjs`。収集の監視の止まり・回復）を含む。
- 中継の許可表（WORLD ruler. `relay/src/hubgate.ts`）とアカウントセンターの `CALLERS`（RhetoricISM）も同じ並びで直す（別の作業）。

## 2.5.6（2026-12-04）

- 対象のレーン：（api）（record）
- 規格書 第19章（文書だけの変更。コードは変えない）：MCP 接続の許可・本人確認の 3 つの形式（`api.worldrulers.approval.request`・`api.worldrulers.approval.state`・`record.account.person.find`）の呼び手に、`summitplace` を足した。main に入ったハブのコード（SummitPlace. `server/src/commons/hub.ts`）が 3 つの形式を宣言し、署名のキー `HUB_KEY_LOVERHETORIC` を公開のたびに渡している。中継の許可表（WORLD ruler. 設計書 5.62）とアカウントセンターの `CALLERS`（設計書 §16-3）も同じ並びで直す。

## 2.5.5（2026-12-04）

- 対象のレーン：（record）
- 規格書 第19章（文書だけの変更。コードは変えない）：アカウントセンターで、1 つの LOVE rhetoric ID に 2 つ目の Google を足す・外すための形式を 4 つ足した（利用者の指示 2026-12-04。RhetoricISM COMMONS.md §14 項 5・7・8）。出すのは `account`、呼べるのはアカウントセンターの画面の裏側（`by` ＝ `account`）だけ。
  - `record.account.google.list`（一覧。Google の SHA-256 は返さない）・`record.account.google.add.begin`／`add.complete`（ログインした状態で始め、2 つ目の Google の確認の後に終える。2 つまで・別の ID に重ねない・5 分で期限切れ）・`record.account.google.remove`（残す側の Google の確認の後。最後の 1 つは外せない）。
  - account の行の数の説明を 19 行に直した（前の Versionの `ledger.export` を数えていなかった）。

## 2.5.4（2026-12-04）

- 対象のレーン：（event）
- 規格書 第19章（文書だけの変更。コードは変えない）：アプリ同士のつなぎの実例に `event.rhetoricstudio.app.changed`（出す側 `rhetoricstudio`、受ける側 `lifelive`）を足した。Rhetoric Studio の台帳のアプリの全一覧を運び、LIFElive がアプリ名の写しを自動で合わせる（LIFElive が独自に台帳を読みに行く道は作らない）。

## 2.5.3（2026-12-03）

- 対象のレーン：（api）（record）
- 規格書 第19章（文書だけの変更。コードは変えない）：MCP 接続の許可・本人確認の 3 つの形式（`api.worldrulers.approval.request`・`api.worldrulers.approval.state`・`record.account.person.find`）の呼び手に、`devdiver`（`approval.request` は既存）・`upbeater`・`warphole`・`materialmint` を足した。どれも、main に入ったハブのコードが 3 つの形式を宣言し、署名のキーが置かれている。中継の許可表（WORLD ruler. 設計書 5.62）とアカウントセンターの `CALLERS` も同じ並びで直す。

## 2.5.2（2026-12-03）

- 対象のレーン：（api）（record）
- 規格書 第19章（文書だけの変更。コードは変えない）：全アプリ移植に合わせて、HeavyWorker だけに書いていた MCP 接続の許可・本人確認の形式を、全アプリ共通として書き直した（利用者の決定 2026-12-03）。
  - 「外とのつなぎ方」の MCP のアドレスを、登録済みの 11 アプリ（`worldruler`・`heavyworker`・`lifelive`・`devdiver`・`upbeater`・`worldorder`・`rhetoricstudio`・`hisohiso`・`materialmint`・`summitplace`・`warphole`）の一覧と、一覧に無い道は渡さない決まりにした。
  - MCP 接続の許可・本人確認の共通の決まりを足した：`approval.request`（`permission` だけ）・`approval.state`・`person.find` の 3 つの形式、`return_to` の戻り先は一覧のアドレスだけ、呼び手の追加は宣言とキーの準備が済んだ時だけ。形式・本文・返事は変えない。

## 2.5.1（2026-12-03）

- 対象のレーン：（api）（record）
- 規格書 第19章（文書だけの変更。コードは変えない）：全アプリ移植の第 1 弾（HeavyWorker）に合わせて、利用者の決定（2026-12-03）を書いた。
  - `api.worldrulers.approval.request`（出すのは `worldrulers`）の行を足し、呼び手に `devdiver`（既存）と `heavyworker`（`kind` は `permission`。Face ID の承認を MCP の接続の許可に使う）を書いた。
  - 新しい形式 `api.worldrulers.approval.state`（出すのは `worldrulers`）を足した。本文 `{id}`（依頼の返事の承認の id）、返事 `b = {state}`（`pending`／`approved`／`denied`／`gone`）。依頼したハブと同じハブだけが問え、違えば `gone`。
  - `record.account.person.find` の呼び手に `heavyworker` を足した（MCP の接続の認可で、Google の確認が通った直後に登録済みの本人かを問う。人は作らない）。
  - HeavyWorker が呼ぶ形式は上の 3 つ。2 番目の要素がほかのハブなので、この章の決まりどおり出すハブの行の呼び手に書き、HeavyWorker の `emits` には入れない（呼ぶ形式として分けて書く）と書いた。
  - 「外とのつなぎ方」に MCP のアドレスを書いた：ホスト 1 つ `https://mcp.loverhetoric.com` の下に、パスでアプリを分ける（第 1 弾は `/heavyworker` と `/worldruler`）。
- Upbeater の検査 `.upbeater/check.yml` を足した（`npm ci` と `npm run check`）。マージの前に、PR の先頭のコミットで検査が通ることを確かめるため。
- 第19章の正本の決まりで前の Versionから入っていた `record.account.ledger.export`（#37）も、この Versionに含む。

## 2.5.0（2026-12-03）

- 対象のレーン：全レーン
- **受信エンドポイントに「署名を必須にする」設定 `requireSignature` を足した**（規格書 第12章・第19章）。true のとき、機密の区分にかかわらず署名の無いエンベロープを、キーを探す前に `SIGNATURE_REQUIRED` で断る。既定は false（これまでどおり、署名が必須なのは機密以上だけ）。
- 台帳を扱うハブ（`account` など）は `requireSignature: true` にする、と規格書に書いた。呼び手の許可表は `by` の申告を見るだけなので、署名の無い区分 1 のエンベロープでは `by` を偽って台帳まで届いてしまうため。
- テスト：TypeScript 189 件（今回 2 件を追加）。Swift・Kotlin は受信エンドポイントを持たないので変更なし。

## 2.4.0（2026-12-02）

- 対象のレーン：全レーン
- **アプリ向けのトークン（OAuth 2.0＋PKCE）を、共通の部品にした**（規格書 第9章・第18章）。**新しいアプリがログイン・アプリ向けのトークンを持つときは、必ずこの部品を使う。独自に作らない**を、規格書の冒頭と第18章に書いた。
  - 出す側 `createAppTokenServer`（`oauth.ts`）：認可・トークン・失効・公開キー・メタデータの 5 つ。PKCE は S256 だけ・戻り先は完全一致・コードは一度きり（試した時点で使い終わり。再利用は接続を失効）・リフレッシュは入れ替え＋再利用で接続ごと失効・応答は no-store・応答に `iss`（RFC 9207）・同じ項目の重複は断る。ログインの方法は `hooks`、保存先は `AppTokenStore` で差し替える（特定のアプリには依存しない）
  - ES256 の署名・公開キーの一覧・前のキーの入れ替え（`oauth-jwt.ts`）。アクセストークンは RFC 9068 の形（`typ: at+jwt`・`client_id`・`jti`・接続の ID `gid`）
  - 台帳の形 `AppTokenStore` と、決まりの見本 `createMemoryAppTokenStore`（`oauth-store.ts`）
  - アプリ側のクライアント `createAppTokenClient`（`oauth-client.ts`）：PKCE・`state`・`iss` の確かめ・リフレッシュは同時に 1 本だけ・新しい値を先に保存・`invalid_grant` ならログインからやり直し
  - 出したトークンを第18章の `createTokenVerifier` が受け取ることを、試験で常に確かめる
- 規格書 第18章を実装に合わせて書き直した（アプリの登録の形・認可の要求・トークンの要求・クレーム・数の範囲・メタデータなど、これまで書いていなかった決まりを足した）。
  - Swift 実装 `HubOAuthClient`（actor。Keychain を使う置き場所・`ASWebAuthenticationSession` を使うブラウザ）と、Kotlin 実装 `OAuthClient`（Android Keystore を使う置き場所・ブラウザは差し込み）を追加。TypeScript と同じ動き
  - 署名の互換：アカウントセンターが自前で持っていたエンベロープの署名と、HUB. の `signEnvelope`・`verifyEnvelope` が、同じ入力から同じ署名を作ることを、固定の値で確かめた（`test/envelope-compat.test.ts`）
- 相互の確認：Swift・Kotlin のクライアントが、本物の出す側（`createAppTokenServer`）とつながることを確かめた（ログイン・期限の取り直し・再利用の検知・`signOut`。`swift/Interop/oauth-server.ts`）
- account ハブの形式 6 つ（第19章）の許可表への登録を、利用者が承認した（2026-12-02）。実施は account ハブの再公開と同時（別の承認）。
- 規格書 第19章（文書だけの変更。コードは変えない）：account ハブの呼び手を、RhetoricISM の許可表（`account-center/hub/account-hub.ts` の `CALLERS`）に合わせた。`record.account.person.find` に `worldrulers` を足し、`device.register`・`check`・`remove`・`list` を `worldrulers`（COMMONS. の中継）とアカウントセンターの画面の裏側に直し、`device.list` の返事の形を書いた。許可表に無い送り手は署名が合っても `forbidden`、`app.touch` はアプリごとの登録まで誰も呼べないことも書いた。
- テスト：TypeScript 187 件（今回 39 件を追加）、Swift 40 件（うち 3 件は相互の確認で、出す側があるときだけ）、Kotlin 27 件（今回 12 件を追加。うち 2 件は相互の確認）。

## 2.3.0（2026-12-02）

- 対象のレーン：レコード（`record`）
- **アプリ向けのトークンを出すエンドポイントを規格にした**（規格書 第18章「アプリ向けのトークンを出すエンドポイント（OAuth 2.0）」）。OAuth 2.0 の認可コード＋PKCE（S256 だけ）・公開クライアント・戻り先の完全一致・ES256 の JWT（最長 1 時間）・リフレッシュは使うたびに入れ替え＋再利用で接続ごと失効・保存は SHA-256 だけ・数の上限なし。独自のトークンの出し方を作らず、第18章の `createTokenVerifier` が受け取る形に揃える。
- account ハブの形式 6 つ（`record.account.app.code.issue`・`app.code.redeem`・`app.token.refresh`・`app.token.revoke`・`person.grants`・`person.grant.revoke`）を第19章に書き写した。`record.account.app.touch` の「20 まで」と `limit` を外した（使ったアプリの数に上限なし）。
- 許可表への登録は承認の後。コードの部品化（出す側の共通部品）は次の Versionで行う。
- テストは変更なし（文書のみ）。

## 2.2.0（2026-11-18）

- 対象のレーン：ストリーミング（`stream`）・メディア（`media`）
- 映像・音声のリアルタイム通信（第23章）の Swift 実装（`Rtc.swift`）と Kotlin 実装（`Rtc.kt`）を追加。連絡の署名と確かめ・SDP の確かめと並べ替え・送る量の上限・遠隔支援の信号と許可の確かめ・張り替えの決まりを、TypeScript 実装と同じ決まりで持つ。
- 相互の確認：TypeScript が署名したサンプル（`test/vectors/rtc.json`。改行・引用符・日本語・制御文字を含む SDP と、遠隔操作の許可）を、Swift・Kotlin が同じ文に直して確かめた。
- テスト：TypeScript 144 件、Swift 26 件、Kotlin 15 件。

## 2.1.0（2026-11-18）

- 対象のレーン：ストリーミング（`stream`）・メディア（`media`）
- **映像・音声のリアルタイム通信を規格にした**（規格書 第23章）。WEB 会議と遠隔支援（リモートアシスタント）に使う。WARPHOLE.（iPhone から Mac を操作するアプリ）で実際に動いている作りを、共通の決まりにした。エンベロープの形は変えない。
  - 映像・音声は端末どうしで直接送り（WebRTC）、直接つながらないときだけ中継（Cloudflare Realtime の TURN。期限 24 時間の許可を、部屋に入った人にだけ渡す）を通す。部屋とサーバーは映像を通さない
  - つなぐための連絡は、端末のキー（第21章）で署名する。SDP（暗号のキーの指紋）ごと署名するので、部屋や中継が割り込めない（`signRtc`・`createRtcVerifier`・`sdpProblem`）
  - 経路の張り替え（切れかけたらすぐ・5 秒ごと・20 秒で終える。回線が変わったら切れる前に。`createRestartPolicy`）
  - 映像は HEVC → H.264 High → VP9 → AV1 → VP8 の順（`preferVideoCodecs`）。音声は Opus に欠けの補いと無音の省略（`tuneOpus`）
  - 用途（画面・カメラ）と回線（Wi-Fi・モバイル回線）ごとの送る量の上限（`rtcBudget`）
  - 操作の 2 本の道（確実な `ctl`・欠けたら捨てる `mv`）と信号の確かめ（`checkAssistSignal`。遠隔支援ではパスワードを打たせない）
  - **遠隔操作は、支援される本人が承認のキー（生体認証）で許したときだけ**。範囲（見る・指し示す・操作する）と期限（最長 30 分）つき（`verifyControlGrant`）
  - 計測の形（`summarizeRtcStats`）
  - 部屋の中核（`createRtcRoom`）と、Cloudflare の部屋（`LchRtcRoomObject`・`rtcRoomRequest`・`cloudflareTurn`）
- 次のフェーズ：5 人以上の会議（SFU と SFrame）、Swift 実装・Kotlin 実装、PLEATS. の画面。
- テスト：TypeScript 143 件。

## 2.0.0（2026-11-18）

- 対象のレーン：全レーン
- **規格バージョン 2：作業 ID を全アプリ・全ツールの基本の決まりにした**（規格書 第22章）。作業ひとつひとつに付ける番号（`w-` ＋ 英数字 8 文字）を、ツール・アプリのあいだで相互に分け合う。先に出した方を、もう片方が引用する。今後のアプリは、この規格を基盤として作る。
  - エンベロープ・ドラフトに `tk`（作業 ID）を足した。署名は `tk` も守る（付け替え・取り外しは通らない）
  - 受信エンドポイント・サーバーはバージョン 1 とバージョン 2 の両方を受け付ける。送信クライアントは、作業 ID を付けるときだけバージョン 2 のエンベロープを作り、付けないときはバージョン 1 のまま送る（バージョン 1 だけの受信エンドポイントにも、これまでどおり届く）。バージョン 1 のエンベロープに `tk` があれば拒否する
  - 作業 ID の記録帳 `createTaskBook`（`task.ts`）：発行・引用・知らない ID の引き受け・終わった ID を断る・終了の宣言。放置で終わらせ・消すことはせず、消すのは終了を宣言して 7 日たった物だけ
  - Swift 実装 `Draft(task:)`、Kotlin 実装 `Draft(task = …)`。作業 ID を付けるとバージョン 2 のドラフトになる
  - 相互の確認の受信エンドポイント（`swift/Interop/server.ts`）が作業 ID を返すようにし、Swift・Kotlin の送信クライアントから本物の受信エンドポイントまで作業 ID が届くことを確かめた
- テスト：TypeScript 131 件、Swift 20 件（相互の確認を含む）、Kotlin 9 件（相互の確認を含む）。

## 1.11.0（2026-11-18）

- 対象のレーン：キー（`key`）
- iPhone・iPad・Mac の App Attest を確かめる部品を追加（規格書 第21章）。Apple の本物の端末の上の、許したアプリが端末のキーを登録していることを、サーバーが確かめる（`verifyAppleAppAttest`）。改造したアプリ・偽のアプリ・シミュレーターからの登録は通らない。
  - 証明書チェーンを Apple App Attestation Root CA（公開キーの SHA-256 で固定）までたどり、nonce・キーの ID・アプリ（チーム ID.バンドル ID）・使った回数・本番か開発用かを確かめる。外部部品は入れず、Web Crypto と小さな CBOR の読み取り（`cbor.ts`）だけで書いた
  - clientDataHash に会社・本人・使い道・端末の公開キーを入れ、証明を別の登録に使い回せないようにした（`appAttestClientDataHash`）
  - キーの証明の決まり `createAttestationCheck`：Android と Apple を `att.platform` で振り分け、承認のキーは既定で証明を必須にする
  - 証明書の読み取りを `x509.ts` に分け、Android と Apple で共通にした
  - 登録の本文の上限を 4KB から 16KB に広げた（キーの証明書チェーン・App Attest の証明が 4KB を超えるため）
  - Swift 実装：`HubAppAttest.attestation`（App Attest のキーを作り、証明を受け取る）、`HubUserClient.enroll` の `attestation`、`hubAppAttestClientDataHash`
- テスト：TypeScript 123 件、Swift 19 件（2 件は本物の受信エンドポイントがあるときだけ）。

## 1.10.0（2026-11-18）

- 対象のレーン：キー（`key`）
- Android のキーの証明書（Key Attestation）を確かめる部品を追加（規格書 第21章）。アプリの申告を信じずに、キーが端末のセキュアハードウェア（TEE・StrongBox）の中で作られ、承認のキーが使うたびに強い生体認証を求めることを、サーバーが確かめる（`verifyAndroidAttestation`）。
  - 証明書チェーンを Google のルート証明書（RSA 4096・ECDSA P-384「Key Attestation CA1」。公開キーの SHA-256 で固定）までたどり、有効期間・取り消し・公開キーの一致・チャレンジ・キーの性質・起動の検査・作ったアプリを確かめる。外部部品は入れず、Web Crypto と小さな DER の読み取り（`asn1.ts`）だけで書いた
  - 登録エンドポイントに `attest` を追加。通らなければ `PAIR_ATTEST` で断り、ペアリングコードは使わない
  - Kotlin 実装：キーを作るときのチャレンジ（`attestationChallenge`）と、キーの証明書チェーンの取り出し（`attestationChain`）。`enroll` は Android Keystore のキーならチェーンを添える
- Android の模擬端末（Android 17）で、Kotlin 実装が作った本物のキーの証明書チェーンを TypeScript の部品で読み、チェーンの署名・公開キー・チャレンジ・キーの記述（KeyMint 400）を正しく読めることを確かめた（模擬端末のキーはソフトウェアのキーなので、狙いどおり断る）。
- テスト：TypeScript 115 件、Kotlin 8 件 ＋ 端末の上の試験 1 件。

## 1.9.0（2026-11-18）

- 対象のレーン：全レーン
- 台数をまたぐ重複の記憶を追加（規格書 第16章・バージョン 2 の計画 A の 1）。受信エンドポイント・利用者向けエンドポイントの `dedupe` と、端末の確認の `nonces` に、答えを待つ形の記憶（`SharedDedupe`）を渡せるようにした。
- Cloudflare Durable Objects に置く部品を `adapters/cloudflare/dedupe.ts` に追加（`LchDedupeObject`・`createDurableDedupe`）。会社ごとに 1 つの Durable Object が 1 件ずつ答えるので、別々の台に同時に送られても同じ番号は 1 回だけ通る。問い合わせられないときは通さない。
- 置き場所を使った重複の確かめ `storageFirst`（窓を過ぎた記憶を古い順に少しずつ消す）。
- テスト 109 件。

## 1.8.0（2026-11-18）

- 対象のレーン：キー（`key`）
- 端末のキーを追加（規格書 第21章）。WARPHOLE.（iPhone から Mac を操作するアプリ）の「端末の中の取り出せないキー」「使い捨てのペアリングコードによるペアリング」「Face ID による承認」を、利用者向けエンドポイントに取り入れた。バージョン 2 の計画 B（DPoP と同じ考え方）の 1 つ目。
  - 端末のキーは ECDSA P-256。iPhone・iPad・Mac は Secure Enclave、Web は取り出せない CryptoKey。秘密の部分は端末の外へ出さない。エンベロープの署名・暗号化には使わない（第18章のとおり）
  - 端末の登録：ログインのトークン ＋ 別の画面に出した使い捨てのペアリングコード（5 分・1 回だけ）＋ キーを持っている証明（`createDeviceEnrollment`・`issuePairingCode`）
  - 送るたびの証明（`lch-device` 見出し）：トークン・本文・エンドポイントに結び付けた署名。時刻は前後 2 分、使い捨ての番号は 5 分覚える（`createDeviceVerifier`）。利用者向けエンドポイントに `device` を渡すと、トークンを盗まれても別の端末からは送れない
  - 承認の証明：承認のキー（署名のたびに生体認証）でエンベロープの中身に署名する（`signApproval`・`verifyApproval`）。AI やサーバーは作れない
  - アプリ側：`createUserClient` の `device`・`createWebDeviceKey`、Swift 実装の `SecureEnclaveDeviceKey`・`HubUserClient(device:)`・`HubUserClient.enroll`
- 生体認証を端末ごとに決めた：iPhone・iPad は Face ID・Touch ID、Mac は Touch ID（Secure Enclave の `.biometryCurrentSet`）、Android はクラス 3（強い）の生体認証（指紋・顔・虹彩。Keystore の `AUTH_BIOMETRIC_STRONG`）。どれも PIN・パスコードでは代われず、登録し直すと承認のキーは使えなくなる。
- Kotlin 実装（`kotlin/`。Android 11 以上・外部部品なし）を追加：ドラフト・送信クライアント（Swift 実装と同じ動き）・Android Keystore の端末のキー（StrongBox があればそこ）・`BiometricPrompt` での承認の署名。
- Swift 実装に、Face ID・Touch ID の画面に理由を出す承認の署名（`signWithBiometry`）と、承認の文（`hubApprovalMessage`）を追加。
- 相互の確認：Swift（CryptoKit）と Kotlin（Java の標準）の端末のキーの署名を、TypeScript（Web Crypto）の受信エンドポイントが確かめた。
- テスト：TypeScript 105 件、Swift 18 件、Kotlin 8 件（相互の確認を含む）。

## 1.7.0（2026-11-14）

- 対象のレーン：ストリーミング（`stream`）・同期（`sync`）・API（`api`）・AI（`ai`）・レコード（`record`）・イベント（`event`）・メディア（`media`）
- Swift 実装のアプリ側の送信クライアントを追加（`swift/`。iPhone・iPad・Mac 用、外部部品なし）。ドラフトの検査・同じ番号でのやり直し・期限切れのときだけのトークンの取り直しを、TypeScript 実装と同じ動きにした。
- 本物の受信エンドポイント（TypeScript）と Swift 実装が話せるかの相互の確認を追加（`swift/Interop/`）。
- Swift のテスト 14 件（相互の確認 1 件を含む）。

## 1.6.0（2026-11-14）

- 対象のレーン：キー（`key`）
- キーの置き場所を追加（規格書 第20章）。参照は env:（サーバーのシークレット）と ut:（UnderTalk の代理実行）の 2 種類だけ。署名用・暗号化用のキーは env: だけに置く。
- 会社ごとのキーのローテーションに対応：先頭のキーで署名・暗号化し、ローテーションの途中のキーでも確かめる・開ける（受信エンドポイントと readBody がキーのリストを受け付ける）。
- 代理実行のインターフェースの形（KeyBroker）と、UnderTalk につなぐサンプルを追加。
- テストを 99 件に拡充。

## 1.5.0（2026-11-14）

- 対象のレーン：全レーン
- ハブのつなぎ方を追加（規格書 第19章）。形式の名前は「レーン名.ハブID.名前」。許可リストは各ハブの定義書の宣言（出す・受け取る・利用者に開く）からサーバーが組み立てる。
- ハブ同士の連動を 2 種類に整理：一緒に成り立つ連動は相手のハブの動作を呼ぶ、後から起きてよい連動はイベントで知らせる。
- 第18章に、自前のセッションのトークンを使うアプリ（N.S Connection）の扱いを追記。
- テストを 92 件に拡充。

## 1.4.0（2026-11-14）

- 対象のレーン：全レーン
- 利用者向けエンドポイント（本人確認）を追加（規格書 第18章）。アプリには署名用・暗号化用のキーを持たせず、ログインのトークンで本人を確かめてから、サーバーが会社・送り手・時刻を付けて署名・暗号化する。
- トークンの検査を追加：ES256・RS256（公開キーの一覧）と HS256。none・方式の取り違え・長すぎる有効期間を拒否する。
- アプリ側の送信クライアントを追加：期限切れのときだけトークンを取り直して送り直す。
- テストを 90 件に拡充。

## 1.3.0（2026-11-10）

- 対象のレーン：全レーン
- トランスポートを追加：HTTP の受信エンドポイント・送信クライアント、WebSocket トランスポート。標準の Request／Response／WebSocket だけで、Cloudflare Workers・Node.js・ブラウザで動く。
- 拒否の理由ごとの HTTP の状態番号を決めた（受け取り済みは届いたとみなす）。
- Cloudflare Workers のサンプル（examples/worker.ts）を追加。
- テストを 75 件に拡充。

## 1.2.0（2026-11-10）

- 対象のレーン：ストリーミング（`stream`）・同期（`sync`）・API（`api`）・AI（`ai`）
- 残り4レーンの部品を追加：ストリーミングの並べ直し、同期のバージョンの照合と項目ごとのまとめ、API の再試行、AI の逐次受け取り。
- 続き物の番号（まとまり番号_順番）を共通の部品にした。
- テストを 63 件に拡充。

## 1.1.0（2026-11-08）

- 対象のレーン：全レーン
- 送信クライアント・受信エンドポイントを追加（全レーン共通）。受信エンドポイントは長さ → 形 → 時刻 → 署名 → 重複の順に検査し、重複の記録は署名の確認後だけに残す。
- レコードの一括（分割・件数とハッシュの照合）と、メディアの分割・組み立て（1 MiB ずつ、ハッシュの照合）を追加。
- 形式の名前は、エンベロープのレーン名で始めることを必須にした。
- テストを 46 件に拡充。

## 1.0.0（2026-11-06）

- 対象のレーン：全レーン
- 規格書 バージョン 1 を作成（8 本のレーン、共通のエンベロープ、機密性・レスポンス・速度・軽さの決まり）。
- コアライブラリを追加：エンベロープの検査、署名（HMAC-SHA256）、暗号化（AES-256-GCM）、ハッシュの照合、重複防止、処理の順番。
- テスト 25 件を追加。

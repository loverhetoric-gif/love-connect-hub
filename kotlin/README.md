# LoveConnectHub（Kotlin・Android）

LOVE connect HUB のアプリ側の部品（Android 11 以上）。規格書 第18章「利用者向けエンドポイント」と第21章「端末のキー」を、`src/user.ts`・`swift/` と同じ動きで作ったもの。外部部品なし（Android の標準の機能だけ）。

- アプリは署名用・暗号化用のキーを持たない。ログインのトークンだけを付けて「ドラフト」を送る
- 端末のキーは Android Keystore（StrongBox があればそこ）。秘密の部分は Keystore の外へ出ない
- 承認のキーは、署名のたびにクラス 3（強い）の生体認証（指紋・顔・虹彩）を求める。PIN・パターンでは代われない

## 使い方

```kotlin
// キーは本当に無いときだけ作る（作り直すと登録が外れる）
val key = AndroidKeystoreDeviceKey.loadOrCreate("lch-device", use = "device")
// 別の画面の QR で受け取った使い捨てのペアリングコードで、1 度だけ登録する（作業用のスレッドから）
HubUserClient.enroll(deviceUrl, token, key, co = companyId, by = userId, code = code)
// 以後は端末のキーつきで送る
val hub = HubUserClient(userUrl, { refresh -> session.accessToken(refresh) }, device = key)
hub.send(Draft(Lane.RECORD, "record.attendance.clockin", body = mapOf("clockInType" to "通常")))

// 承認：指紋・顔で本人を確かめてから署名する
val approver = AndroidKeystoreDeviceKey.loadOrCreate("lch-approve", use = "approve")
approver.signWithBiometric(activity, hubApprovalMessage(co, envId, envHash, now), "承認", "内容を確かめてください", "やめる", mainExecutor) { result -> /* 署名をサーバーへ */ }
```

## キーの証明（Android のキーの証明書）

キーを作るときにチャレンジを入れると、`enroll` がキーの証明書チェーンを添えて送る。サーバーは `verifyAndroidAttestation` で、キーが端末のセキュアハードウェアで作られ、承認のキーが使うたびに生体認証を求めることを確かめる。

```kotlin
val challenge = AndroidKeystoreDeviceKey.attestationChallenge(companyId, userId)
val key = AndroidKeystoreDeviceKey.loadOrCreate("lch-device", use = "device", attestationChallenge = challenge)
```

## テスト

```sh
cd kotlin && ./gradlew :lch:testDebugUnitTest
```

本物の受信エンドポイント（TypeScript）との相互の確認：

```sh
node --experimental-strip-types swift/Interop/server.ts   # 表示された url・token・code を使う
cd kotlin && LCH_INTEROP_URL=… LCH_INTEROP_TOKEN=… LCH_INTEROP_CODE=… ./gradlew :lch:testDebugUnitTest
```

アプリ向けのトークン（`OAuthClient`。規格書 第18章）と、本物の出す側（TypeScript の `createAppTokenServer`）との相互の確認：

```sh
node --experimental-strip-types swift/Interop/oauth-server.ts   # 表示された url を使う
cd kotlin && LCH_OAUTH_INTEROP_URL=… ./gradlew :lch:testDebugUnitTest
```

ログイン・期限の取り直し・古いリフレッシュの再利用（`ReauthRequired`）・`signOut` での出す側の失効まで確かめる。出す側の `issuer` は https だけなので、手元の確認用サーバーは戻り先の `iss` だけを `http://localhost` に書き換える（`OAuthClient` も localhost だけ http を許す）。ログインのトークンは必ずこの部品で取る（独自の取り方を作らない）。

端末の上の試験（キーの作成・署名・キーの証明書チェーン）は、端末か模擬端末をつないで `./gradlew :lch:connectedDebugAndroidTest`。

Java は Android Studio に入っているもの（`/Applications/Android Studio.app/Contents/jbr/Contents/Home`）を `JAVA_HOME` に指定する。

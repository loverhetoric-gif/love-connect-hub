package jp.loverhetoric.lch

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URL

/**
 * 本物の出す側（TypeScript の createAppTokenServer。swift/Interop/oauth-server.ts）との相互の確認。
 * LCH_OAUTH_INTEROP_URL があるときだけ動く。手順は kotlin/README.md。
 */
class OAuthInteropTest {
    private val clientId = "swift-app"
    private val redirect = "com.example.swiftapp:/cb"

    /** システムのブラウザの代わり：認可の URL を出す側へ直接 GET し、転送先（戻り先の URL）をそのまま返す */
    private val browser = AuthorizationBrowser { url ->
        val c = URL(url).openConnection() as HttpURLConnection
        c.instanceFollowRedirects = false
        try {
            assertEquals(302, c.responseCode)
            c.getHeaderField("Location")
        } finally {
            c.disconnect()
        }
    }

    private fun clientOf(base: String, storage: TokenStorage, now: () -> Long): OAuthClient =
        OAuthClient(base, clientId, redirect, storage, now = now)

    @Test fun androidClientWithTypeScriptIssuer() {
        val base = System.getenv("LCH_OAUTH_INTEROP_URL")
        assumeTrue(base != null)
        var offsetMs = 0L
        val clock = { System.currentTimeMillis() + offsetMs }
        val storage = MemoryTokenStorage()
        val client = clientOf(base!!, storage, clock)

        // ログイン：認可 → 戻り先 → 交換
        assertTrue(client.signIn(browser))
        val first = storage.get()!!
        assertEquals(3, first.accessToken.split(".").size)
        assertTrue(first.refreshToken.length == 43)
        assertEquals(first.accessToken, client.accessToken())

        // 期限の取り直し：リフレッシュは入れ替わる
        offsetMs += 3_600_000
        val second = client.accessToken()
        assertNotEquals(first.accessToken, second)
        val saved = storage.get()!!
        assertNotEquals(first.refreshToken, saved.refreshToken)
        assertEquals(second, saved.accessToken)

        // 古いリフレッシュの再利用（盗まれたものを使われた）→ 失効 → ReauthRequired
        val stolen = MemoryTokenStorage().also { it.set(first.copy(expiresAt = 0)) }
        try {
            clientOf(base, stolen, clock).accessToken()
            fail("再利用は断られるはず")
        } catch (e: ReauthRequired) {
            assertNull(stolen.get())
        }
        // 接続ごと失効しているので、最新のリフレッシュも使えない
        offsetMs += 3_600_000
        try {
            client.accessToken()
            fail("失効した接続は取り直せないはず")
        } catch (e: ReauthRequired) {
            assertNull(storage.get())
        }

        // signOut：出す側でも失効する
        assertTrue(client.signIn(browser))
        val live = storage.get()!!
        client.signOut()
        assertNull(storage.get())
        val after = MemoryTokenStorage().also { it.set(live.copy(expiresAt = 0)) }
        try {
            clientOf(base, after, clock).accessToken()
            fail("signOut で失効しているはず")
        } catch (e: ReauthRequired) {
            assertNull(after.get())
        }
    }
}

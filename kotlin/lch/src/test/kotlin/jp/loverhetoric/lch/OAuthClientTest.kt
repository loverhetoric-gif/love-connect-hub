package jp.loverhetoric.lch

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** アプリ側のクライアント（規格書 第18章）。TypeScript の test/oauth-client.test.ts と同じ観点を、偽の出す側で確かめる（Swift の HubOAuthClientTests と同じ） */
class OAuthClientTest {
    private val issuer = "https://account.example"
    private val redirect = "com.example.app:/cb"

    /** 出す側の偽物：コードは一度きり・リフレッシュは入れ替え・再利用で全部失効 */
    private class FakeServer(val issuer: String) : HubTransport {
        var seq = 0
        var down = false
        var respondStatus: Int? = null
        val calls = AtomicInteger()
        val tokenCalls = AtomicInteger()
        val revoked = AtomicInteger()
        var codes = mutableSetOf<String>()
        var refreshes = mutableMapOf<String, Boolean>() // 値 → 使い終わりか
        var grantRevoked = false
        var delayMs = 0L

        fun code(): String = "code-${++seq}".also { codes.add(it) }

        private fun parse(body: ByteArray): Map<String, String> =
            String(body, Charsets.UTF_8).split("&").associate { val i = it.indexOf('='); java.net.URLDecoder.decode(it.substring(0, i), "UTF-8") to java.net.URLDecoder.decode(it.substring(i + 1), "UTF-8") }

        override fun post(url: URL, headers: Map<String, String>, body: ByteArray): HttpReply {
            calls.incrementAndGet()
            if (down) throw IOException("offline")
            respondStatus?.let { return HttpReply(it, emptyMap(), "{}") }
            val f = parse(body)
            if (url.path == "/app/revoke") {
                revoked.incrementAndGet()
                grantRevoked = true
                return HttpReply(200, emptyMap(), "{}")
            }
            tokenCalls.incrementAndGet()
            if (delayMs > 0) Thread.sleep(delayMs)
            synchronized(this) {
                if (f["grant_type"] == "authorization_code") {
                    if (!codes.remove(f["code"])) return err("invalid_grant")
                } else {
                    val used = refreshes[f["refresh_token"]] ?: return err("invalid_grant")
                    if (used) { grantRevoked = true; return err("invalid_grant") }
                    if (grantRevoked) return err("invalid_grant")
                    refreshes[f["refresh_token"]!!] = true
                }
                val rt = "rt-${++seq}"
                refreshes[rt] = false
                return HttpReply(200, emptyMap(), """{"access_token":"at-$seq","token_type":"Bearer","expires_in":3600,"refresh_token":"$rt"}""")
            }
        }

        private fun err(e: String) = HttpReply(400, emptyMap(), """{"error":"$e"}""")
    }

    private class Clock(var ms: Long = 1_800_000_000_000)

    private fun make(server: FakeServer, storage: TokenStorage = MemoryTokenStorage(), clock: Clock = Clock()): Triple<OAuthClient, TokenStorage, Clock> =
        Triple(OAuthClient(issuer, "app-1", redirect, storage, server, { clock.ms }), storage, clock)

    private fun signIn(server: FakeServer, c: OAuthClient) {
        val p = c.startAuthorization()
        c.finishAuthorization(p, "$redirect?code=${server.code()}&state=${p.state}&iss=$issuer")
    }

    @Test fun pkceMatchesRfc7636Example() {
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", OAuthClient.pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
    }

    @Test fun authorizationUrlHasPkceAndState() {
        val (c) = make(FakeServer(issuer))
        val p = c.startAuthorization()
        val u = java.net.URI(p.url)
        assertEquals("/app/authorize", u.path)
        val q = u.rawQuery.split("&").associate { val i = it.indexOf('='); it.substring(0, i) to java.net.URLDecoder.decode(it.substring(i + 1), "UTF-8") }
        assertEquals("code", q["response_type"]); assertEquals("S256", q["code_challenge_method"])
        assertEquals("app-1", q["client_id"]); assertEquals(redirect, q["redirect_uri"]); assertEquals(p.state, q["state"])
        assertEquals(OAuthClient.pkceChallenge(p.verifier), q["code_challenge"])
        assertTrue(p.verifier.length in 43..128)
        assertFalse("verifier は URL に入れない", p.url.contains(p.verifier))
        val p2 = c.startAuthorization(forceLogin = true)
        assertNotEquals(p.verifier, p2.verifier); assertNotEquals(p.state, p2.state)
        assertTrue(p2.url.contains("prompt=login"))
    }

    @Test fun exchangeSavesTokens() {
        val s = FakeServer(issuer)
        val (c, storage, clock) = make(s)
        signIn(s, c)
        val saved = storage.get()!!
        assertEquals(clock.ms + 3_600_000, saved.expiresAt)
        assertEquals(saved.accessToken, c.accessToken())
    }

    @Test fun badCallbacksNeverExchange() {
        val s = FakeServer(issuer)
        val (c, storage) = make(s)
        val p = c.startAuthorization()
        val code = s.code()
        fun reason(url: String): String = try { c.finishAuthorization(p, url); "ok" } catch (e: AuthorizationError) { e.reason }
        assertEquals("state_mismatch", reason("$redirect?code=$code&state=other&iss=$issuer"))
        assertEquals("state_mismatch", reason("$redirect?code=$code&iss=$issuer"))
        assertEquals("iss_mismatch", reason("$redirect?code=$code&state=${p.state}&iss=https://evil.example"))
        assertEquals("iss_mismatch", reason("$redirect?code=$code&state=${p.state}"))
        assertEquals("no_code", reason("$redirect?state=${p.state}&iss=$issuer"))
        assertEquals("access_denied", reason("$redirect?error=access_denied&state=${p.state}&iss=$issuer"))
        assertEquals(0, s.calls.get())
        assertNull(storage.get())
        assertEquals("ok", reason("$redirect?code=$code&state=${p.state}&iss=$issuer"))
    }

    @Test fun refreshesFromSixtySecondsBeforeExpiryAndRotates() {
        val s = FakeServer(issuer)
        val (c, storage, clock) = make(s)
        signIn(s, c)
        val first = storage.get()!!
        clock.ms += 3_600_000 - 61_000
        assertEquals(first.accessToken, c.accessToken())
        clock.ms += 2_000
        val second = c.accessToken()
        assertNotEquals(first.accessToken, second)
        val saved = storage.get()!!
        assertNotEquals(first.refreshToken, saved.refreshToken)
        assertEquals(second, saved.accessToken)
    }

    @Test fun concurrentRefreshSendsOnlyOne() {
        val s = FakeServer(issuer)
        s.delayMs = 50
        val (c, storage, clock) = make(s)
        signIn(s, c)
        s.tokenCalls.set(0)
        clock.ms += 3_600_000
        val pool = Executors.newFixedThreadPool(8)
        val start = CountDownLatch(1)
        val results = (1..8).map { pool.submit<String> { start.await(); c.accessToken() } }
        start.countDown()
        val all = results.map { it.get(10, TimeUnit.SECONDS) }
        pool.shutdown()
        assertEquals(1, s.tokenCalls.get())
        assertEquals(1, all.toSet().size)
        clock.ms += 3_600_000
        c.accessToken() // 接続は失効していない
        assertFalse(s.grantRevoked)
        assertTrue(storage.get() != null)
    }

    @Test fun savesNewRefreshTokenBeforeUsing() {
        val s = FakeServer(issuer)
        val mem = MemoryTokenStorage()
        var failSet = false
        val storage = object : TokenStorage {
            override fun get() = mem.get()
            override fun clear() = mem.clear()
            override fun set(tokens: StoredTokens) { if (failSet) throw IllegalStateException("保存できない"); mem.set(tokens) }
        }
        val (c, _, clock) = make(s, storage)
        signIn(s, c)
        val before = mem.get()
        clock.ms += 3_600_000
        failSet = true
        try { c.accessToken(); fail() } catch (e: IllegalStateException) { assertEquals("保存できない", e.message) }
        assertEquals("保存が失敗した間、古い値はそのまま", before, mem.get())
        // 出す側はすでに入れ替えている：古いリフレッシュは再利用になる＝ログインからやり直し
        failSet = false
        try { c.accessToken(); fail() } catch (e: ReauthRequired) { }
        assertNull(mem.get())
    }

    @Test fun invalidGrantClearsButNetworkFailureKeeps() {
        val s = FakeServer(issuer)
        val (c, storage, clock) = make(s)
        signIn(s, c)
        val kept = storage.get()
        clock.ms += 3_600_000
        s.down = true
        try { c.accessToken(); fail() } catch (e: TemporaryFailure) { }
        s.down = false
        s.respondStatus = 503
        try { c.accessToken(); fail() } catch (e: TemporaryFailure) { }
        assertEquals("消えていない", kept, storage.get())
        s.respondStatus = null
        s.grantRevoked = true
        try { c.accessToken(); fail() } catch (e: ReauthRequired) { }
        assertNull(storage.get())
        try { c.accessToken(); fail() } catch (e: ReauthRequired) { }
    }

    @Test fun signOutRevokesThenClearsEvenWhenOffline() {
        val s = FakeServer(issuer)
        val (c, storage) = make(s)
        signIn(s, c)
        c.signOut()
        assertEquals(1, s.revoked.get())
        assertNull(storage.get())
        signIn(s, c)
        s.down = true
        c.signOut()
        assertNull("手元のトークンは必ず消す", storage.get())
    }

    @Test fun issuerMustBeHttpsOrLocalhost() {
        fun ok(i: String) = OAuthClient(i, "a", redirect, MemoryTokenStorage(), FakeServer(issuer))
        ok("https://account.example"); ok("http://localhost:8787"); ok("http://127.0.0.1:8787")
        for (bad in listOf("http://account.example", "https://account.example/path", "ftp://x", "account.example", "https://u:p@account.example", "https://account.example?x=1")) {
            try { ok(bad); fail(bad) } catch (e: IllegalArgumentException) { }
        }
    }

    @Test fun signInUsesInjectedBrowser() {
        val s = FakeServer(issuer)
        val (c, storage) = make(s)
        val done = c.signIn({ url ->
            val q = java.net.URI(url).rawQuery.split("&").associate { val i = it.indexOf('='); it.substring(0, i) to it.substring(i + 1) }
            "$redirect?code=${s.code()}&state=${q["state"]}&iss=$issuer"
        })
        assertTrue(done); assertTrue(storage.get() != null)
        assertFalse(c.signIn({ null }))
    }
}

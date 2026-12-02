package jp.loverhetoric.lch

import java.io.IOException
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

// アプリ側のクライアント（規格書 第18章「アプリ側のクライアント」）。src/oauth-client.ts の createAppTokenClient・swift/ の HubOAuthClient と同じ動きにする。
// - OAuth 2.0 の認可コード＋PKCE（S256）。公開クライアント（client_secret なし）。認可の画面はシステムのブラウザ（Custom Tabs など）で開く
// - 戻り先の state・iss の両方が合うときだけ、コードを交換する
// - リフレッシュは同時に 1 本だけ。新しい値を先に保存してから使う
// - invalid_grant なら保存を消して ReauthRequired。通信の失敗・5xx では消さない
// - トークン・verifier・state の値は、ログにも例外の文にも入れない
// 通信は止めて待つ形（呼ぶのは画面の外の作業用のスレッドから）

/** 保存するトークン。expiresAt はミリ秒 */
data class StoredTokens(val accessToken: String, val refreshToken: String, val expiresAt: Long)

/** トークンの置き場所。set が終わるまで、新しい値は使わない */
interface TokenStorage {
    fun get(): StoredTokens?
    fun set(tokens: StoredTokens)
    fun clear()
}

/** メモリだけの置き場所（試験・短い作業用。再起動で消える） */
class MemoryTokenStorage : TokenStorage {
    @Volatile private var v: StoredTokens? = null
    override fun get(): StoredTokens? = v
    override fun set(tokens: StoredTokens) { v = tokens }
    override fun clear() { v = null }
}

/** 保存したトークンが使えない（取り直しが invalid_grant・保存が無い）。ログインからやり直す */
class ReauthRequired : Exception("ログインからやり直してください")

/** 認可の応答が正しくない（state・iss の不一致、エラーの付いた戻り、など）。原因の名前だけを持つ */
class AuthorizationError(val reason: String) : Exception("認可に失敗しました（$reason）")

/** 出す側に届かない・一時的な失敗。保存したトークンは消さない。再試行してよい */
class TemporaryFailure : Exception("出す側に届きませんでした。あとでやり直してください")

/** 認可の開始。url をシステムのブラウザで開き、戻り先の URL を finishAuthorization に渡す。verifier・state は戻るまで持つ */
class PendingAuthorization(val url: String, val state: String, val verifier: String)

/** システムのブラウザで認可の画面を開く（Custom Tabs など。アプリ側が実装して渡す）。戻り先の URL を返す。やめられたら null */
fun interface AuthorizationBrowser {
    fun open(url: String): String?
}

class OAuthClient(
    issuer: String,
    private val clientId: String,
    /** 戻り先（出す側に登録したものと完全に同じ） */
    private val redirectUri: String,
    private val storage: TokenStorage,
    private val transport: HubTransport = UrlConnectionTransport,
    private val now: () -> Long = { System.currentTimeMillis() },
    /** 期限の何ミリ秒前から取り直すか（既定 60 秒） */
    private val skewMs: Long = 60_000,
) {
    private val issuer: String = checkedIssuer(issuer)
    private val random = SecureRandom()
    private val refreshLock = ReentrantLock()

    /** 認可の URL と、state・verifier を作る */
    fun startAuthorization(forceLogin: Boolean = false): PendingAuthorization {
        val verifier = randomB64u(32)
        val state = randomB64u(16)
        val q = linkedMapOf(
            "response_type" to "code",
            "client_id" to clientId,
            "redirect_uri" to redirectUri,
            "code_challenge" to pkceChallenge(verifier),
            "code_challenge_method" to "S256",
            "state" to state,
        )
        if (forceLogin) q["prompt"] = "login"
        return PendingAuthorization("$issuer/app/authorize?" + form(q), state, verifier)
    }

    /** ブラウザを開いて戻りを待ち、続けて交換まで行う。やめられたら false */
    fun signIn(browser: AuthorizationBrowser, forceLogin: Boolean = false): Boolean {
        val p = startAuthorization(forceLogin)
        val back = browser.open(p.url) ?: return false
        finishAuthorization(p, back)
        return true
    }

    /** 戻り先で受けた URL を渡す。state・iss を確かめてからコードを交換し、トークンを保存する */
    fun finishAuthorization(pending: PendingAuthorization, callbackUrl: String) {
        val q = try { parseQuery(URI(callbackUrl).rawQuery) } catch (e: Exception) { throw AuthorizationError("invalid_callback") }
        // 取り違えの攻撃を防ぐ：state と iss の両方が合うときだけ進む
        if (q["state"] != pending.state) throw AuthorizationError("state_mismatch")
        if (q["iss"] != issuer) throw AuthorizationError("iss_mismatch")
        q["error"]?.let { throw AuthorizationError(if (it.length <= 40 && Regex("^[a-z_]+$").matches(it)) it else "error") }
        val code = q["code"] ?: throw AuthorizationError("no_code")
        val r = post("/app/token", linkedMapOf("grant_type" to "authorization_code", "client_id" to clientId, "code" to code, "redirect_uri" to redirectUri, "code_verifier" to pending.verifier))
        if (r.status != 200) {
            val err = errorName(r)
            if (r.status == 400 && err != null) throw AuthorizationError(err)
            throw TemporaryFailure()
        }
        save(r)
    }

    /** 使えるアクセストークンを返す（期限が近ければ取り直す）。保存が無ければ ReauthRequired */
    fun accessToken(): String {
        val cur = storage.get() ?: throw ReauthRequired()
        if (cur.expiresAt - skewMs > now()) return cur.accessToken
        // リフレッシュは同時に 1 本だけ（並べて送ると、自分の再利用を検知して接続が失効する）。待っていた側は、先に入った側が保存した新しい値を使う
        return refreshLock.withLock {
            val latest = storage.get() ?: throw ReauthRequired()
            if (latest.expiresAt - skewMs > now()) return@withLock latest.accessToken
            refresh(latest.refreshToken)
        }
    }

    /** 失効を呼んでから、保存したトークンを消す。呼べなくても、手元のトークンは必ず消す */
    fun signOut() {
        val cur = storage.get()
        try {
            if (cur != null) post("/app/revoke", linkedMapOf("client_id" to clientId, "token" to cur.refreshToken))
        } catch (e: Exception) {
            // 呼べなくても、手元のトークンは必ず消す
        } finally {
            storage.clear()
        }
    }

    private fun refresh(refreshToken: String): String {
        val r = post("/app/token", linkedMapOf("grant_type" to "refresh_token", "client_id" to clientId, "refresh_token" to refreshToken))
        if (r.status == 200) return save(r).accessToken
        if (r.status == 400 && errorName(r) == "invalid_grant") {
            storage.clear()
            throw ReauthRequired()
        }
        throw TemporaryFailure()
    }

    /** 応答の形を確かめてから保存する。保存が終わってから、新しい値を使う（保存に失敗したら例外のまま・古い値はそのまま） */
    private fun save(r: HttpReply): StoredTokens {
        val b = body(r)
        val at = b["access_token"] as? String
        val rt = b["refresh_token"] as? String
        val exp = (b["expires_in"] as? Number)?.toLong()
        if (at == null || rt == null || exp == null || exp <= 0 || b["token_type"] != "Bearer") throw TemporaryFailure()
        val t = StoredTokens(at, rt, now() + exp * 1000)
        storage.set(t)
        return t
    }

    private fun post(path: String, f: Map<String, String>): HttpReply {
        val url = URL(issuer + path)
        val headers = mapOf("content-type" to "application/x-www-form-urlencoded", "accept" to "application/json")
        try {
            return transport.post(url, headers, form(f).toByteArray(Charsets.UTF_8))
        } catch (e: IOException) {
            throw TemporaryFailure()
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun body(r: HttpReply): Map<String, Any?> = runCatching { Json.parse(r.body) as? Map<String, Any?> }.getOrNull().orEmpty()
    private fun errorName(r: HttpReply): String? = body(r)["error"] as? String

    private fun randomB64u(n: Int): String = b64u(ByteArray(n).also { random.nextBytes(it) })

    companion object {
        /** code_verifier から S256 の code_challenge を作る */
        fun pkceChallenge(verifier: String): String = b64u(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.UTF_8)))

        private fun checkedIssuer(issuer: String): String {
            val u = try { URI(issuer) } catch (e: Exception) { throw IllegalArgumentException("issuer の形が正しくありません") }
            val local = u.host == "localhost" || u.host == "127.0.0.1" || u.host == "[::1]"
            val pathOk = u.rawPath.isNullOrEmpty() || u.rawPath == "/"
            if (!(u.scheme == "https" || (local && u.scheme == "http")) || u.host == null || !pathOk || u.rawQuery != null || u.rawFragment != null || u.rawUserInfo != null) {
                throw IllegalArgumentException("issuer は https のアドレスにしてください（手元の開発の localhost だけ http 可）")
            }
            val port = if (u.port >= 0) ":${u.port}" else ""
            return "${u.scheme}://${u.host}$port"
        }

        private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")
        private fun form(m: Map<String, String>): String = m.entries.joinToString("&") { "${enc(it.key)}=${enc(it.value)}" }

        private fun parseQuery(raw: String?): Map<String, String> {
            if (raw.isNullOrEmpty()) return emptyMap()
            val out = HashMap<String, String>()
            for (part in raw.split("&")) {
                val i = part.indexOf('=')
                val k = java.net.URLDecoder.decode(if (i < 0) part else part.substring(0, i), "UTF-8")
                val v = if (i < 0) "" else java.net.URLDecoder.decode(part.substring(i + 1), "UTF-8")
                out.putIfAbsent(k, v)
            }
            return out
        }
    }
}

package jp.loverhetoric.lch

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// トークンの置き場所（規格書 第18章「アプリ側のクライアント」）。Android Keystore の AES-GCM のキーで包んで、アプリ専用の SharedPreferences に置く。
// キーは端末の外に出せない（取り出せない）。外部部品（EncryptedSharedPreferences）は使わず、標準の Keystore だけを使う。
// 読めなかったとき（キーが消えた・壊れた）は、保存が無いものとして扱う（ログインからやり直す）。値はログに出さない。
class KeystoreTokenStorage(context: Context, private val name: String = "lch_oauth_tokens") : TokenStorage {
    private val prefs = context.applicationContext.getSharedPreferences(name, Context.MODE_PRIVATE)
    private val alias = "lch.oauth.$name"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return g.generateKey()
    }

    override fun get(): StoredTokens? {
        val text = prefs.getString("v", null) ?: return null
        return try {
            val raw = Base64.decode(text, Base64.NO_WRAP)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw.copyOfRange(0, 12)))
            @Suppress("UNCHECKED_CAST")
            val m = Json.parse(String(c.doFinal(raw, 12, raw.size - 12), Charsets.UTF_8)) as Map<String, Any?>
            StoredTokens(m["a"] as String, m["r"] as String, (m["e"] as Number).toLong())
        } catch (e: Exception) {
            null
        }
    }

    override fun set(tokens: StoredTokens) {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        val plain = Json.encode(linkedMapOf("a" to tokens.accessToken, "r" to tokens.refreshToken, "e" to tokens.expiresAt)).toByteArray(Charsets.UTF_8)
        val out = c.iv + c.doFinal(plain)
        // commit は書き終えてから戻る（新しい値を先に保存してから使うため、apply ではなく commit）
        if (!prefs.edit().putString("v", Base64.encodeToString(out, Base64.NO_WRAP)).commit()) throw IllegalStateException("保存できませんでした")
    }

    override fun clear() {
        prefs.edit().remove("v").commit()
    }
}

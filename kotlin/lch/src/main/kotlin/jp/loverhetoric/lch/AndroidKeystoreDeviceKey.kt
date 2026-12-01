package jp.loverhetoric.lch

import android.app.Activity
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.Executor

/**
 * Android Keystore の端末のキー（規格書 第21章）。秘密の部分は Keystore の外へ出ない。StrongBox（専用のセキュアハードウェア）があればそこに作る。
 *
 * - 送るためのキー（use = device）：生体認証は求めない。端末の画面ロックが外れているときだけ使える
 * - 承認のキー（use = approve）：署名のたびに、クラス 3（強い）の生体認証（指紋・顔・虹彩）を求める。PIN・パターンでは代われない。
 *   指紋・顔を登録し直すとキーは使えなくなる（そのときは新しく作って登録し直す）
 *
 * キーは本当に無いときだけ作る。あるのに読めないときは作り直さずに止まる（作り直すと登録が外れる。WARPHOLE. の決まりと同じ）。
 */
class AndroidKeystoreDeviceKey private constructor(val alias: String, val use: String) : HubDeviceKey {
    private fun entry(): KeyStore.PrivateKeyEntry =
        keystore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: throw IllegalStateException("端末のキーを読めません（作り直しはしません）")

    override val publicKeyRaw: ByteArray get() = uncompressed(entry().certificate.publicKey as ECPublicKey)

    /**
     * キーの証明書チェーン（規格書 第21章）。キーの証明書が先頭、Google のルート証明書が最後。base64url の DER の並び。
     * 登録の本文の att に { "platform": "android", "chain": [...] } として入れる。サーバーは verifyAndroidAttestation で確かめる
     */
    fun attestationChain(): List<String> =
        keystore().getCertificateChain(alias)?.map { b64u(it.encoded) } ?: throw IllegalStateException("キーの証明書がありません")

    /** 送るためのキーの署名。承認のキーは signWithBiometric を使う（生体認証なしでは Keystore が断る） */
    override fun sign(message: ByteArray): ByteArray {
        check(use == "device") { "承認のキーは signWithBiometric で署名します" }
        return derToRaw(Signature.getInstance(ALG).apply { initSign(entry().privateKey); update(message) }.sign())
    }

    /**
     * 承認のキーの署名。BiometricPrompt で本人を確かめてから、その場で署名する（キーの使用は、この 1 回の認証に結び付く）。
     * 結果は executor の上で onResult に返す。取り消し・失敗は Result.failure。
     */
    fun signWithBiometric(
        activity: Activity,
        message: ByteArray,
        title: String,
        subtitle: String?,
        cancelText: String,
        executor: Executor,
        onResult: (Result<ByteArray>) -> Unit,
    ): CancellationSignal {
        val signature = Signature.getInstance(ALG).apply { initSign(entry().privateKey as PrivateKey) }
        val prompt = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .apply { if (subtitle != null) setSubtitle(subtitle) }
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton(cancelText, executor) { _, _ -> onResult(Result.failure(SecurityException("承認を取り消しました"))) }
            .setConfirmationRequired(true)
            .build()
        val cancel = CancellationSignal()
        prompt.authenticate(BiometricPrompt.CryptoObject(signature), cancel, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onResult(runCatching {
                    val s = result.cryptoObject?.signature ?: throw SecurityException("生体認証の結果に署名がありません")
                    s.update(message)
                    derToRaw(s.sign())
                })
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onResult(Result.failure(SecurityException(errString.toString())))
            }
        })
        return cancel
    }

    companion object {
        private const val ALG = "SHA256withECDSA"
        private fun keystore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        /** この端末に強い生体認証があり、登録されているか（承認のキーを作る前に確かめる） */
        fun canUseBiometric(activity: Activity): Boolean =
            activity.getSystemService(BiometricManager::class.java)?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

        /** この端末に StrongBox があるか */
        fun hasStrongBox(activity: Activity): Boolean = activity.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

        /**
         * 読み込む。無いときだけ作る。use は device（送るためのキー）か approve（承認のキー）。
         * 同じ名前のキーがあるのに読めないときは、作り直さずに例外にする
         */
        fun loadOrCreate(alias: String, use: String, attestationChallenge: ByteArray? = null): AndroidKeystoreDeviceKey {
            require(use == "device" || use == "approve") { "use は device か approve です" }
            val ks = keystore()
            if (ks.containsAlias(alias)) {
                if (ks.getEntry(alias, null) !is KeyStore.PrivateKeyEntry) throw IllegalStateException("端末のキーを読めません（作り直しはしません）")
                return AndroidKeystoreDeviceKey(alias, use)
            }
            try {
                generate(alias, use, strongBox = true, attestationChallenge)
            } catch (e: StrongBoxUnavailableException) {
                generate(alias, use, strongBox = false, attestationChallenge)
            }
            return AndroidKeystoreDeviceKey(alias, use)
        }

        /** キーの証明書に入れるチャレンジ（src/attestation.ts の attestationChallenge と同じ）。会社と本人に結び付ける */
        fun attestationChallenge(co: String, by: String): ByteArray =
            java.security.MessageDigest.getInstance("SHA-256").digest("lch-attest-v1\n$co\n$by".toByteArray())

        private fun generate(alias: String, use: String, strongBox: Boolean, challenge: ByteArray?) {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setIsStrongBoxBacked(strongBox)
                .setUnlockedDeviceRequired(true)
                .apply { if (challenge != null) setAttestationChallenge(challenge) }
                .apply {
                    if (use == "approve") {
                        // 署名のたびに強い生体認証（0 秒＝毎回）。PIN・パターンでは代われない。登録し直すと使えなくなる
                        setUserAuthenticationRequired(true)
                        setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                        setInvalidatedByBiometricEnrollment(true)
                    }
                }
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(spec) }.generateKeyPair()
        }
    }
}

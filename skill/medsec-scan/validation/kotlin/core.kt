// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import java.security.MessageDigest
import javax.crypto.Cipher

// ruleid: medsec.kt.hardcoded-secret
val apiKey = "AbCdEf123456XyZ"
// ok: medsec.kt.hardcoded-secret
val apiKeyLabel = "API 키"

class Core {
    fun sql(db: SQLiteDatabase, id: String) {
        // ruleid: medsec.kt.sql-injection
        db.rawQuery("SELECT * FROM patient WHERE id = " + id, null)
        // ok: medsec.kt.sql-injection
        db.rawQuery("SELECT * FROM patient WHERE id = ?", arrayOf(id))
    }

    fun crypto() {
        // ruleid: medsec.kt.weak-hash
        MessageDigest.getInstance("MD5")
        // ok: medsec.kt.weak-hash
        MessageDigest.getInstance("SHA-256")
        // ruleid: medsec.kt.weak-cipher
        Cipher.getInstance("AES/ECB/PKCS5Padding")
        // ok: medsec.kt.weak-cipher
        Cipher.getInstance("AES/GCM/NoPadding")
    }

    fun prefs(e: SharedPreferences.Editor, token: String) {
        // ruleid: medsec.kt.android-sensitive-prefs
        e.putString("access_token", token)
        // ok: medsec.kt.android-sensitive-prefs
        e.putString("theme", "dark")
    }

    fun web(w: WebView) {
        // ruleid: medsec.kt.android-webview-js-bridge
        w.addJavascriptInterface(Bridge(), "app")
    }
}

class TrustAll : X509TrustManager {
    override fun checkClientTrusted(c: Array<X509Certificate>, a: String) { check() }
    // ruleid: medsec.kt.trust-all-certs
    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}

package app.segue.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

internal val lab = BuildConfig.BUILD_TYPE == "debug"

internal class Rejected(val status: Int) : Exception()

internal class Cloud(val trust: JSONObject) {
    private val urls =
        trust.getJSONArray("api_urls").let { a -> List(a.length()) { a.getString(it) } }

    fun request(path: String, body: JSONObject? = null, access: String? = null): JSONObject {
        for ((index, url) in urls.withIndex()) {
            val conn = URL("$url/api/v1/$path").openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = 6000
                conn.readTimeout = 10000
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                if (access != null) conn.setRequestProperty("Authorization", "Bearer $access")
                if (body != null) {
                    conn.doOutput = true
                    conn.setRequestProperty("Content-Type", "application/json")
                    val bytes = body.toString().toByteArray()
                    conn.setFixedLengthStreamingMode(bytes.size)
                    conn.outputStream.use { it.write(bytes) }
                }
                if (conn.responseCode != 200) throw Rejected(conn.responseCode)
                return conn.inputStream.bufferedReader().use { reader ->
                    val buf = CharArray(8192)
                    val text = StringBuilder()
                    while (true) {
                        val n = reader.read(buf)
                        if (n < 0) break
                        check(text.length + n <= 12 * 1024 * 1024)
                        text.append(buf, 0, n)
                    }
                    JSONObject(text.toString())
                }
            } catch (e: IOException) {
                // A lost response to refresh may already have rotated the token.
                if (body != null || index == urls.lastIndex) throw e
            } finally {
                conn.disconnect()
            }
        }
        error("No sealed endpoint")
    }
}

internal class Vault(context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "session"))
    private val key by lazy {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        store.getKey("session", null) as? SecretKey
            ?: KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
                init(
                    KeyGenParameterSpec.Builder(
                            "session",
                            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                        )
                        .setBlockModes("GCM")
                        .setEncryptionPaddings("NoPadding")
                        .build()
                )
                generateKey()
            }
    }

    fun read(): JSONObject? {
        if (!file.baseFile.exists()) return null
        val bytes = file.readFully()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, 12))
        return JSONObject(String(cipher.doFinal(bytes, 12, bytes.size - 12), Charsets.UTF_8))
    }

    fun save(session: JSONObject) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val sealed = cipher.iv + cipher.doFinal(session.toString().toByteArray())
        val out = file.startWrite()
        try {
            out.write(sealed)
            file.finishWrite(out)
        } catch (e: IOException) {
            file.failWrite(out)
            throw e
        }
    }

    fun clear() = file.delete()
}

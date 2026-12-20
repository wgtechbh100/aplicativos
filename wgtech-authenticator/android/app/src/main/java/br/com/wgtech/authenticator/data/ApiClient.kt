package br.com.wgtech.authenticator.data

import android.util.Base64
import br.com.wgtech.authenticator.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom

class ApiException(val http: Int, val code: String, message: String) : Exception(message)

/**
 * Cliente da API do aparelho. Cada chamada (exceto a vinculação) é assinada com a chave
 * do Keystore sobre:  WGTA1\n{MÉTODO}\n{CAMINHO}\n{TIMESTAMP}\n{NONCE}\n{SHA256 DO CORPO}
 * O app nunca recebe nem guarda o token da WhatsApp API.
 */
class ApiClient(private val prefs: Prefs) {

    suspend fun pair(server: String, code: String, publicKey: String, deviceName: String): JSONObject =
        withContext(Dispatchers.IO) {
            val body = JSONObject()
                .put("code", code)
                .put("public_key", publicKey)
                .put("device_name", deviceName)
                .toString()
            call("POST", server, "/api/device/pair.php", body, signed = false)
        }

    suspend fun status(): JSONObject = signed("GET", "/api/device/status.php")

    suspend fun requests(): List<AuthRequest> {
        val arr = signed("GET", "/api/device/requests.php").getJSONArray("requests")
        return (0 until arr.length()).map { AuthRequest.from(arr.getJSONObject(it)) }
    }

    suspend fun respond(requestId: String, action: String, code: String): JSONObject {
        val body = JSONObject()
            .put("request_id", requestId)
            .put("action", action)
            .put("code", code)
            .toString()
        return signed("POST", "/api/device/respond.php", body)
    }

    suspend fun history(): List<HistoryItem> {
        val arr = signed("GET", "/api/device/history.php").getJSONArray("history")
        return (0 until arr.length()).map { HistoryItem.from(arr.getJSONObject(it)) }
    }

    suspend fun unlink(): JSONObject = signed("POST", "/api/device/unlink.php", "")

    private suspend fun signed(method: String, path: String, body: String = ""): JSONObject =
        withContext(Dispatchers.IO) {
            val server = prefs.server ?: throw ApiException(0, "not_linked", "Celular não vinculado.")
            call(method, server, path, body, signed = true)
        }

    private fun call(method: String, server: String, path: String, body: String, signed: Boolean): JSONObject {
        val url = URL(server.trimEnd('/') + path)
        val conn = url.openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = 10_000
            conn.readTimeout = 15_000
            conn.useCaches = false
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("User-Agent", "WGTechAuthenticator/" + BuildConfig.VERSION_NAME)

            if (signed) {
                val ts = (System.currentTimeMillis() / 1000L).toString()
                val nonce = randomNonce()
                val canonical = "WGTA1\n$method\n${url.path}\n$ts\n$nonce\n${sha256Hex(body)}"
                val sig = DeviceKey.sign(canonical.toByteArray(Charsets.UTF_8))
                conn.setRequestProperty("X-WGA-Device", prefs.deviceId ?: "")
                conn.setRequestProperty("X-WGA-Timestamp", ts)
                conn.setRequestProperty("X-WGA-Nonce", nonce)
                conn.setRequestProperty("X-WGA-Signature", Base64.encodeToString(sig, Base64.NO_WRAP))
            }

            if (method == "POST") {
                val bytes = body.toByteArray(Charsets.UTF_8)
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                conn.setFixedLengthStreamingMode(bytes.size)
                conn.outputStream.use { it.write(bytes) }
            }

            val http = conn.responseCode
            val stream = if (http >= 400) conn.errorStream else conn.inputStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            val json = try {
                JSONObject(text)
            } catch (e: Exception) {
                throw ApiException(http, "bad_response", "Resposta inesperada do servidor (HTTP $http).")
            }
            if (http !in 200..299 || !json.optBoolean("ok")) {
                throw ApiException(http, json.optString("error", "error"), json.optString("message", "Erro HTTP $http"))
            }
            return json
        } catch (e: ApiException) {
            throw e
        } catch (e: IOException) {
            throw ApiException(0, "network", "Sem conexão com o servidor. Verifique a internet e tente de novo.")
        } finally {
            conn.disconnect()
        }
    }

    private fun randomNonce(): String {
        val b = ByteArray(18)
        SecureRandom().nextBytes(b)
        return Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    private fun sha256Hex(s: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(s.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
}

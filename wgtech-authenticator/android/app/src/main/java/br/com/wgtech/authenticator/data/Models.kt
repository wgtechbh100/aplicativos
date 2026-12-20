package br.com.wgtech.authenticator.data

import org.json.JSONObject
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter

data class AuthRequest(
    val id: String,
    val ref: String,
    val purpose: String,
    val browser: String,
    val ip: String,
    val createdAt: String,
    val codeExpiresIn: Int,
    val attemptsLeft: Int,
    val fetchedAtMillis: Long,
) {
    companion object {
        fun from(j: JSONObject) = AuthRequest(
            id = j.getString("id"),
            ref = j.optString("ref"),
            purpose = j.optString("purpose"),
            browser = j.optString("browser"),
            ip = j.optString("ip"),
            createdAt = formatTime(j.optString("created_at")),
            codeExpiresIn = j.optInt("code_expires_in"),
            attemptsLeft = j.optInt("attempts_left"),
            fetchedAtMillis = System.currentTimeMillis(),
        )
    }
}

data class HistoryItem(
    val ref: String,
    val createdAt: String,
    val status: String,
    val statusLabel: String,
    val viaLabel: String?,
    val browser: String,
    val phoneMasked: String,
) {
    companion object {
        fun from(j: JSONObject) = HistoryItem(
            ref = j.optString("ref"),
            createdAt = formatTime(j.optString("created_at")),
            status = j.optString("status"),
            statusLabel = j.optString("status_label"),
            viaLabel = if (j.isNull("via_label")) null else j.optString("via_label"),
            browser = j.optString("browser"),
            phoneMasked = j.optString("phone_masked"),
        )
    }
}

private val TIME_FORMAT: DateTimeFormatter = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")

fun formatTime(iso: String): String = try {
    OffsetDateTime.parse(iso).atZoneSameInstant(ZoneId.systemDefault()).format(TIME_FORMAT)
} catch (e: Exception) {
    iso
}

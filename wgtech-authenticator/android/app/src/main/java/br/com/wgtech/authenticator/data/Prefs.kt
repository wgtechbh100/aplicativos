package br.com.wgtech.authenticator.data

import android.content.Context

/**
 * Dados NÃO secretos da vinculação (endereço do servidor, ID do aparelho, nome do técnico).
 * O segredo de verdade é a chave privada, que fica no Android Keystore.
 */
class Prefs(context: Context) {
    private val sp = context.getSharedPreferences("wgtech_auth", Context.MODE_PRIVATE)

    var server: String?
        get() = sp.getString("server", null)
        set(v) = sp.edit().putString("server", v).apply()

    var deviceId: String?
        get() = sp.getString("device_id", null)
        set(v) = sp.edit().putString("device_id", v).apply()

    var technician: String?
        get() = sp.getString("technician", null)
        set(v) = sp.edit().putString("technician", v).apply()

    var fingerprint: String?
        get() = sp.getString("fingerprint", null)
        set(v) = sp.edit().putString("fingerprint", v).apply()

    /** "pending" (aguardando ativação) ou "active". */
    var status: String?
        get() = sp.getString("status", null)
        set(v) = sp.edit().putString("status", v).apply()

    var phoneMasked: String?
        get() = sp.getString("phone_masked", null)
        set(v) = sp.edit().putString("phone_masked", v).apply()

    fun clear() {
        sp.edit().clear().apply()
    }
}

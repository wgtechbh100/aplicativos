package br.com.wgtech.authenticator

import android.app.Application
import android.net.Uri
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import br.com.wgtech.authenticator.data.ApiClient
import br.com.wgtech.authenticator.data.ApiException
import br.com.wgtech.authenticator.data.AuthRequest
import br.com.wgtech.authenticator.data.DeviceKey
import br.com.wgtech.authenticator.data.HistoryItem
import br.com.wgtech.authenticator.data.Prefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class Screen { PAIRING, PENDING_ACTIVATION, HOME }

data class UiState(
    val screen: Screen,
    val loading: Boolean = false,
    val message: String? = null,
    val requests: List<AuthRequest> = emptyList(),
    val history: List<HistoryItem> = emptyList(),
    val technician: String = "",
    val fingerprint: String = "",
    val server: String = "",
    val phoneMasked: String = "",
    val lastUpdated: String? = null,
)

class AppViewModel(private val app: Application) : AndroidViewModel(app) {

    private val prefs = Prefs(app)
    private val api = ApiClient(prefs)

    private val _state = MutableStateFlow(initialState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private fun initialState(): UiState {
        val linked = prefs.deviceId != null && prefs.server != null && runCatching { DeviceKey.exists() }.getOrDefault(false)
        val screen = when {
            !linked -> Screen.PAIRING
            prefs.status == "active" -> Screen.HOME
            else -> Screen.PENDING_ACTIVATION
        }
        return UiState(
            screen = screen,
            technician = prefs.technician.orEmpty(),
            fingerprint = prefs.fingerprint.orEmpty(),
            server = prefs.server.orEmpty(),
            phoneMasked = prefs.phoneMasked.orEmpty(),
        )
    }

    fun consumeMessage() = _state.update { it.copy(message = null) }

    private fun say(msg: String) = _state.update { it.copy(message = msg) }

    /* ------------------------------------------------------------ vinculação */

    /** Conteúdo do QR: wgtechauth://pair?s=<servidor>&c=<código> */
    fun onQrScanned(contents: String) {
        val uri = runCatching { Uri.parse(contents) }.getOrNull()
        val server = uri?.getQueryParameter("s")
        val code = uri?.getQueryParameter("c")
        if (uri?.scheme != "wgtechauth" || uri.host != "pair" || server.isNullOrBlank() || code.isNullOrBlank()) {
            say("Este QR Code não é de vinculação do WG TECH Authenticator.")
            return
        }
        pair(server, code)
    }

    fun pair(serverInput: String, codeInput: String) {
        val server = serverInput.trim().trimEnd('/')
        val code = codeInput.uppercase(Locale.ROOT).filter { it.isLetterOrDigit() }
        val okScheme = server.startsWith("https://") || (BuildConfig.DEBUG && server.startsWith("http://"))
        if (!okScheme) {
            say("Use o endereço HTTPS do painel (ex.: https://painel.seudominio.com.br).")
            return
        }
        if (code.length != 10) {
            say("O código de vinculação tem 10 caracteres (ex.: ABCDE-FGHJK).")
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(loading = true) }
            try {
                val publicKey = withContext(Dispatchers.IO) { DeviceKey.create(app) }
                val res = api.pair(server, code, publicKey, deviceName())
                prefs.server = server
                prefs.deviceId = res.getString("device_id")
                prefs.technician = res.optString("technician")
                prefs.fingerprint = res.optString("fingerprint")
                prefs.status = "pending"
                _state.update {
                    it.copy(
                        screen = Screen.PENDING_ACTIVATION,
                        technician = prefs.technician.orEmpty(),
                        fingerprint = prefs.fingerprint.orEmpty(),
                        server = server,
                        loading = false,
                        message = "Vinculação enviada. Ative este celular no painel.",
                    )
                }
            } catch (e: ApiException) {
                runCatching { DeviceKey.delete() }
                _state.update { it.copy(loading = false, message = e.message) }
            } catch (e: Exception) {
                runCatching { DeviceKey.delete() }
                _state.update { it.copy(loading = false, message = "Não foi possível criar a chave segura do aparelho.") }
            }
        }
    }

    private fun deviceName(): String {
        val m = Build.MANUFACTURER.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.ROOT) else it.toString() }
        return if (Build.MODEL.startsWith(Build.MANUFACTURER, ignoreCase = true)) Build.MODEL else "$m ${Build.MODEL}"
    }

    /* --------------------------------------------------------- atualização */

    fun refresh() {
        when (_state.value.screen) {
            Screen.PAIRING -> Unit
            Screen.PENDING_ACTIVATION -> checkActivation()
            Screen.HOME -> loadHome()
        }
    }

    private fun checkActivation() {
        viewModelScope.launch {
            _state.update { it.copy(loading = true) }
            try {
                val st = api.status()
                prefs.phoneMasked = st.optString("phone_masked")
                if (st.optString("status") == "active") {
                    prefs.status = "active"
                    _state.update { it.copy(screen = Screen.HOME, loading = false, phoneMasked = prefs.phoneMasked.orEmpty(), message = "Celular ativado!") }
                    loadHome()
                } else {
                    _state.update { it.copy(loading = false, message = "Ainda aguardando ativação no painel.") }
                }
            } catch (e: ApiException) {
                handleError(e)
            }
        }
    }

    private fun loadHome() {
        viewModelScope.launch {
            _state.update { it.copy(loading = true) }
            try {
                val reqs = api.requests()
                val hist = api.history()
                val now = SimpleDateFormat("HH:mm:ss", Locale.forLanguageTag("pt-BR")).format(Date())
                _state.update { it.copy(loading = false, requests = reqs, history = hist, lastUpdated = now) }
            } catch (e: ApiException) {
                handleError(e)
            }
        }
    }

    /* ------------------------------------------------------------- ações */

    fun confirm(request: AuthRequest, code: String, onResult: (Boolean) -> Unit) {
        val digits = code.filter { it.isDigit() }
        if (digits.length != 6) {
            say("Digite os 6 dígitos recebidos no WhatsApp.")
            onResult(false)
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(loading = true) }
            try {
                api.respond(request.id, "confirm", digits)
                _state.update { it.copy(loading = false, message = "Acesso ${request.ref} confirmado. O painel no computador será liberado.") }
                onResult(true)
                loadHome()
            } catch (e: ApiException) {
                onResult(false)
                handleError(e)
                if (e.code == "closed" || e.code == "locked" || e.code == "not_found") loadHome()
            }
        }
    }

    fun deny(request: AuthRequest) {
        viewModelScope.launch {
            _state.update { it.copy(loading = true) }
            try {
                api.respond(request.id, "deny", "")
                _state.update { it.copy(loading = false, message = "Acesso ${request.ref} recusado.") }
                loadHome()
            } catch (e: ApiException) {
                handleError(e)
                loadHome()
            }
        }
    }

    fun unlink() {
        viewModelScope.launch {
            _state.update { it.copy(loading = true) }
            try {
                api.unlink()
            } catch (e: ApiException) {
                // Sem conexão: apaga localmente mesmo assim. Revogue também pelo painel.
            }
            wipeLocal("Celular desvinculado. Para usar de novo, gere um novo QR Code no painel.")
        }
    }

    private fun wipeLocal(message: String) {
        runCatching { DeviceKey.delete() }
        prefs.clear()
        _state.value = UiState(screen = Screen.PAIRING, message = message)
    }

    private fun handleError(e: ApiException) {
        when (e.code) {
            "device_revoked", "device_unknown" ->
                wipeLocal(e.message ?: "Este celular foi revogado. Vincule novamente.")
            else -> _state.update { it.copy(loading = false, message = e.message) }
        }
    }
}

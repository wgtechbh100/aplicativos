package br.com.wgtech.authenticator

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import br.com.wgtech.authenticator.ui.AppRoot
import br.com.wgtech.authenticator.ui.theme.WGTechTheme

class MainActivity : ComponentActivity() {

    private val vm: AppViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Impede capturas de tela e prévia no seletor de apps (códigos e solicitações).
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContent {
            WGTechTheme {
                AppRoot(vm)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // Ao abrir (ou voltar para) o app, busca as solicitações pendentes no servidor.
        vm.refresh()
    }
}

package br.com.wgtech.authenticator.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import br.com.wgtech.authenticator.AppViewModel
import br.com.wgtech.authenticator.R
import br.com.wgtech.authenticator.Screen
import br.com.wgtech.authenticator.UiState
import br.com.wgtech.authenticator.data.AuthRequest
import br.com.wgtech.authenticator.data.HistoryItem
import br.com.wgtech.authenticator.ui.theme.Cyan
import br.com.wgtech.authenticator.ui.theme.Danger
import br.com.wgtech.authenticator.ui.theme.ElectricBlue
import br.com.wgtech.authenticator.ui.theme.Graphite
import br.com.wgtech.authenticator.ui.theme.GraphiteCard
import br.com.wgtech.authenticator.ui.theme.GraphiteLine
import br.com.wgtech.authenticator.ui.theme.Success
import br.com.wgtech.authenticator.ui.theme.TextMuted
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.delay

private val BigButton = Modifier
    .fillMaxWidth()
    .heightIn(min = 56.dp)

@Composable
fun AppRoot(vm: AppViewModel) {
    val state by vm.state.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }

    LaunchedEffect(state.message) {
        state.message?.let {
            snackbar.showSnackbar(it)
            vm.consumeMessage()
        }
    }

    Scaffold(
        containerColor = Graphite,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = { if (state.screen == Screen.HOME) HomeTopBar(state, vm) },
    ) { padding ->
        Box(
            Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            when (state.screen) {
                Screen.PAIRING -> PairingScreen(state, vm)
                Screen.PENDING_ACTIVATION -> PendingActivationScreen(state, vm)
                Screen.HOME -> HomeScreen(state, vm)
            }
            if (state.loading) {
                LinearProgressIndicator(Modifier.fillMaxWidth().align(Alignment.TopCenter), color = Cyan)
            }
        }
    }
}

/* ------------------------------------------------------------------ vinculação */

@Composable
private fun Logo(size: Int = 120) {
    Image(
        painter = painterResource(R.drawable.wg_shield),
        contentDescription = "WG TECH",
        modifier = Modifier.size(size.dp),
    )
}

@Composable
private fun PairingScreen(state: UiState, vm: AppViewModel) {
    var manual by remember { mutableStateOf(false) }
    var server by remember { mutableStateOf("https://") }
    var code by remember { mutableStateOf("") }

    val scanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { vm.onQrScanned(it) }
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(24.dp))
        Logo(140)
        Spacer(Modifier.height(12.dp))
        Text("WG TECH", style = MaterialTheme.typography.headlineMedium, letterSpacing = 2.sp)
        Text("Authenticator", color = Cyan, style = MaterialTheme.typography.titleMedium, letterSpacing = 3.sp)
        Spacer(Modifier.height(28.dp))
        Text(
            "Vincule este celular ao painel WG TECH Remote Pro para confirmar seus acessos.",
            textAlign = TextAlign.Center,
            style = MaterialTheme.typography.bodyLarge,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            "No computador: Painel → Segurança → Gerar QR Code de vinculação.",
            textAlign = TextAlign.Center,
            color = TextMuted,
        )
        Spacer(Modifier.height(24.dp))

        Button(
            onClick = {
                scanLauncher.launch(
                    ScanOptions()
                        .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                        .setPrompt("Aponte para o QR Code do painel WG TECH")
                        .setBeepEnabled(false)
                        .setOrientationLocked(false)
                )
            },
            enabled = !state.loading,
            modifier = BigButton,
            shape = RoundedCornerShape(12.dp),
        ) { Text("Ler QR Code") }

        Spacer(Modifier.height(12.dp))
        OutlinedButton(
            onClick = { manual = !manual },
            modifier = BigButton,
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, GraphiteLine),
        ) { Text(if (manual) "Ocultar vinculação manual" else "Digitar código manualmente") }

        if (manual) {
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = server,
                onValueChange = { server = it.trim() },
                label = { Text("Endereço do painel") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = code,
                onValueChange = { code = it.uppercase().take(11) },
                label = { Text("Código de vinculação (ex.: ABCDE-FGHJK)") },
                singleLine = true,
                textStyle = MaterialTheme.typography.titleLarge.copy(fontFamily = FontFamily.Monospace, letterSpacing = 3.sp),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { vm.pair(server, code) },
                enabled = !state.loading,
                modifier = BigButton,
                shape = RoundedCornerShape(12.dp),
            ) { Text("Vincular") }
        }
    }
}

@Composable
private fun PendingActivationScreen(state: UiState, vm: AppViewModel) {
    var confirmCancel by remember { mutableStateOf(false) }
    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(24.dp))
        Logo(110)
        Spacer(Modifier.height(20.dp))
        Text("Aguardando ativação", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            "No painel, em Segurança → Celulares, confira se a impressão digital abaixo é a mesma e toque em Ativar.",
            textAlign = TextAlign.Center,
            color = TextMuted,
        )
        Spacer(Modifier.height(20.dp))
        Card(
            colors = CardDefaults.cardColors(containerColor = GraphiteCard),
            border = BorderStroke(1.dp, ElectricBlue),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Impressão digital", color = TextMuted)
                Text(
                    state.fingerprint,
                    fontSize = 34.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = Cyan,
                    letterSpacing = 3.sp,
                )
                Spacer(Modifier.height(8.dp))
                Text("Técnico: ${state.technician}")
                Text(state.server, color = TextMuted, fontSize = 13.sp)
            }
        }
        Spacer(Modifier.height(20.dp))
        Button(onClick = { vm.refresh() }, enabled = !state.loading, modifier = BigButton, shape = RoundedCornerShape(12.dp)) {
            Text("Atualizar")
        }
        Spacer(Modifier.height(12.dp))
        TextButton(onClick = { confirmCancel = true }) { Text("Cancelar vinculação", color = Danger) }
    }
    if (confirmCancel) {
        AlertDialog(
            onDismissRequest = { confirmCancel = false },
            title = { Text("Cancelar vinculação?") },
            text = { Text("A chave deste celular será apagada.") },
            confirmButton = { TextButton(onClick = { confirmCancel = false; vm.unlink() }) { Text("Cancelar vinculação", color = Danger) } },
            dismissButton = { TextButton(onClick = { confirmCancel = false }) { Text("Voltar") } },
        )
    }
}

/* ------------------------------------------------------------------- início */

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HomeTopBar(state: UiState, vm: AppViewModel) {
    var menu by remember { mutableStateOf(false) }
    var confirmUnlink by remember { mutableStateOf(false) }
    TopAppBar(
        colors = TopAppBarDefaults.topAppBarColors(containerColor = Graphite),
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Logo(34)
                Spacer(Modifier.width(10.dp))
                Column {
                    Text("WG TECH", style = MaterialTheme.typography.titleMedium)
                    Text("Authenticator", color = Cyan, fontSize = 12.sp)
                }
            }
        },
        actions = {
            IconButton(onClick = { vm.refresh() }, enabled = !state.loading) {
                Icon(Icons.Filled.Refresh, contentDescription = "Atualizar")
            }
            IconButton(onClick = { menu = true }) {
                Icon(Icons.Filled.MoreVert, contentDescription = "Mais opções")
            }
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                DropdownMenuItem(
                    text = { Text("Desvincular este celular") },
                    onClick = { menu = false; confirmUnlink = true },
                )
            }
        },
    )
    if (confirmUnlink) {
        AlertDialog(
            onDismissRequest = { confirmUnlink = false },
            title = { Text("Desvincular este celular?") },
            text = { Text("Este celular deixará de aprovar acessos e a chave segura será apagada. Para voltar a usar, gere um novo QR Code no painel.") },
            confirmButton = {
                TextButton(onClick = { confirmUnlink = false; vm.unlink() }) { Text("Desvincular", color = Danger) }
            },
            dismissButton = { TextButton(onClick = { confirmUnlink = false }) { Text("Cancelar") } },
        )
    }
}

@Composable
private fun HomeScreen(state: UiState, vm: AppViewModel) {
    var tab by remember { mutableIntStateOf(0) }
    var confirming by remember { mutableStateOf<AuthRequest?>(null) }
    var denying by remember { mutableStateOf<AuthRequest?>(null) }

    Column(Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = tab, containerColor = Graphite, contentColor = Cyan) {
            Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Solicitações (${state.requests.size})") })
            Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("Histórico") })
        }
        if (tab == 0) {
            LazyColumn(
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
                modifier = Modifier.fillMaxSize(),
            ) {
                item {
                    Text(
                        "Técnico: ${state.technician}" + if (state.phoneMasked.isNotBlank()) " · WhatsApp ${state.phoneMasked}" else "",
                        color = TextMuted, fontSize = 13.sp,
                    )
                    state.lastUpdated?.let { Text("Atualizado às $it", color = TextMuted, fontSize = 13.sp) }
                }
                if (state.requests.isEmpty()) {
                    item { EmptyRequests(state, vm) }
                }
                items(state.requests, key = { it.id }) { req ->
                    RequestCard(req, onConfirm = { confirming = req }, onDeny = { denying = req })
                }
            }
        } else {
            HistoryList(state.history)
        }
    }

    confirming?.let { req ->
        ConfirmCodeDialog(req, loading = state.loading, onDismiss = { confirming = null }) { code, done ->
            vm.confirm(req, code) { ok -> done(ok); if (ok) confirming = null }
        }
    }
    denying?.let { req ->
        AlertDialog(
            onDismissRequest = { denying = null },
            title = { Text("Recusar acesso ${req.ref}?") },
            text = { Text("A tentativa de ${req.browser} (IP ${req.ip}) será encerrada e não poderá ser reaberta. Se foi você, faça login de novo no painel.") },
            confirmButton = {
                TextButton(onClick = { vm.deny(req); denying = null }) { Text("Recusar acesso", color = Danger) }
            },
            dismissButton = { TextButton(onClick = { denying = null }) { Text("Voltar") } },
        )
    }
}

@Composable
private fun EmptyRequests(state: UiState, vm: AppViewModel) {
    Column(
        Modifier
            .fillMaxWidth()
            .padding(top = 40.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Logo(90)
        Spacer(Modifier.height(16.dp))
        Text("Nenhuma solicitação pendente", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(6.dp))
        Text(
            "Quando você fizer login no painel, o código chega pelo WhatsApp. Abra este app e toque em Atualizar.",
            textAlign = TextAlign.Center, color = TextMuted,
        )
        Spacer(Modifier.height(20.dp))
        Button(onClick = { vm.refresh() }, enabled = !state.loading, modifier = BigButton, shape = RoundedCornerShape(12.dp)) {
            Text("Atualizar")
        }
    }
}

@Composable
private fun RequestCard(req: AuthRequest, onConfirm: () -> Unit, onDeny: () -> Unit) {
    var remaining by remember(req.id, req.fetchedAtMillis) { mutableIntStateOf(req.codeExpiresIn) }
    LaunchedEffect(req.id, req.fetchedAtMillis) {
        while (true) {
            val elapsed = ((System.currentTimeMillis() - req.fetchedAtMillis) / 1000L).toInt()
            remaining = (req.codeExpiresIn - elapsed).coerceAtLeast(0)
            if (remaining == 0) break
            delay(1000)
        }
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = GraphiteCard),
        border = BorderStroke(1.dp, GraphiteLine),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Text("Solicitação", color = TextMuted, fontSize = 13.sp)
                    Text(
                        req.ref, fontSize = 38.sp, fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace, color = Cyan, letterSpacing = 6.sp,
                    )
                }
                Box(
                    Modifier
                        .background(if (remaining > 0) ElectricBlue.copy(alpha = 0.18f) else Danger.copy(alpha = 0.18f), RoundedCornerShape(10.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Text(
                        if (remaining > 0) "%d:%02d".format(remaining / 60, remaining % 60) else "código vencido",
                        fontWeight = FontWeight.Bold,
                        color = if (remaining > 0) Color.White else Danger,
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            Detail("Horário", req.createdAt)
            Detail("Finalidade", req.purpose)
            Detail("Navegador", req.browser)
            Detail("IP", req.ip)
            Detail("Tentativas restantes", req.attemptsLeft.toString())
            Spacer(Modifier.height(14.dp))
            Button(onClick = onConfirm, modifier = BigButton, shape = RoundedCornerShape(12.dp)) {
                Text("Confirmar com código")
            }
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onDeny,
                modifier = BigButton,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, Danger.copy(alpha = 0.6f)),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = Danger),
            ) { Text("Recusar acesso") }
            if (remaining == 0) {
                Spacer(Modifier.height(8.dp))
                Text("O código venceu. No painel, toque em “Reenviar código” e depois em Atualizar aqui.", color = TextMuted, fontSize = 13.sp)
            }
        }
    }
}

@Composable
private fun Detail(label: String, value: String) {
    Row(Modifier.padding(vertical = 2.dp)) {
        Text("$label: ", color = TextMuted)
        Text(value)
    }
}

@Composable
private fun ConfirmCodeDialog(
    req: AuthRequest,
    loading: Boolean,
    onDismiss: () -> Unit,
    onSubmit: (String, (Boolean) -> Unit) -> Unit,
) {
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = GraphiteCard,
        title = { Text("Confirmar acesso ${req.ref}") },
        text = {
            Column {
                Text("Confira se a solicitação ${req.ref} é a mesma mostrada no navegador. Depois digite o código de 6 dígitos recebido no WhatsApp.", color = TextMuted)
                Spacer(Modifier.height(14.dp))
                OutlinedTextField(
                    value = code,
                    onValueChange = { v -> code = v.filter { it.isDigit() }.take(6) },
                    singleLine = true,
                    placeholder = { Text("••••••", fontSize = 30.sp, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth()) },
                    textStyle = MaterialTheme.typography.headlineMedium.copy(
                        fontSize = 34.sp, letterSpacing = 10.sp, textAlign = TextAlign.Center, fontFamily = FontFamily.Monospace,
                    ),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    busy = true
                    onSubmit(code) { ok -> busy = false; if (!ok) code = "" }
                },
                enabled = code.length == 6 && !busy && !loading,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.heightIn(min = 52.dp),
            ) {
                if (busy) CircularProgressIndicator(Modifier.size(20.dp), color = Color.White, strokeWidth = 2.dp)
                else Text("Confirmar")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text("Voltar") } },
    )
}

@Composable
private fun HistoryList(history: List<HistoryItem>) {
    if (history.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.TopCenter) {
            Text("Sem registros ainda.", color = TextMuted)
        }
        return
    }
    LazyColumn(contentPadding = PaddingValues(16.dp), modifier = Modifier.fillMaxSize()) {
        items(history) { h ->
            Column(Modifier.padding(vertical = 10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(h.ref, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = Cyan, fontSize = 20.sp)
                    Spacer(Modifier.width(12.dp))
                    Text(
                        h.statusLabel,
                        fontWeight = FontWeight.SemiBold,
                        color = when (h.status) {
                            "consumed" -> Success
                            "denied", "locked" -> Danger
                            else -> TextMuted
                        },
                    )
                }
                Text(h.createdAt + (h.viaLabel?.let { " · $it" } ?: ""), color = TextMuted, fontSize = 13.sp)
                Text("${h.browser} · WhatsApp ${h.phoneMasked}", color = TextMuted, fontSize = 13.sp)
            }
            HorizontalDivider(color = GraphiteLine)
        }
    }
}

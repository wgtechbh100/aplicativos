<?php
declare(strict_types=1);

/**
 * Testes de ponta a ponta do WG TECH Authenticator.
 *
 * Sobe o servidor PHP embutido (painel) e uma WhatsApp API falsa, e exercita o fluxo real
 * por HTTP: navegadores com cookies separados e um "aparelho" que assina as requisições
 * exatamente como o APK (EC P-256 + SHA256withECDSA).
 *
 * Uso:  WGA_CONFIG=/caminho/config-de-teste.php php tests/e2e_test.php
 * (o banco configurado é APAGADO e recriado — use um banco exclusivo de teste)
 */

$root = dirname(__DIR__);
require $root . '/src/bootstrap.php';

use WgAuth\{App, Crypto, Devices, Messaging\WgTechApiSender, TwoFactor};

const APP = 'http://127.0.0.1:8088';
$mockDir = sys_get_temp_dir() . '/wga-mock';
@mkdir($mockDir, 0700, true);
@unlink("$mockDir/outbox.jsonl");
file_put_contents("$mockDir/mode", 'ok');

/* ---------------------------------------------------------------- infraestrutura */

$procs = [];
function startServer(string $cmd, array $env): mixed
{
    $p = proc_open($cmd, [['pipe', 'r'], ['file', '/tmp/wga-srv.log', 'a'], ['file', '/tmp/wga-srv.log', 'a']], $pipes, null, $env + getenv());
    usleep(400000);
    return $p;
}
function stopServer($p): void
{
    $s = proc_get_status($p);
    if ($s['running']) {
        posix_kill($s['pid'], SIGTERM);
        exec('pkill -P ' . $s['pid'] . ' 2>/dev/null');
    }
    proc_close($p);
}
$cfg = getenv('WGA_CONFIG');
$mockCmd = 'exec php -S 127.0.0.1:8099 ' . escapeshellarg("$root/tests/mock_whatsapp.php");
// Servidor sob teste: PHP (padrão) ou Node.js/ZentexNode (WGA_APP_CMD="exec node /caminho/node/server.js")
$appCmd = getenv('WGA_APP_CMD') ?: 'exec php -S 127.0.0.1:8088 -t ' . escapeshellarg("$root/public");
$cli = getenv('WGA_CLI') ? explode(' ', getenv('WGA_CLI')) : ['php', "$root/bin/wgtech.php"];
$mock = startServer($mockCmd, ['MOCK_DIR' => $mockDir]);
$app = startServer($appCmd, ['WGA_CONFIG' => $cfg, 'PHP_CLI_SERVER_WORKERS' => '6']);
register_shutdown_function(function () use (&$mock, &$app) { @stopServer($mock); @stopServer($app); });

$db = App::db();
foreach (['wga_audit', 'wga_device_nonces', 'wga_pairing_codes', 'wga_recovery_codes', 'wga_devices', 'wga_auth_requests', 'wga_rate_limits', 'wga_users'] as $t) {
    $db->run("DELETE FROM $t");
}

$pass = 0; $failures = [];
function check(bool $cond, string $name): void
{
    global $pass, $failures;
    if ($cond) { $pass++; echo "  ✔ $name\n"; } else { $failures[] = $name; echo "  ✘ $name\n"; }
}
function section(string $t): void { echo "\n▶ $t\n"; }
function resetLimits(): void { App::db()->run('DELETE FROM wga_rate_limits'); }

final class Browser
{
    private string $jar;
    public string $ua;
    public ?string $csrf = null;
    public function __construct(string $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36')
    {
        $this->jar = tempnam(sys_get_temp_dir(), 'jar');
        $this->ua = $ua;
    }
    public function req(string $method, string $path, ?array $form = null, ?array $json = null, bool $sendCsrf = true): array
    {
        $ch = curl_init(APP . '/' . ltrim($path, '/'));
        $h = ['User-Agent: ' . $this->ua, 'Accept: application/json, text/html'];
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEJAR => $this->jar, CURLOPT_COOKIEFILE => $this->jar, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_TIMEOUT => 20]);
        if ($form !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($form));
        }
        if ($json !== null) {
            $h[] = 'Content-Type: application/json';
            if ($sendCsrf && $this->csrf) $h[] = 'X-CSRF-Token: ' . $this->csrf;
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($json));
        }
        curl_setopt($ch, CURLOPT_HTTPHEADER, $h);
        $raw = (string) curl_exec($ch);
        $hs = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        $headers = substr($raw, 0, $hs); $body = substr($raw, $hs);
        preg_match('/^Location:\s*(\S+)/mi', $headers, $m);
        if (preg_match('/(?:name="csrf" value|data-csrf)="([^"]+)"/', $body, $c)) $this->csrf = $c[1];
        return ['code' => $code, 'body' => $body, 'json' => json_decode($body, true), 'location' => $m[1] ?? null];
    }
    public function sessionId(): ?string
    {
        foreach (file($this->jar) ?: [] as $l) if (preg_match('/\tWGTECHSESS\t(\S+)/', $l, $m)) return $m[1];
        return null;
    }
    public function login(string $user = 'tecnico', string $pw = 'SenhaForte#2026'): array
    {
        $this->req('GET', 'login.php');
        $r = $this->req('POST', 'login.php', ['csrf' => $this->csrf, 'username' => $user, 'password' => $pw]);
        if ($r['location'] === 'verificar.php') $this->req('GET', 'verificar.php');
        return $r;
    }
    public function status(): array { return $this->req('GET', 'api/2fa/status.php')['json'] ?? []; }
    public function verify(string $code): array { return $this->req('POST', 'api/2fa/verify.php', null, ['code' => $code]); }
}

final class Device
{
    public $key; public string $der; public ?string $id = null;
    public function __construct()
    {
        $this->key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $pem = openssl_pkey_get_details($this->key)['key'];
        $this->der = base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem));
    }
    public function pair(string $code): array
    {
        $r = self::raw('POST', '/api/device/pair.php', json_encode(['code' => $code, 'public_key' => base64_encode($this->der), 'device_name' => 'Moto Teste']), []);
        if (!empty($r['json']['device_id'])) $this->id = $r['json']['device_id'];
        return $r;
    }
    public function signed(string $method, string $path, string $body = '', ?string $nonce = null, ?int $ts = null): array
    {
        $ts ??= time();
        $nonce ??= rtrim(strtr(base64_encode(random_bytes(18)), '+/', '-_'), '=');
        openssl_sign(Devices::canonical($method, $path, (string) $ts, $nonce, $body), $sig, $this->key, OPENSSL_ALGO_SHA256);
        return self::raw($method, $path, $body, ['X-WGA-Device: ' . $this->id, 'X-WGA-Timestamp: ' . $ts, 'X-WGA-Nonce: ' . $nonce, 'X-WGA-Signature: ' . base64_encode($sig)]);
    }
    public function handle(string $method, string $path, string $body = ''): \CurlHandle
    {
        $nonce = rtrim(strtr(base64_encode(random_bytes(18)), '+/', '-_'), '=');
        openssl_sign(Devices::canonical($method, $path, (string) time(), $nonce, $body), $sig, $this->key, OPENSSL_ALGO_SHA256);
        return self::mk($method, $path, $body, ['X-WGA-Device: ' . $this->id, 'X-WGA-Timestamp: ' . time(), 'X-WGA-Nonce: ' . $nonce, 'X-WGA-Signature: ' . base64_encode($sig)]);
    }
    public function pending(): array { return $this->signed('GET', '/api/device/requests.php')['json']['requests'] ?? []; }
    public function respond(string $id, string $action, string $code = ''): array
    {
        return $this->signed('POST', '/api/device/respond.php', json_encode(['request_id' => $id, 'action' => $action, 'code' => $code]));
    }
    public static function mk(string $method, string $path, string $body, array $h): \CurlHandle
    {
        $ch = curl_init(APP . $path);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_TIMEOUT => 20, CURLOPT_HTTPHEADER => array_merge(['Content-Type: application/json'], $h)]);
        if ($method === 'POST') curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        return $ch;
    }
    public static function raw(string $method, string $path, string $body, array $h): array
    {
        $ch = self::mk($method, $path, $body, $h);
        $b = (string) curl_exec($ch);
        $c = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return ['code' => $c, 'json' => json_decode($b, true), 'body' => $b];
    }
}

function lastMessage(): ?array
{
    global $mockDir;
    $lines = is_file("$mockDir/outbox.jsonl") ? file("$mockDir/outbox.jsonl", FILE_IGNORE_NEW_LINES) : [];
    return $lines ? json_decode(end($lines), true) : null;
}
function lastCode(): ?string
{
    $m = lastMessage();
    return ($m && preg_match('/Código de acesso: (\d{6})/u', $m['message'], $x)) ? $x[1] : null;
}
function setMock(string $mode): void { global $mockDir; file_put_contents("$mockDir/mode", $mode); }
function reqRow(string $ref): array { return App::db()->one('SELECT * FROM wga_auth_requests WHERE ref = ? ORDER BY id DESC LIMIT 1', [$ref]); }
function backdate(int $id, array $cols): void
{
    foreach ($cols as $c => $sec) App::db()->run("UPDATE wga_auth_requests SET $c = ? WHERE id = ?", [App::nowSql(-$sec), $id]);
}

/* ------------------------------------------------------------------- testes */

section('Unidade: gerador de código e adaptador');
Crypto::$intSource = fn() => 42781;
check(Crypto::sixDigitCode() === '042781', 'código 42781 vira "042781" (zero à esquerda preservado)');
Crypto::$intSource = fn() => 7;
check(Crypto::sixDigitCode() === '000007', 'código 7 vira "000007"');
Crypto::$intSource = null;
$lens = []; for ($i = 0; $i < 2000; $i++) $lens[strlen(Crypto::sixDigitCode())] = 1;
check(array_keys($lens) === [6], '2000 códigos aleatórios sempre com 6 dígitos');
$nc = (new WgTechApiSender(['contract_confirmed' => false, 'base_url' => 'http://127.0.0.1:8099', 'token' => 'x']))->send('+5511999990000', 'x');
check($nc->status === 'not_configured', 'adaptador não envia nada enquanto o contrato não for confirmado');

section('Cadastro do proprietário e verificação do WhatsApp (CLI)');
$env = ['WGA_CONFIG' => $cfg, 'WGA_PASSWORD' => 'SenhaForte#2026'];
$p = proc_open([...$cli, 'user:create', 'tecnico', 'Wagner Técnico', '--owner', '--external=17'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pp, null, $env + getenv());
$outCreate = stream_get_contents($pp[1]); proc_close($p);
preg_match_all('/\d+\. ([A-Z0-9]{5}-[A-Z0-9]{5})/', $outCreate, $rm);
$recovery = $rm[1];
check(count($recovery) === 10, 'proprietário criado e 10 códigos de recuperação exibidos uma única vez');
$p = proc_open([...$cli, 'phone:verify', 'tecnico', '+55 (11) 98765-0042'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pp, null, ['WGA_CONFIG' => $cfg] + getenv());
for ($i = 0; $i < 40 && !lastMessage(); $i++) usleep(100000);
preg_match('/número: (\d{6})/u', lastMessage()['message'] ?? '', $vm);
fwrite($pp[0], ($vm[1] ?? '') . "\n"); fclose($pp[0]);
$outVerify = stream_get_contents($pp[1]); proc_close($p);
$u = App::db()->one("SELECT * FROM wga_users WHERE username='tecnico'");
check($u['phone_e164'] === '+5511987650042' && $u['phone_verified_at'] !== null, 'número só é gravado após digitar o código recebido');
check((lastMessage()['number'] ?? '') === '5511987650042', 'API recebe o número no formato configurado (somente dígitos)');

section('Fluxo normal pelo navegador');
resetLimits();
$b = new Browser();
$sidBefore = null;
$r = $b->login();
check($r['code'] === 303 && $r['location'] === 'verificar.php', 'senha correta leva à tela de verificação (pré-sessão)');
$sidPre = $b->sessionId();
$st = $b->status();
$msg = lastMessage()['message'] ?? '';
check(str_contains($msg, "Solicitação: {$st['ref']}") && str_contains($msg, 'Validade: 3 minutos.') && str_starts_with($msg, 'WG TECH Remote Pro'), 'mensagem do WhatsApp no formato pedido, com a mesma referência da tela');
check($st['phone_masked'] === '+55 (11) •••••-0042', 'telefone mascarado no painel');
check($st['code_expires_in'] > 170 && $st['code_expires_in'] <= 180, 'validade inicial de 3 minutos');
check($b->req('GET', 'painel.php')['location'] === 'verificar.php', 'pré-sessão NÃO abre o painel (URL direta)');
check($b->req('GET', 'api/painel/clientes.php')['code'] === 401, 'pré-sessão NÃO acessa a API do painel');
check($b->req('GET', 'admin.php')['location'] === 'verificar.php', 'pré-sessão NÃO abre a área administrativa');
$code = lastCode();
$row = reqRow($st['ref']);
$dbDump = json_encode(App::db()->all('SELECT * FROM wga_auth_requests')) . json_encode(App::db()->all('SELECT * FROM wga_audit'));
check(!str_contains($dbDump, $code) && strlen($row['code_hmac']) === 64, 'banco guarda só o HMAC (código não aparece em tabelas nem no histórico)');
$v = $b->verify($code);
check(($v['json']['ok'] ?? false) === true, 'código correto libera o login');
check($b->sessionId() !== $sidPre, 'identificador de sessão renovado ao liberar o painel');
check($b->req('GET', 'painel.php')['code'] === 200, 'painel abre após a segunda etapa');
check(($b->req('GET', 'api/painel/clientes.php')['json']['ok'] ?? false) === true, 'API do painel responde após a segunda etapa');
check(reqRow($st['ref'])['status'] === 'consumed', 'solicitação marcada como consumida');
$anon = new Browser();
check($anon->req('GET', 'painel.php')['location'] === 'login.php', 'sem login, URL protegida volta para o login');
check($anon->req('GET', 'api/2fa/status.php')['code'] === 401, 'sem pré-sessão, não há status para consultar');

section('Código iniciado por zero (ponta a ponta)');
resetLimits();
$b0 = new Browser(); $b0->login(); $st0 = $b0->status(); $r0 = reqRow($st0['ref']);
App::db()->run('UPDATE wga_auth_requests SET code_hmac = ? WHERE id = ?', [Crypto::codeHmac($r0['public_id'], (int) $r0['code_generation'], '042781'), $r0['id']]);
check(($b0->verify('42781')['json']['error'] ?? '') === 'code_format', '"42781" (sem o zero) é rejeitado como formato inválido');
check(($b0->verify('042781')['json']['ok'] ?? false) === true, '"042781" é aceito');

section('Código incorreto e limite de 5 tentativas');
resetLimits();
$bw = new Browser(); $bw->login(); $good = lastCode(); $bad = $good === '111111' ? '222222' : '111111';
$w1 = $bw->verify($bad);
check($w1['code'] === 422 && ($w1['json']['attempts_left'] ?? 0) === 4, 'código errado: restam 4 tentativas');
for ($i = 0; $i < 3; $i++) $bw->verify($bad);
$w5 = $bw->verify($bad);
check($w5['code'] === 423 && $w5['json']['error'] === 'locked', '5ª tentativa errada encerra a solicitação');
check(($bw->verify($good)['json']['error'] ?? '') === 'closed', 'depois de bloqueada, nem o código certo funciona');
check($bw->req('GET', 'painel.php')['location'] === 'verificar.php', 'painel continua bloqueado');

section('CSRF');
resetLimits();
$bc = new Browser(); $bc->login();
check($bc->req('POST', 'api/2fa/verify.php', null, ['code' => lastCode()], false)['code'] === 403, 'POST sem token CSRF é recusado');
check($bc->req('POST', 'login.php', ['username' => 'tecnico', 'password' => 'x'])['code'] === 200 && str_contains($bc->req('POST', 'login.php', ['username' => 'tecnico', 'password' => 'x'])['body'], 'Sessão expirada'), 'login sem CSRF é recusado');

section('Código vencido e reenvio');
resetLimits();
$be = new Browser(); $be->login(); $ste = $be->status(); $re = reqRow($ste['ref']); $oldCode = lastCode();
$rs = $be->req('POST', 'api/2fa/resend.php', null, []);
check($rs['code'] === 429 && $rs['json']['error'] === 'resend_wait', 'reenvio antes de 60 s é bloqueado');
$be->verify($oldCode === '999999' ? '999998' : '999999'); // 1 tentativa errada
backdate((int) $re['id'], ['code_expires_at' => 1, 'last_sent_at' => 61]);
$ex = $be->verify($oldCode);
check($ex['code'] === 410 && $ex['json']['error'] === 'code_expired', 'código vencido é recusado com aviso para reenviar');
$rs2 = $be->req('POST', 'api/2fa/resend.php', null, []);
$newCode = lastCode();
check(($rs2['json']['ok'] ?? false) && $rs2['json']['code_expires_in'] >= 170, 'reenvio após 60 s gera novo código com nova validade');
check((int) reqRow($ste['ref'])['attempts'] === 1 && $rs2['json']['attempts_left'] === 4, 'reenvio preserva a contagem de tentativas');
check(lastMessage() && str_contains(lastMessage()['message'], "Solicitação: {$ste['ref']}"), 'reenvio mantém a mesma referência');
if ($newCode !== $oldCode) {
    backdate((int) $re['id'], []);
    check(($be->verify($oldCode)['json']['error'] ?? '') === 'code_invalid', 'código anterior deixa de valer após o reenvio');
}
check(($be->verify($newCode)['json']['ok'] ?? false) === true, 'novo código libera o acesso');

section('Vinculação do celular (QR de uso único + ativação pelo proprietário)');
$admin = $b; // sessão completa do proprietário
$a = $admin->req('GET', 'admin.php');
check($a['code'] === 200 && str_contains($a['body'], 'Vincular celular'), 'área administrativa abre com login completo');
$a = $admin->req('POST', 'admin.php', ['csrf' => $admin->csrf, 'action' => 'pair_new']);
preg_match('/data-payload="([^"]+)"/', $a['body'], $pm);
parse_str(parse_url(html_entity_decode($pm[1] ?? ''), PHP_URL_QUERY) ?: '', $q);
preg_match('/<code class="big">([A-Z0-9-]+)</', $a['body'], $mc);
check(!empty($q['c']) && $q['s'] === 'http://127.0.0.1:8088' && str_replace('-', '', $mc[1] ?? '') === $q['c'], 'QR traz servidor + código; código manual equivalente exibido');
$dev = new Device();
$pr = $dev->pair($q['c']);
check(($pr['json']['status'] ?? '') === 'pending' && preg_match('/^[0-9A-F]{4}-[0-9A-F]{4}$/', $pr['json']['fingerprint'] ?? ''), 'celular vinculado fica aguardando ativação, com impressão digital');
$dev2 = new Device();
check($dev2->pair($q['c'])['code'] === 410, 'mesmo QR não pode ser usado duas vezes');
check($dev->signed('GET', '/api/device/requests.php')['code'] === 403, 'antes da ativação o celular não vê solicitações');
check(($dev->signed('GET', '/api/device/status.php')['json']['status'] ?? '') === 'pending', 'celular consulta o próprio status de ativação');
$devRow = App::db()->one('SELECT * FROM wga_devices WHERE public_id = ?', [$dev->id]);
$a = $admin->req('GET', 'admin.php');
check(str_contains($a['body'], $pr['json']['fingerprint']), 'painel mostra a mesma impressão digital para conferência');
$admin->req('POST', 'admin.php', ['csrf' => $admin->csrf, 'action' => 'activate', 'device_id' => $devRow['id']]);
check(($dev->signed('GET', '/api/device/status.php')['json']['status'] ?? '') === 'active', 'proprietário ativa o celular no painel');

section('Segurança da API do aparelho');
$n = 'NonceFixoParaTeste1234';
$first = $dev->signed('GET', '/api/device/requests.php', '', $n);
check($first['code'] === 200 && $dev->signed('GET', '/api/device/requests.php', '', $n)['code'] === 401, 'requisição repetida (mesmo nonce) é recusada');
$fake = new Device(); $fake->id = $dev->id;
check($fake->signed('GET', '/api/device/requests.php')['code'] === 401, 'assinatura com outra chave é recusada');
check($dev->signed('GET', '/api/device/requests.php', '', null, time() - 3600)['code'] === 401, 'relógio muito diferente é recusado');
check(Device::raw('GET', '/api/device/requests.php', '', [])['code'] === 401, 'sem assinatura não há acesso');

section('Confirmação pelo APK e isolamento entre navegadores');
resetLimits();
$bB = new Browser('Mozilla/5.0 (Windows NT 10.0) Gecko/20100101 Firefox/133.0');
$bC = new Browser();
$bB->login(); $codeB = lastCode(); $stB = $bB->status();
$bC->login(); $stC = $bC->status();
$pend = $dev->pending();
$mine = array_values(array_filter($pend, fn($x) => $x['ref'] === $stB['ref']))[0] ?? null;
check($mine !== null && count($pend) >= 2, 'APK lista as solicitações pendentes do técnico');
check($mine && $mine['browser'] === 'Firefox 133 · Windows' && $mine['purpose'] === 'Acesso ao painel de suporte' && $mine['created_at'], 'APK recebe horário, finalidade, navegador e referência');
$ok = $dev->respond($mine['id'], 'confirm', $codeB);
check(($ok['json']['ok'] ?? false) === true, 'APK confirma com o código do WhatsApp');
check(($bC->status()['status'] ?? '') === 'pending', 'outro navegador (outra tentativa) continua pendente');
$cC = $bC->req('POST', 'api/2fa/complete.php', null, []);
check($cC['code'] === 409 && $bC->req('GET', 'painel.php')['location'] === 'verificar.php', 'aprovar uma tentativa NÃO libera outro navegador');
$thief = new Browser();
check(in_array($thief->req('POST', 'api/2fa/complete.php', null, [])['code'], [401, 403], true), 'navegador sem pré-sessão não consegue concluir');
check(($bB->status()['status'] ?? '') === 'approved', 'navegador original detecta a aprovação');
$cB = $bB->req('POST', 'api/2fa/complete.php', null, []);
check(($cB['json']['ok'] ?? false) && $bB->req('GET', 'painel.php')['code'] === 200, 'somente a pré-sessão original conclui o login');
check(in_array($bB->req('POST', 'api/2fa/complete.php', null, [])['code'], [401, 403], true), 'conclusão não pode ser repetida');
check($dev->respond($mine['id'], 'confirm', $codeB)['code'] === 409, 'solicitação consumida permanece encerrada');

section('Recusa no celular');
resetLimits();
$bD = new Browser(); $bD->login(); $codeD = lastCode(); $stD = $bD->status();
$reqD = array_values(array_filter($dev->pending(), fn($x) => $x['ref'] === $stD['ref']))[0];
check(($dev->respond($reqD['id'], 'deny')['json']['ok'] ?? false) === true, 'APK recusa o acesso');
check(($bD->status()['status'] ?? '') === 'denied', 'navegador vê a recusa');
check(($bD->verify($codeD)['json']['error'] ?? '') === 'closed', 'código correto não reabre uma solicitação recusada');
check(($bD->req('POST', 'api/2fa/resend.php', null, [])['json']['error'] ?? '') === 'closed', 'reenvio também não reabre');

section('Código incorreto no APK conta tentativa compartilhada');
resetLimits();
$bE = new Browser(); $bE->login(); $codeE = lastCode(); $stE = $bE->status();
$reqE = array_values(array_filter($dev->pending(), fn($x) => $x['ref'] === $stE['ref']))[0];
$wr = $dev->respond($reqE['id'], 'confirm', $codeE === '123456' ? '654321' : '123456');
check($wr['code'] === 422 && ($bE->status()['attempts_left'] ?? 0) === 4, 'erro no APK reduz as tentativas também no painel');
$bE->verify($codeE);

section('Duas confirmações simultâneas (APK + painel, e APK + APK)');
$singleOk = true; $consumedOk = true;
for ($round = 0; $round < 6; $round++) {
    resetLimits();
    $bx = new Browser(); $bx->login(); $cx = lastCode(); $sx = $bx->status();
    $rid = array_values(array_filter($dev->pending(), fn($x) => $x['ref'] === $sx['ref']))[0]['id'];
    $mh = curl_multi_init();
    $h1 = $dev->handle('POST', '/api/device/respond.php', json_encode(['request_id' => $rid, 'action' => 'confirm', 'code' => $cx]));
    $h2 = $dev->handle('POST', '/api/device/respond.php', json_encode(['request_id' => $rid, 'action' => 'confirm', 'code' => $cx]));
    curl_multi_add_handle($mh, $h1); curl_multi_add_handle($mh, $h2);
    // terceira chamada: o navegador digitando o mesmo código ao mesmo tempo
    $bh = null;
    if ($round % 2 === 0) {
        $bh = curl_init(APP . '/api/2fa/verify.php');
        $jarRef = (new ReflectionProperty(Browser::class, 'jar'))->getValue($bx);
        curl_setopt_array($bh, [CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode(['code' => $cx]), CURLOPT_COOKIEFILE => $jarRef, CURLOPT_COOKIEJAR => $jarRef, CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-CSRF-Token: ' . $bx->csrf, 'User-Agent: ' . $bx->ua]]);
        curl_multi_add_handle($mh, $bh);
    }
    do { curl_multi_exec($mh, $running); curl_multi_select($mh); } while ($running);
    $codes = [curl_getinfo($h1, CURLINFO_RESPONSE_CODE), curl_getinfo($h2, CURLINFO_RESPONSE_CODE)];
    $bres = $bh ? json_decode(curl_multi_getcontent($bh), true) : null;
    foreach (array_filter([$h1, $h2, $bh]) as $hh) { curl_multi_remove_handle($mh, $hh); curl_close($hh); }
    unset($hh, $h1, $h2);
    $bh = $bres !== null; // libera o handle do navegador (grava o cookie renovado no arquivo)
    if (!$bh) {
        // só APK + APK: exatamente uma aprovação
        sort($codes);
        $singleOk = $singleOk && $codes === [200, 409];
        $bx->req('POST', 'api/2fa/complete.php', null, []);
    } else {
        // APK + APK + navegador: no máximo uma aprovação do APK; o login conclui uma única vez
        $apkOk = count(array_filter($codes, fn($c) => $c === 200));
        $singleOk = $singleOk && $apkOk <= 1;
        if (!($bres['ok'] ?? false)) $bx->req('POST', 'api/2fa/complete.php', null, []);
    }
    $rowx = reqRow($sx['ref']);
    $done = (int) App::db()->one("SELECT COUNT(*) c FROM wga_audit WHERE request_id = ? AND event = 'login_completed'", [$rowx['id']])['c'];
    $pg = $bx->req('GET', 'painel.php')['code'];
    if (!($rowx['status'] === 'consumed' && $done === 1 && $pg === 200)) echo "    [rodada $round] status={$rowx['status']} conclusoes=$done painel=$pg apk=" . json_encode($codes) . ' nav=' . json_encode($bres) . "\n";
    $consumedOk = $consumedOk && $rowx['status'] === 'consumed' && $done === 1 && $pg === 200;
    curl_multi_close($mh);
}
check($singleOk, 'confirmações simultâneas: apenas uma aprovação vence (6 rodadas)');
check($consumedOk, 'login concluído exatamente uma vez por solicitação');

section('Falha da WhatsApp API');
resetLimits();
setMock('503');
$bf = new Browser(); $lf = $bf->login(); $sf = $bf->status();
check($lf['location'] === 'verificar.php' && $sf['delivery_status'] === 'failed', 'HTTP 503: acesso fica pendente com aviso de falha');
check($bf->req('GET', 'painel.php')['location'] === 'verificar.php' && $bf->req('POST', 'api/2fa/complete.php', null, [])['code'] === 409, 'falha de envio NUNCA libera o login');
check($sf['resend_in'] <= 10, 'nova tentativa liberada em até 10 s após falha');
setMock('nack');
backdate((int) reqRow($sf['ref'])['id'], ['last_sent_at' => 11]);
$bf->req('POST', 'api/2fa/resend.php', null, []);
check(($bf->status()['delivery_status'] ?? '') === 'failed', 'HTTP 200 sem confirmação de aceite também conta como falha');
stopServer($mock);
backdate((int) reqRow($sf['ref'])['id'], ['last_sent_at' => 11]);
$bf->req('POST', 'api/2fa/resend.php', null, []);
check(($bf->status()['delivery_status'] ?? '') === 'failed', 'API fora do ar (conexão recusada): continua pendente');
$mock = startServer($mockCmd, ['MOCK_DIR' => $mockDir]);
setMock('ok');
backdate((int) reqRow($sf['ref'])['id'], ['last_sent_at' => 11]);
$bf->req('POST', 'api/2fa/resend.php', null, []);
check(($bf->status()['delivery_status'] ?? '') === 'accepted' && ($bf->verify(lastCode())['json']['ok'] ?? false), 'após "Tentar novamente" com a API de volta, o login conclui');

section('Códigos de recuperação');
resetLimits();
$br = new Browser(); $br->login(); $str = $br->status();
check(($br->req('POST', 'api/2fa/recovery.php', null, ['code' => strtolower($recovery[0])])['json']['ok'] ?? false) === true, 'código de recuperação libera o acesso (uso único)');
$log = App::db()->one("SELECT * FROM wga_audit WHERE event='recovery_used' ORDER BY id DESC LIMIT 1");
check($log && $log['request_ref'] === $str['ref'], 'uso registrado no histórico com a referência');
$br2 = new Browser(); $br2->login();
check(($br2->req('POST', 'api/2fa/recovery.php', null, ['code' => $recovery[0]])['json']['error'] ?? '') === 'recovery_invalid', 'mesmo código de recuperação não funciona duas vezes');

section('Celular revogado');
$admin->req('GET', 'admin.php');
$admin->req('POST', 'admin.php', ['csrf' => $admin->csrf, 'action' => 'revoke', 'device_id' => $devRow['id']]);
$rv = $dev->signed('GET', '/api/device/requests.php');
check($rv['code'] === 403 && $rv['json']['error'] === 'device_revoked', 'celular revogado não lista mais solicitações');
$pendR = App::db()->one("SELECT public_id FROM wga_auth_requests WHERE status='pending' ORDER BY id DESC LIMIT 1");
check($dev->respond($pendR['public_id'] ?? 'x', 'confirm', '000000')['code'] === 403, 'celular revogado não consegue aprovar');
$a = $admin->req('POST', 'admin.php', ['csrf' => $admin->csrf, 'action' => 'pair_new']);
preg_match('/data-payload="[^"]*c=([A-Z0-9]+)"/', $a['body'], $pm2);
$dev3 = new Device();
check(($dev3->pair($pm2[1] ?? '')['json']['status'] ?? '') === 'pending', 'novo celular pode ser vinculado após revogar o perdido');

section('Limites por conta e IP');
resetLimits();
$bl = new Browser(); $codesL = [];
for ($i = 0; $i < 11; $i++) $codesL[] = $bl->login('tecnico', 'senha-errada')['code'];
check(str_contains($bl->login('tecnico', 'senha-errada')['body'], 'Muitas tentativas'), 'login bloqueado após muitas tentativas para o mesmo usuário');
resetLimits();

section('Histórico e logs');
$hist = (new Device()); // novo aparelho sem acesso
$hrow = App::db()->all('SELECT event, result, request_ref, phone_masked FROM wga_audit WHERE request_ref IS NOT NULL ORDER BY id DESC LIMIT 5');
check(count($hrow) > 0 && $hrow[0]['request_ref'] !== null, 'histórico registra data, técnico, referência e resultado');
$allAudit = json_encode(App::db()->all('SELECT * FROM wga_audit'));
check(!preg_match('/\b\d{6}\b/', preg_replace('/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/', '', $allAudit)) && !str_contains($allAudit, 'token-de-teste'), 'histórico não contém códigos, tokens nem texto da mensagem');
$srvLog = (string) @file_get_contents('/tmp/wga-srv.log');
check(!str_contains($srvLog, 'Código de acesso') && !str_contains($srvLog, 'token-de-teste'), 'log do servidor não contém mensagem nem token');

echo "\n==============================\n";
echo "Aprovados: $pass   Falhas: " . count($failures) . "\n";
foreach ($failures as $f) echo "  - $f\n";
exit($failures ? 1 : 0);

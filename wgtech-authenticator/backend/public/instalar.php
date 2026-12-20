<?php
/**
 * WG TECH Authenticator — instalador pelo navegador (para hospedagem como a ZentexNode).
 *
 * 1) Envie os arquivos para a raiz do site.  2) Crie um banco MySQL no painel da hospedagem.
 * 3) Abra https://SEU-SITE/instalar.php e preencha.  Ao terminar, o instalador se tranca sozinho.
 *
 * Segurança: só funciona nas primeiras 48 horas depois do envio deste arquivo e para de vez
 * quando a instalação termina (storage/installed.lock).
 * (Escrito em sintaxe compatível com PHP 7 só para conseguir avisar se o PHP for antigo.)
 */

$root = is_dir(__DIR__ . '/src') ? __DIR__ : dirname(__DIR__);
$cfgFile = $root . '/config/config.php';
$lockFile = $root . '/storage/installed.lock';

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
header("Content-Security-Policy: default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'");

function h($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }
function page($title, $body)
{
    echo '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<meta name="robots" content="noindex"><title>' . h($title) . ' · WG TECH Authenticator</title>'
        . '<link rel="stylesheet" href="assets/app.css"><link rel="icon" href="assets/favicon.png"></head><body>'
        . '<header class="topbar"><img src="assets/shield.png" alt="" width="36" height="36"><div class="brand"><strong>WG TECH</strong> <span>Authenticator</span></div></header>'
        . '<main><section class="card narrow"><h1>' . h($title) . '</h1>' . $body . '</section></main></body></html>';
    exit;
}
function field($name, $label, $value = '', $type = 'text', $extra = '')
{
    return '<label for="' . h($name) . '">' . h($label) . '</label><input id="' . h($name) . '" name="' . h($name) . '" type="' . h($type) . '" value="' . h($value) . '" ' . $extra . '>';
}

/* ------------------------------------------------------------ travas */
if (file_exists($lockFile)) {
    http_response_code(404);
    page('Já instalado', '<p>O WG TECH Authenticator já está instalado.</p><p><a class="btn btn-primary" href="login.php">Entrar no painel</a></p><p class="muted">Por segurança, apague o arquivo instalar.php do servidor.</p>');
}
if (time() - filemtime(__FILE__) > 48 * 3600) {
    page('Instalador expirado', '<p>Por segurança, o instalador só funciona nas primeiras 48 horas depois de enviado.</p><p>Envie o arquivo <code>instalar.php</code> de novo para reabrir.</p>');
}
if (version_compare(PHP_VERSION, '8.1.0', '<')) {
    page('PHP antigo', '<p>Este site está com PHP ' . h(PHP_VERSION) . '. O WG TECH Authenticator precisa de <strong>PHP 8.1 ou mais novo</strong>.</p><p>No painel da ZentexNode, troque a versão do PHP deste site e recarregue a página.</p>');
}
$missing = [];
foreach (['pdo_mysql', 'openssl', 'curl', 'mbstring', 'json'] as $ext) {
    if (!extension_loaded($ext)) $missing[] = $ext;
}
if ($missing) {
    page('Faltam extensões do PHP', '<p>Ative no painel da hospedagem: <strong>' . h(implode(', ', $missing)) . '</strong>.</p>');
}
foreach ([$root . '/config', $root . '/storage'] as $dir) {
    if (!is_dir($dir)) @mkdir($dir, 0750, true);
    if (!is_writable($dir)) {
        page('Sem permissão de escrita', '<p>A pasta <code>' . h(basename($dir)) . '</code> precisa ter permissão de escrita (755 ou 775). Ajuste no gerenciador de arquivos e recarregue.</p>');
    }
}

session_name('WGAINSTALL');
session_set_cookie_params(['path' => '/', 'httponly' => true, 'samesite' => 'Strict', 'secure' => !empty($_SERVER['HTTPS']) || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https']);
session_start();
$_SESSION['csrf'] = $_SESSION['csrf'] ?? bin2hex(random_bytes(16));
$csrf = $_SESSION['csrf'];
$post = ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST';
if ($post && !hash_equals($csrf, (string) ($_POST['csrf'] ?? ''))) {
    page('Sessão expirada', '<p>Recarregue a página e tente de novo.</p>');
}
$isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'
    || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' || ($_SERVER['HTTP_X_FORWARDED_SSL'] ?? '') === 'on';

/* ----------------------------------------------- etapa 1: configuração */
if (!file_exists($cfgFile)) {
    $v = $post ? $_POST : [];
    $error = null;
    if ($post) {
        $req = ['db_host', 'db_name', 'db_user', 'api_url', 'token', 'username', 'display', 'password', 'phone'];
        foreach ($req as $k) {
            if (trim((string) ($v[$k] ?? '')) === '') { $error = 'Preencha todos os campos.'; break; }
        }
        $digits = preg_replace('/\D/', '', (string) ($v['phone'] ?? ''));
        if (strlen($digits) === 10 || strlen($digits) === 11) $digits = '55' . $digits;
        if (!$error && (strlen($digits) < 12 || strlen($digits) > 15)) $error = 'WhatsApp inválido. Use DDD + número, ex.: 38999998888.';
        if (!$error && strlen((string) $v['password']) < 10) $error = 'A senha precisa ter pelo menos 10 caracteres.';
        if (!$error && $v['password'] !== ($v['password2'] ?? '')) $error = 'As senhas não conferem.';
        if (!$error && !preg_match('/^[A-Za-z0-9._-]{3,64}$/', (string) $v['username'])) $error = 'Usuário: use 3 a 64 letras, números, ponto, traço ou sublinhado.';
        if (!$error) {
            $dsn = 'mysql:host=' . $v['db_host'] . ';port=' . (int) ($v['db_port'] ?: 3306) . ';dbname=' . $v['db_name'] . ';charset=utf8mb4';
            try {
                new PDO($dsn, $v['db_user'], (string) ($v['db_pass'] ?? ''), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            } catch (Throwable $e) {
                $error = 'Não consegui entrar no banco com esses dados. Confira nome do banco, usuário, senha e servidor. (' . mb_substr($e->getMessage(), 0, 120) . ')';
            }
        }
        if (!$error) {
            $api = rtrim(trim((string) $v['api_url']), '/');
            $apiBase = preg_replace('#/api\.php.*$#', '', $api);
            $inst = function ($id) {
                return ['phone_field' => 'phone', 'message_field' => 'message', 'phone_format' => 'digits', 'extra' => ['instance_id' => (int) $id]];
            };
            $motors = [['name' => 'WhatsApp #' . (int) $v['instance'] . ' (principal)', 'request' => $inst($v['instance'])]];
            if ((int) ($v['instance_backup'] ?? 0) > 0) {
                $motors[] = ['name' => 'WhatsApp #' . (int) $v['instance_backup'] . ' (reserva)', 'request' => $inst($v['instance_backup'])];
            }
            $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
            $config = [
                'app' => [
                    'env' => $isHttps ? 'production' : 'development',
                    'base_url' => ($isHttps ? 'https://' : 'http://') . $host,
                    'purpose' => 'Acesso ao painel de suporte',
                    'timezone' => 'America/Sao_Paulo',
                    'session_idle' => 8 * 3600,
                    'trusted_proxies' => [],
                    'behind_https_proxy' => empty($_SERVER['HTTPS']) && $isHttps,
                ],
                'db' => ['dsn' => $dsn, 'user' => $v['db_user'], 'password' => (string) ($v['db_pass'] ?? '')],
                'secrets' => ['hmac_key' => base64_encode(random_bytes(32))],
                'session' => ['name' => 'WGTECHSESS', 'secure' => $isHttps],
                'whatsapp' => [
                    'mode' => 'http',
                    'base_url' => $apiBase,
                    'endpoint' => '/api.php?action=send',
                    'token' => trim((string) $v['token']),
                    'timeout' => 10,
                    'contract_confirmed' => true,
                    'request' => $inst($v['instance']),
                    'response' => ['success_path' => 'auto', 'success_value' => true, 'id_path' => ''],
                    'motors' => $motors,
                ],
                'integration' => ['after_login_url' => 'painel.php', 'login_url' => 'login.php', 'verify_url' => 'verificar.php', 'on_complete' => null],
            ];
            $php = "<?php\n// WG TECH Authenticator — configuração PRIVADA (gerada pelo instalador). Não compartilhe.\nreturn " . var_export($config, true) . ";\n";
            file_put_contents($cfgFile, $php, LOCK_EX);
            @chmod($cfgFile, 0640);
            @file_put_contents($root . '/config/.htaccess', "Require all denied\n");
            @file_put_contents($root . '/storage/.htaccess', "Require all denied\n");

            define('WGA_ROOT', $root);
            require $root . '/src/bootstrap.php';
            try {
                $db = WgAuth\App::db();
                $db->pdo->exec('CREATE TABLE IF NOT EXISTS wga_schema_migrations (version VARCHAR(100) PRIMARY KEY, applied_at DATETIME NOT NULL)');
                $files = glob($root . '/migrations/*.sql');
                sort($files);
                foreach ($files as $f) {
                    $ver = basename($f);
                    if ($db->one('SELECT version FROM wga_schema_migrations WHERE version = ?', [$ver])) continue;
                    foreach (array_filter(array_map('trim', explode(';', preg_replace('/^--.*$/m', '', file_get_contents($f))))) as $sql) {
                        $db->pdo->exec($sql);
                    }
                    $db->run('INSERT INTO wga_schema_migrations (version, applied_at) VALUES (?, ?)', [$ver, WgAuth\App::nowSql()]);
                }
                if ($db->one('SELECT id FROM wga_users WHERE username = ?', [$v['username']])) {
                    throw new RuntimeException('Esse usuário já existe neste banco. Use um banco vazio.');
                }
                $uid = WgAuth\Users::create((string) $v['username'], (string) $v['password'], (string) $v['display'], true);
                $_SESSION['inst'] = ['user_id' => $uid, 'phone' => '+' . $digits, 'codes' => WgAuth\RecoveryCodes::regenerate($uid)];
            } catch (Throwable $e) {
                @unlink($cfgFile);
                page('Erro ao preparar o banco', '<p>' . h($e->getMessage()) . '</p><p><a class="btn btn-ghost" href="instalar.php">Voltar</a></p>');
            }
            header('Location: instalar.php?enviar=1', true, 303);
            exit;
        }
    }
    $body = ($error ? '<div class="alert alert-error">' . h($error) . '</div>' : '')
        . '<p class="muted">Preencha uma vez só. Depois chega um código no seu WhatsApp para confirmar.</p>'
        . '<form method="post" autocomplete="off"><input type="hidden" name="csrf" value="' . h($csrf) . '">'
        . '<h2>1. Banco de dados</h2><p class="muted">Crie um banco MySQL vazio no painel da ZentexNode e copie os dados aqui.</p>'
        . field('db_host', 'Servidor do banco', $v['db_host'] ?? 'localhost')
        . field('db_port', 'Porta', $v['db_port'] ?? '3306', 'number')
        . field('db_name', 'Nome do banco', $v['db_name'] ?? '')
        . field('db_user', 'Usuário do banco', $v['db_user'] ?? '')
        . field('db_pass', 'Senha do banco', '', 'password')
        . '<h2>2. WG TECH WhatsApp API PRO</h2><p class="muted">No painel da API: Integração API.</p>'
        . field('api_url', 'URL da API', $v['api_url'] ?? 'https://wgapi20.wginvestim634.web.zentexnode.com/api.php')
        . field('instance', 'ID da instância principal', $v['instance'] ?? '9', 'number')
        . field('instance_backup', 'ID da instância reserva (0 = nenhuma)', $v['instance_backup'] ?? '5', 'number')
        . field('token', 'Token da EMPRESA (não é a chave do motor)', '', 'password')
        . '<h2>3. Seu acesso ao painel</h2>'
        . field('username', 'Usuário', $v['username'] ?? 'wesley')
        . field('display', 'Seu nome', $v['display'] ?? 'Wesley')
        . field('password', 'Senha (mín. 10 caracteres)', '', 'password', 'minlength="10"')
        . field('password2', 'Repita a senha', '', 'password', 'minlength="10"')
        . field('phone', 'Seu WhatsApp com DDD', $v['phone'] ?? '', 'tel', 'placeholder="38999998888"')
        . '<button class="btn btn-primary" type="submit">Instalar</button></form>';
    page('Instalar WG TECH Authenticator', $body);
}

/* --------------------------------------- etapa 2: confirmar o WhatsApp */
define('WGA_ROOT', $root);
require $root . '/src/bootstrap.php';
use WgAuth\{App, Crypto, Util, Users};

$owner = App::db()->one('SELECT * FROM wga_users WHERE is_owner = 1 ORDER BY id LIMIT 1');
if (!$owner) {
    @unlink($cfgFile);
    page('Recomeçar', '<p>A instalação anterior ficou incompleta. <a href="instalar.php">Recomeçar</a>.</p>');
}
$inst = $_SESSION['inst'] ?? ['user_id' => (int) $owner['id'], 'phone' => $owner['phone_e164'] ?: '', 'codes' => null];
$msg = null; $kind = 'info';

$send = function ($phone) use (&$inst) {
    $code = Crypto::sixDigitCode();
    $res = App::sender()->send($phone, "WG TECH Remote Pro\nCódigo de verificação do número: {$code}\nSe você não pediu, ignore.");
    $inst['code_hmac'] = Crypto::hmac('install', $phone, $code);
    $inst['tries'] = 0;
    $inst['phone'] = $phone;
    return $res;
};

if (isset($_GET['enviar']) && empty($inst['code_hmac']) && $inst['phone']) {
    $r = $send($inst['phone']);
    $msg = $r->isAccepted() ? 'A API aceitou o envio. Confira seu WhatsApp.' : 'Envio não aceito: ' . $r->error;
    $kind = $r->isAccepted() ? 'ok' : 'error';
}
if ($post) {
    $act = (string) ($_POST['act'] ?? '');
    if ($act === 'verify' && !empty($inst['code_hmac'])) {
        $inst['tries'] = (int) ($inst['tries'] ?? 0) + 1;
        $typed = Crypto::normalizeDigits((string) ($_POST['code'] ?? ''));
        if ($inst['tries'] > 5) {
            unset($inst['code_hmac']);
            $msg = 'Muitas tentativas. Peça um novo código.'; $kind = 'error';
        } elseif (hash_equals($inst['code_hmac'], Crypto::hmac('install', $inst['phone'], $typed))) {
            Users::setVerifiedPhone((int) $owner['id'], $inst['phone']);
            file_put_contents($lockFile, gmdate('c'));
            $_SESSION = [];
            page('Pronto! 🎉', '<div class="alert alert-ok">WhatsApp confirmado. A instalação terminou e o instalador foi trancado.</div>'
                . '<p>Agora entre com o seu usuário e senha. Vai chegar um código no WhatsApp a cada login.</p>'
                . '<p><a class="btn btn-primary" href="login.php">Entrar no painel</a></p>'
                . '<p class="muted">Endereço para o app do celular: <code>' . h(App::config('app.base_url')) . '</code><br>'
                . 'Por segurança, apague o arquivo <code>instalar.php</code> pelo gerenciador de arquivos.</p>');
        } else {
            $msg = 'Código diferente do enviado.'; $kind = 'error';
        }
    } elseif ($act === 'resend') {
        $p = Util::normalizePhone((string) ($_POST['phone'] ?? ''));
        if (!$p) { $msg = 'WhatsApp inválido.'; $kind = 'error'; }
        else {
            $r = $send($p);
            $msg = $r->isAccepted() ? 'A API aceitou o envio. Confira seu WhatsApp.' : 'Envio não aceito: ' . $r->error;
            $kind = $r->isAccepted() ? 'ok' : 'error';
        }
    } elseif ($act === 'api') {
        $c = require $cfgFile;
        $tok = trim((string) ($_POST['token'] ?? ''));
        if ($tok !== '') $c['whatsapp']['token'] = $tok;
        $i1 = (int) ($_POST['instance'] ?? 0); $i2 = (int) ($_POST['instance_backup'] ?? 0);
        $mk = function ($id) { return ['phone_field' => 'phone', 'message_field' => 'message', 'phone_format' => 'digits', 'extra' => ['instance_id' => $id]]; };
        if ($i1 > 0) {
            $c['whatsapp']['request'] = $mk($i1);
            $c['whatsapp']['motors'] = [['name' => "WhatsApp #$i1 (principal)", 'request' => $mk($i1)]];
            if ($i2 > 0) $c['whatsapp']['motors'][] = ['name' => "WhatsApp #$i2 (reserva)", 'request' => $mk($i2)];
        }
        file_put_contents($cfgFile, "<?php\n// WG TECH Authenticator — configuração PRIVADA (gerada pelo instalador). Não compartilhe.\nreturn " . var_export($c, true) . ";\n", LOCK_EX);
        $_SESSION['inst'] = $inst;
        header('Location: instalar.php', true, 303);
        exit;
    }
}
$_SESSION['inst'] = $inst;

$codesHtml = '';
if (!empty($inst['codes'])) {
    $codesHtml = '<h2>Códigos de recuperação</h2><div class="alert alert-warn">Anote em papel AGORA. Servem para entrar se perder o celular ou o WhatsApp cair. Não aparecem de novo.</div><ol class="codes">';
    foreach ($inst['codes'] as $c) $codesHtml .= '<li><code>' . h($c) . '</code></li>';
    $codesHtml .= '</ol>';
}
$wa = (array) App::config('whatsapp.motors', []);
$i1 = $wa[0]['request']['extra']['instance_id'] ?? 9;
$i2 = $wa[1]['request']['extra']['instance_id'] ?? 0;
$body = ($msg ? '<div class="alert alert-' . h($kind) . '">' . h($msg) . '</div>' : '')
    . $codesHtml
    . '<h2>Confirmar seu WhatsApp</h2><p>Enviamos um código para <strong>' . h(Util::maskPhone($inst['phone'])) . '</strong>.</p>'
    . '<form method="post"><input type="hidden" name="csrf" value="' . h($csrf) . '"><input type="hidden" name="act" value="verify">'
    . '<label for="code">Código que chegou</label><input id="code" name="code" class="code-input" inputmode="numeric" maxlength="6" autocomplete="one-time-code" autofocus>'
    . '<button class="btn btn-primary" type="submit">Confirmar</button></form>'
    . '<details class="recovery"><summary>Não chegou? Reenviar ou trocar o número</summary>'
    . '<form method="post"><input type="hidden" name="csrf" value="' . h($csrf) . '"><input type="hidden" name="act" value="resend">'
    . field('phone', 'WhatsApp com DDD', preg_replace('/^\+55/', '', (string) $inst['phone']), 'tel')
    . '<button class="btn btn-ghost" type="submit">Enviar código de novo</button></form></details>'
    . '<details class="recovery"><summary>Corrigir token ou instâncias da API</summary>'
    . '<form method="post"><input type="hidden" name="csrf" value="' . h($csrf) . '"><input type="hidden" name="act" value="api">'
    . field('token', 'Token da EMPRESA (deixe vazio para manter)', '', 'password')
    . field('instance', 'ID da instância principal', (string) $i1, 'number')
    . field('instance_backup', 'ID da instância reserva (0 = nenhuma)', (string) $i2, 'number')
    . '<button class="btn btn-ghost" type="submit">Salvar e depois reenviar</button></form></details>';
page('Quase lá', $body);

<?php
declare(strict_types=1);

/**
 * WG TECH Authenticator — ferramenta de linha de comando do proprietário.
 * Uso: php bin/wgtech.php <comando> [argumentos]
 */

if (PHP_SAPI !== 'cli') {
    exit(1);
}

$cmd = $argv[1] ?? 'help';

if ($cmd === 'key:generate') {
    echo base64_encode(random_bytes(32)), "\n";
    exit(0);
}

require dirname(__DIR__) . '/src/bootstrap.php';

use WgAuth\{App, Audit, Crypto, Devices, RecoveryCodes, Users, Util};

function out(string $s = ''): void { fwrite(STDOUT, $s . "\n"); }
function fail(string $s): never { fwrite(STDERR, "ERRO: $s\n"); exit(1); }
function ask(string $q, bool $hidden = false): string
{
    fwrite(STDOUT, $q);
    if ($hidden && DIRECTORY_SEPARATOR === '/' && stream_isatty(STDIN)) {
        shell_exec('stty -echo');
        $v = fgets(STDIN);
        shell_exec('stty echo');
        fwrite(STDOUT, "\n");
    } else {
        $v = fgets(STDIN);
    }
    return trim((string) $v);
}
function userArg(?string $u): array
{
    if (!$u) fail('Informe o usuário.');
    $row = Users::findByUsername($u);
    if (!$row) fail("Usuário '$u' não encontrado.");
    return $row;
}
function printRecovery(array $codes): void
{
    out('');
    out('==== CÓDIGOS DE RECUPERAÇÃO (uso único) ====');
    out('Guarde em local seguro, fora do celular. Não serão mostrados novamente.');
    foreach ($codes as $i => $c) out(sprintf('  %2d. %s', $i + 1, $c));
    out('============================================');
}

switch ($cmd) {
    case 'migrate':
        $db = App::db();
        $db->pdo->exec('CREATE TABLE IF NOT EXISTS wga_schema_migrations (version VARCHAR(100) PRIMARY KEY, applied_at DATETIME NOT NULL)');
        $files = glob(App::root() . '/migrations/*.sql');
        sort($files);
        foreach ($files as $f) {
            $v = basename($f);
            if ($db->one('SELECT version FROM wga_schema_migrations WHERE version = ?', [$v])) {
                out("= $v (já aplicada)");
                continue;
            }
            foreach (array_filter(array_map('trim', explode(';', preg_replace('/^--.*$/m', '', file_get_contents($f))))) as $sql) {
                $db->pdo->exec($sql);
            }
            $db->run('INSERT INTO wga_schema_migrations (version, applied_at) VALUES (?, ?)', [$v, App::nowSql()]);
            out("+ $v aplicada");
        }
        break;

    case 'user:create':
        // php bin/wgtech.php user:create <usuario> "<Nome>" [--owner] [--external=ID]
        $args = array_slice($argv, 2);
        $owner = in_array('--owner', $args, true);
        $ext = null;
        foreach ($args as $a) if (str_starts_with($a, '--external=')) $ext = substr($a, 11);
        $pos = array_values(array_filter($args, fn($a) => !str_starts_with($a, '--')));
        [$username, $name] = [$pos[0] ?? null, $pos[1] ?? null];
        if (!$username || !$name) fail('Uso: user:create <usuario> "<Nome>" [--owner] [--external=ID_REMOTE_PRO]');
        if (Users::findByUsername($username)) fail('Usuário já existe.');
        $pw = getenv('WGA_PASSWORD') ?: ask('Senha (mín. 10 caracteres): ', true);
        if (strlen($pw) < 10) fail('Senha muito curta.');
        if (!getenv('WGA_PASSWORD') && $pw !== ask('Repita a senha: ', true)) fail('As senhas não conferem.');
        $id = Users::create($username, $pw, $name, $owner, $ext);
        Audit::log('user_created', 'ok', $id, null, 'cli');
        out("Usuário criado (id $id)" . ($owner ? ' como PROPRIETÁRIO.' : '.'));
        if ($owner) printRecovery(RecoveryCodes::regenerate($id));
        out('Próximo passo: php bin/wgtech.php phone:verify ' . $username . ' +55DDDNUMERO');
        break;

    case 'phone:verify':
        // Envia um código pelo WhatsApp e só grava o número se você digitar o código certo.
        $u = userArg($argv[2] ?? null);
        $phone = Util::normalizePhone((string) ($argv[3] ?? ''));
        if (!$phone) fail('Telefone inválido. Use +55DDDNUMERO.');
        $code = Crypto::sixDigitCode();
        $res = App::sender()->send($phone, "WG TECH Remote Pro\nCódigo de verificação do número: {$code}\nSe você não pediu, ignore.");
        if (!$res->isAccepted()) fail('Envio não aceito: ' . $res->error);
        out('Mensagem aceita pela WhatsApp API para ' . Util::maskPhone($phone) . '.');
        $ok = false;
        for ($i = 0; $i < 3 && !$ok; $i++) {
            $ok = hash_equals($code, Crypto::normalizeDigits(getenv('WGA_PHONE_CODE') ?: ask('Código recebido no WhatsApp: ')));
            if (!$ok) out('Código incorreto.');
            if (getenv('WGA_PHONE_CODE')) break;
        }
        unset($code);
        if (!$ok) { Audit::log('phone_verify', 'failed', (int) $u['id'], null, 'cli'); fail('Número NÃO verificado.'); }
        Users::setVerifiedPhone((int) $u['id'], $phone);
        Audit::log('phone_verify', 'ok', (int) $u['id'], null, 'cli', null, Util::maskPhone($phone));
        out('Número verificado e gravado: ' . Util::maskPhone($phone));
        break;

    case 'recovery:generate':
        $u = userArg($argv[2] ?? null);
        printRecovery(RecoveryCodes::regenerate((int) $u['id']));
        break;

    case 'pair:code':
        $u = userArg($argv[2] ?? null);
        $p = Devices::createPairingCode((int) $u['id']);
        out("Servidor: {$p['server']}");
        out("Código de vinculação: {$p['code']} (vale 5 minutos, uso único)");
        break;

    case 'device:list':
        $u = userArg($argv[2] ?? null);
        foreach (Devices::listForUser((int) $u['id']) as $d) {
            out(sprintf('#%d  %-10s %-24s impressão %s  criado %s', $d['id'], $d['status'], $d['name'], Devices::shortFingerprint($d['key_fingerprint']), Util::localTime($d['created_at'])));
        }
        break;

    case 'device:activate':
        $u = userArg($argv[2] ?? null);
        Devices::activate((int) ($argv[3] ?? 0), (int) $u['id']);
        out('Aparelho ativado.');
        break;

    case 'device:revoke':
        $u = userArg($argv[2] ?? null);
        Devices::revoke((int) ($argv[3] ?? 0), (int) $u['id'], 'revogado pela linha de comando');
        out('Aparelho revogado.');
        break;

    case 'whatsapp:test':
        $phone = Util::normalizePhone((string) ($argv[2] ?? ''));
        if (!$phone) fail('Uso: whatsapp:test +55DDDNUMERO');
        $res = App::sender()->send($phone, "WG TECH Remote Pro\nMensagem de teste da integração. Nenhuma ação necessária.");
        out('Status: ' . $res->status . ($res->messageId ? " (id {$res->messageId})" : '') . ($res->error ? " — {$res->error}" : ''));
        out('Observação: "accepted" significa que a API aceitou o pedido; confirme no WhatsApp se a mensagem chegou.');
        exit($res->isAccepted() ? 0 : 1);

    case 'cleanup':
        $db = App::db();
        $db->run("UPDATE wga_auth_requests SET status = 'expired', closed_at = ?, code_hmac = NULL WHERE status IN ('pending','approved') AND expires_at < ?", [App::nowSql(), App::nowSql(-300)]);
        $db->run('DELETE FROM wga_rate_limits WHERE window_start < ?', [App::nowSql(-86400)]);
        $db->run('DELETE FROM wga_device_nonces WHERE created_at < ?', [App::nowSql(-3600)]);
        $db->run("UPDATE wga_devices SET status = 'revoked', revoked_at = ?, revoked_reason = 'ativação expirada' WHERE status = 'pending' AND created_at < ?", [App::nowSql(), App::nowSql(-Devices::ACTIVATION_TTL)]);
        out('Limpeza concluída.');
        break;

    default:
        out('WG TECH Authenticator — comandos:');
        out('  key:generate                         gera a chave secreta (secrets.hmac_key)');
        out('  migrate                              cria/atualiza as tabelas');
        out('  user:create <usuario> "<Nome>" --owner [--external=ID]   cria o técnico/proprietário');
        out('  phone:verify <usuario> +55DDDNUMERO  verifica o WhatsApp do técnico');
        out('  recovery:generate <usuario>          gera novos códigos de recuperação');
        out('  pair:code <usuario>                  código de vinculação manual (alternativa ao QR)');
        out('  device:list|device:activate|device:revoke <usuario> [id]');
        out('  whatsapp:test +55DDDNUMERO           testa o adaptador da WhatsApp API');
        out('  cleanup                              manutenção (agende no cron a cada hora)');
}

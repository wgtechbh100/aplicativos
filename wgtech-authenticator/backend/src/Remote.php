<?php
declare(strict_types=1);

namespace WgAuth;

/**
 * Integração com o WG TECH Remote Pro (outro site/servidor) por redirecionamento assinado.
 *
 * Protocolo WGSSO1 (HMAC-SHA256 em hexadecimal com a chave compartilhada):
 *  Ida   (Remote → Authenticator)  GET sso/iniciar.php?u&ret&n&t&s
 *        s = HMAC("WGSSO1\nstart\n{u}\n{ret}\n{n}\n{t}")
 *  Volta (Authenticator → Remote)  GET {ret}?u&n&t&ref&s
 *        s = HMAC("WGSSO1\nok\n{u}\n{n}\n{t}\n{ref}")
 * Regras: t com no máximo 120 s de diferença; n (nonce) de uso único; ret idêntico ao cadastrado.
 */
final class Remote
{
    public const SKEW = 120;

    public static function configured(): bool
    {
        return (string) App::config('remote.secret', '') !== '' && (string) App::config('remote.return_url', '') !== '';
    }

    public static function sign(string $payload): string
    {
        return hash_hmac('sha256', $payload, (string) App::config('remote.secret', ''));
    }

    /** Valida o pedido de início vindo do Remote. Devolve o usuário do Authenticator. */
    public static function validateStart(array $q): array
    {
        if (!self::configured()) {
            throw new ApiError(503, 'sso_off', 'A integração com o WG TECH Remote ainda não foi ativada no Authenticator.');
        }
        $u = (string) ($q['u'] ?? '');
        $ret = (string) ($q['ret'] ?? '');
        $n = (string) ($q['n'] ?? '');
        $t = (string) ($q['t'] ?? '');
        $s = strtolower((string) ($q['s'] ?? ''));
        if ($u === '' || mb_strlen($u) > 64 || !preg_match('/^[A-Za-z0-9_-]{16,64}$/', $n) || !ctype_digit($t) || !preg_match('/^[0-9a-f]{64}$/', $s)) {
            throw new ApiError(400, 'sso_bad', 'Pedido de login inválido.');
        }
        if (!hash_equals((string) App::config('remote.return_url'), $ret)) {
            throw new ApiError(400, 'sso_ret', 'Endereço de retorno não autorizado.');
        }
        if (abs(time() - (int) $t) > self::SKEW) {
            throw new ApiError(400, 'sso_time', 'Pedido de login vencido. Confira o relógio do servidor do Remote e tente de novo.');
        }
        if (!hash_equals(self::sign("WGSSO1\nstart\n{$u}\n{$ret}\n{$n}\n{$t}"), $s)) {
            Audit::log('sso_start', 'bad_signature', null, null, 'remote');
            throw new ApiError(403, 'sso_sig', 'Assinatura inválida. Confira a chave da integração nos dois sistemas.');
        }
        if (!RateLimiter::hit('sso:nonce:' . $n, 1, 600)) {
            throw new ApiError(400, 'sso_replay', 'Este pedido de login já foi usado.');
        }
        $user = App::db()->one('SELECT * FROM wga_users WHERE external_user_id = ? OR username = ? ORDER BY external_user_id = ? DESC LIMIT 1', [$u, $u, $u]);
        if (!$user) {
            throw new ApiError(403, 'sso_user', 'Este técnico do Remote não está cadastrado no Authenticator.');
        }
        return ['user' => $user, 'u' => $u, 'ret' => $ret, 'n' => $n];
    }

    /** URL de volta para o Remote, assinada. */
    public static function returnUrl(array $sso, string $ref): string
    {
        $t = (string) time();
        $s = self::sign("WGSSO1\nok\n{$sso['u']}\n{$sso['n']}\n{$t}\n{$ref}");
        $sep = str_contains($sso['ret'], '?') ? '&' : '?';
        return $sso['ret'] . $sep . http_build_query(['u' => $sso['u'], 'n' => $sso['n'], 't' => $t, 'ref' => $ref, 's' => $s]);
    }

    /** Grava a seção "remote" no config.php (o instalador criou o arquivo com permissão de escrita). */
    public static function saveSettings(string $returnUrl, ?string $secret, string $externalUser, int $ownerId): void
    {
        $root = App::root();
        $file = getenv('WGA_CONFIG') ?: $root . '/config/config.php';
        $cfg = require $file;
        $cfg['remote'] = [
            'return_url' => $returnUrl,
            'secret' => $secret ?? (string) ($cfg['remote']['secret'] ?? ''),
        ];
        $php = "<?php\n// WG TECH Authenticator — configuração PRIVADA. Não compartilhe.\nreturn " . var_export($cfg, true) . ";\n";
        if (@file_put_contents($file, $php, LOCK_EX) === false) {
            throw new ApiError(500, 'config_write', 'Não consegui gravar config/config.php. Dê permissão de escrita a esse arquivo.');
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($file, true);
        }
        App::db()->run('UPDATE wga_users SET external_user_id = ? WHERE id = ?', [$externalUser !== '' ? $externalUser : null, $ownerId]);
        Audit::log('sso_settings', 'ok', $ownerId, null, 'owner');
    }

    /** Para onde ir depois da 2ª etapa: volta ao Remote se o login veio de lá. */
    public static function afterLoginUrl(): string
    {
        return !empty($_SESSION['wga_sso']) ? 'sso/concluir.php' : (string) App::config('integration.after_login_url', 'painel.php');
    }
}

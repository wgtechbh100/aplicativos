<?php
declare(strict_types=1);

namespace WgAuth;

/**
 * Sessão do navegador.
 *  - wga_pre : pré-sessão (só pode usar as operações de verificação)
 *  - wga_auth: sessão completa (painel liberado)
 */
final class Session
{
    public static function start(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }
        $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https'
                && (App::config('app.behind_https_proxy') === true
                    || in_array($_SERVER['REMOTE_ADDR'] ?? '', (array) App::config('app.trusted_proxies', []), true)))
            || (($_SERVER['HTTP_X_FORWARDED_SSL'] ?? '') === 'on' && App::config('app.behind_https_proxy') === true);
        if (App::isProduction() && !$https) {
            http_response_code(403);
            exit('HTTPS obrigatório em produção.');
        }
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        session_name((string) App::config('session.name', 'WGTECHSESS'));
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'secure'   => (bool) App::config('session.secure', true) && $https,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        session_start();
    }

    public static function csrfToken(): string
    {
        self::start();
        return $_SESSION['wga_csrf'] ??= Crypto::token(32);
    }

    public static function checkCsrf(?string $token = null): void
    {
        self::start();
        $token ??= $_POST['csrf'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
        $expected = $_SESSION['wga_csrf'] ?? '';
        if (!is_string($token) || $expected === '' || !hash_equals($expected, $token)) {
            throw new ApiError(403, 'csrf', 'Sessão expirada ou formulário inválido. Recarregue a página.');
        }
    }

    /** Inicia a pré-sessão depois de usuário e senha corretos. */
    public static function beginPre(int $userId, string $requestPublicId, string $preToken): void
    {
        self::start();
        session_regenerate_id(true);
        unset($_SESSION['wga_auth']);
        $_SESSION['wga_pre'] = [
            'user_id'    => $userId,
            'request_id' => $requestPublicId,
            'token'      => $preToken,
            'created'    => time(),
        ];
        $_SESSION['wga_csrf'] = Crypto::token(32);
    }

    public static function pre(): ?array
    {
        self::start();
        $p = $_SESSION['wga_pre'] ?? null;
        return is_array($p) ? $p : null;
    }

    /** Libera o painel. Renova o identificador da sessão. */
    public static function completeLogin(array $user, array $request): void
    {
        self::start();
        session_regenerate_id(true);
        unset($_SESSION['wga_pre']);
        $_SESSION['wga_auth'] = [
            'user_id'  => (int) $user['id'],
            'username' => $user['username'],
            'name'     => $user['display_name'],
            'is_owner' => (bool) $user['is_owner'],
            'ref'      => $request['ref'],
            'at'       => time(),
            'last'     => time(),
        ];
        $_SESSION['wga_csrf'] = Crypto::token(32);
        $cb = App::config('integration.on_complete');
        if (is_callable($cb)) {
            $cb($user);
        }
    }

    public static function fullAuth(): ?array
    {
        self::start();
        $a = $_SESSION['wga_auth'] ?? null;
        if (!is_array($a)) {
            return null;
        }
        if (time() - (int) $a['last'] > (int) App::config('app.session_idle', 28800)) {
            self::logout();
            return null;
        }
        $_SESSION['wga_auth']['last'] = time();
        return $a;
    }

    public static function logout(): void
    {
        self::start();
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', ['expires' => time() - 3600] + array_intersect_key($p, array_flip(['path', 'domain', 'secure', 'httponly', 'samesite'])));
        }
        session_destroy();
    }
}

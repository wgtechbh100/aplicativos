<?php
/**
 * Ponte WG TECH Authenticator ⇄ WG TECH Remote Pro.
 *
 * 1) No login do Remote Pro, DEPOIS de validar usuário e senha e ANTES de gravar a sessão
 *    definitiva, chame:   wga_begin_second_factor($idDoUsuarioNoRemotePro);
 * 2) No arquivo que protege as páginas do Remote Pro (ex.: includes/auth.php), chame:
 *    wga_require_full_auth();        // páginas
 *    wga_require_full_auth(true);    // APIs (responde 401 JSON)
 * 3) Em config.php → integration.on_complete, grave a sessão definitiva do Remote Pro.
 *
 * Veja integration/INTEGRACAO.md.
 */
declare(strict_types=1);

if (!defined('WGA_ROOT')) {
    define('WGA_ROOT', dirname(__DIR__));
}
require_once WGA_ROOT . '/src/bootstrap.php';

use WgAuth\{ApiError, App, Crypto, Guard, Http, Session, TwoFactor, Util};

/** Substitui a criação da sessão definitiva no login do Remote Pro. Nunca retorna. */
function wga_begin_second_factor(string|int $remoteUserId): never
{
    Session::start();
    $user = App::db()->one('SELECT * FROM wga_users WHERE external_user_id = ?', [(string) $remoteUserId]);
    if (!$user) {
        // Falha fechada: sem cadastro de 2FA, o painel não é liberado.
        http_response_code(403);
        exit('Este técnico ainda não tem verificação em duas etapas configurada. Rode: php bin/wgtech.php user:create ... --external=' . htmlspecialchars((string) $remoteUserId));
    }
    $preToken = Crypto::token(32);
    try {
        $req = TwoFactor::start($user, $preToken, (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), Util::clientIp());
    } catch (ApiError $e) {
        http_response_code($e->httpStatus);
        exit(htmlspecialchars($e->getMessage()));
    }
    Session::beginPre((int) $user['id'], $req['public_id'], $preToken);
    Http::redirect((string) App::config('integration.verify_url', 'verificar.php'));
}

/** Exige a segunda etapa concluída. Use no topo de TODA página e API protegida. */
function wga_require_full_auth(bool $api = false): array
{
    Session::start();
    // Não altera os cabeçalhos (CSP) das páginas do Remote Pro.
    return $api ? Guard::api() : Guard::page(false, false);
}

/** Encerra tudo (use no logout do Remote Pro). */
function wga_logout(): void
{
    Session::logout();
}

<?php
declare(strict_types=1);

namespace WgAuth;

/**
 * Proteção de páginas e APIs. Inclua no topo de TODA página/API protegida.
 * Sem a segunda etapa concluída, nada do painel é servido.
 */
final class Guard
{
    public static function page(bool $ownerOnly = false, bool $securityHeaders = true): array
    {
        if ($securityHeaders) {
            Http::securityHeaders();
        }
        $auth = Session::fullAuth();
        if (!$auth) {
            $pre = Session::pre();
            Http::redirect($pre ? (string) App::config('integration.verify_url', 'verificar.php') : (string) App::config('integration.login_url', 'login.php'));
        }
        if ($ownerOnly && empty($auth['is_owner'])) {
            http_response_code(403);
            exit('Acesso restrito ao proprietário.');
        }
        return $auth;
    }

    public static function api(bool $ownerOnly = false): array
    {
        $auth = Session::fullAuth();
        if (!$auth) {
            Http::json(['ok' => false, 'error' => 'second_factor_required', 'message' => 'Login com verificação em duas etapas necessário.'], 401);
        }
        if ($ownerOnly && empty($auth['is_owner'])) {
            Http::json(['ok' => false, 'error' => 'forbidden', 'message' => 'Acesso restrito.'], 403);
        }
        return $auth;
    }

    /** Pré-sessão: só para as telas e APIs de verificação. */
    public static function pre(): array
    {
        $pre = Session::pre();
        if (!$pre) {
            throw new ApiError(401, 'no_pre_session', 'Faça login novamente.');
        }
        return $pre;
    }
}

<?php
declare(strict_types=1);

namespace WgAuth;

final class Http
{
    public static function securityHeaders(): void
    {
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');
        header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
        header('Cache-Control: no-store');
        if (App::isProduction()) {
            header('Strict-Transport-Security: max-age=31536000');
        }
    }

    public static function json(array $data, int $status = 200): never
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
        echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    public static function requireMethod(string $method): void
    {
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== $method) {
            throw new ApiError(405, 'method_not_allowed', 'Método não permitido.');
        }
    }

    /** Lê corpo JSON (limite de 16 KB). */
    public static function jsonBody(?string $raw = null): array
    {
        $raw ??= (string) file_get_contents('php://input', false, null, 0, 16384);
        if ($raw === '') {
            return [];
        }
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            throw new ApiError(400, 'bad_json', 'JSON inválido.');
        }
        return $data;
    }

    /** Executa um endpoint JSON convertendo erros em respostas padronizadas. */
    public static function handle(callable $fn): never
    {
        try {
            $result = $fn();
            self::json(['ok' => true] + (array) $result);
        } catch (ApiError $e) {
            self::json(['ok' => false, 'error' => $e->errorCode, 'message' => $e->getMessage()] + $e->extra, $e->httpStatus);
        } catch (\Throwable $e) {
            error_log('[wgtech-auth] ' . get_class($e) . ': ' . $e->getMessage() . ' @' . $e->getFile() . ':' . $e->getLine());
            self::json(['ok' => false, 'error' => 'server_error', 'message' => 'Erro interno. Tente novamente.'], 500);
        }
    }

    public static function redirect(string $url): never
    {
        header('Location: ' . $url, true, 303);
        exit;
    }
}

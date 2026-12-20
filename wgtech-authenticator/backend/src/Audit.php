<?php
declare(strict_types=1);

namespace WgAuth;

/**
 * Histórico de segurança. NUNCA grava códigos, tokens, chaves ou o texto da mensagem.
 */
final class Audit
{
    public static function log(
        string $event,
        string $result,
        ?int $userId = null,
        ?array $request = null,
        ?string $via = null,
        ?int $deviceId = null,
        ?string $detail = null,
        ?string $ip = null
    ): void {
        App::db()->run(
            'INSERT INTO wga_audit (created_at, user_id, request_id, request_ref, device_id, event, result, via, ip, phone_masked, detail)
             VALUES (?,?,?,?,?,?,?,?,?,?,?)',
            [
                App::nowSql(),
                $userId ?? ($request['user_id'] ?? null),
                $request['id'] ?? null,
                $request['ref'] ?? null,
                $deviceId,
                $event,
                $result,
                $via,
                $ip ?? (PHP_SAPI === 'cli' ? 'cli' : Util::clientIp()),
                $request['phone_masked'] ?? null,
                $detail !== null ? mb_substr($detail, 0, 255) : null,
            ]
        );
    }
}

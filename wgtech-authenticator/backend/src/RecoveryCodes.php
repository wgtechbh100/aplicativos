<?php
declare(strict_types=1);

namespace WgAuth;

/** Códigos de recuperação de uso único. Só o HMAC é guardado. */
final class RecoveryCodes
{
    public const COUNT = 10;

    public static function hmac(int $userId, string $normalized): string
    {
        return Crypto::hmac('recovery', (string) $userId, $normalized);
    }

    /** Gera um novo conjunto (invalida o anterior) e devolve os códigos em texto UMA única vez. */
    public static function regenerate(int $userId): array
    {
        $db = App::db();
        return $db->tx(function () use ($db, $userId) {
            $db->run('DELETE FROM wga_recovery_codes WHERE user_id = ? AND used_at IS NULL', [$userId]);
            $codes = [];
            for ($i = 0; $i < self::COUNT; $i++) {
                $raw = Crypto::randomString(10, Crypto::CODE_ALPHABET);
                $db->run('INSERT INTO wga_recovery_codes (user_id, code_hmac, created_at) VALUES (?,?,?)', [$userId, self::hmac($userId, $raw), App::nowSql()]);
                $codes[] = substr($raw, 0, 5) . '-' . substr($raw, 5);
            }
            Audit::log('recovery_generated', 'ok', $userId, null, null, null, self::COUNT . ' códigos');
            return $codes;
        });
    }

    public static function remaining(int $userId): int
    {
        return (int) App::db()->one('SELECT COUNT(*) c FROM wga_recovery_codes WHERE user_id = ? AND used_at IS NULL', [$userId])['c'];
    }
}

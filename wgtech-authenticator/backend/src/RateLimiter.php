<?php
declare(strict_types=1);

namespace WgAuth;

/** Limite em janela fixa, persistido no MySQL (funciona em hospedagem compartilhada). */
final class RateLimiter
{
    /** Registra um evento e retorna true se ainda estiver dentro do limite. */
    public static function hit(string $bucket, int $max, int $windowSeconds): bool
    {
        $db = App::db();
        $now = App::nowSql();
        $cutoff = App::nowSql(-$windowSeconds);
        $bucket = substr(hash('sha256', $bucket), 0, 40) . ':' . substr($bucket, 0, 120);
        $db->run(
            'INSERT INTO wga_rate_limits (bucket, window_start, hits) VALUES (?, ?, 1)
             ON DUPLICATE KEY UPDATE
               hits = IF(window_start < ?, 1, hits + 1),
               window_start = IF(window_start < ?, ?, window_start)',
            [$bucket, $now, $cutoff, $cutoff, $now]
        );
        $row = $db->one('SELECT hits FROM wga_rate_limits WHERE bucket = ?', [$bucket]);
        return (int) ($row['hits'] ?? 0) <= $max;
    }

    public static function enforce(string $bucket, int $max, int $windowSeconds, string $message = 'Muitas tentativas. Aguarde alguns minutos.'): void
    {
        if (!self::hit($bucket, $max, $windowSeconds)) {
            throw new ApiError(429, 'rate_limited', $message);
        }
    }

    public static function reset(string $bucket): void
    {
        $bucket = substr(hash('sha256', $bucket), 0, 40) . ':' . substr($bucket, 0, 120);
        App::db()->run('DELETE FROM wga_rate_limits WHERE bucket = ?', [$bucket]);
    }
}

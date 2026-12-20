<?php
declare(strict_types=1);

namespace WgAuth;

final class Util
{
    /** +5511987654321 -> +55 (11) •••••-4321 */
    public static function maskPhone(?string $e164): string
    {
        $d = preg_replace('/\D/', '', (string) $e164) ?? '';
        if (strlen($d) < 8) {
            return '••••';
        }
        $last = substr($d, -4);
        if (str_starts_with($d, '55') && strlen($d) >= 12) {
            return '+55 (' . substr($d, 2, 2) . ') •••••-' . $last;
        }
        return '+' . substr($d, 0, 2) . ' ••••••-' . $last;
    }

    public static function normalizePhone(string $input): ?string
    {
        $d = preg_replace('/\D/', '', $input) ?? '';
        if (strlen($d) === 10 || strlen($d) === 11) {
            $d = '55' . $d; // número brasileiro sem DDI
        }
        return (strlen($d) >= 12 && strlen($d) <= 15) ? '+' . $d : null;
    }

    /** Resumo legível do navegador, ex.: "Chrome 131 · Windows". */
    public static function browserSummary(string $ua): string
    {
        $browser = 'Navegador desconhecido';
        $map = [
            '/Edg\/(\d+)/'          => 'Edge',
            '/OPR\/(\d+)/'          => 'Opera',
            '/Firefox\/(\d+)/'      => 'Firefox',
            '/SamsungBrowser\/(\d+)/' => 'Samsung Internet',
            '/Chrome\/(\d+)/'       => 'Chrome',
            '/Version\/(\d+).*Safari/' => 'Safari',
            '/curl\/(\d+)/'         => 'curl',
        ];
        foreach ($map as $re => $name) {
            if (preg_match($re, $ua, $m)) {
                $browser = $name . ' ' . $m[1];
                break;
            }
        }
        $os = match (true) {
            str_contains($ua, 'Windows')   => 'Windows',
            str_contains($ua, 'Android')   => 'Android',
            str_contains($ua, 'iPhone'), str_contains($ua, 'iPad') => 'iOS',
            str_contains($ua, 'Mac OS X')  => 'macOS',
            str_contains($ua, 'Linux')     => 'Linux',
            default                        => 'sistema desconhecido',
        };
        return mb_substr($browser . ' · ' . $os, 0, 120);
    }

    public static function clientIp(): string
    {
        $remote = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        $trusted = (array) App::config('app.trusted_proxies', []);
        if ($trusted && in_array($remote, $trusted, true)) {
            $fwd = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
            $first = trim(explode(',', $fwd)[0] ?? '');
            if (filter_var($first, FILTER_VALIDATE_IP)) {
                return $first;
            }
        }
        return $remote;
    }

    public static function e(?string $s): string
    {
        return htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /** Converte data UTC do banco para o fuso local configurado. */
    public static function localTime(?string $utc, string $format = 'd/m/Y H:i:s'): string
    {
        if (!$utc) {
            return '—';
        }
        $dt = new \DateTimeImmutable($utc, new \DateTimeZone('UTC'));
        return $dt->setTimezone(new \DateTimeZone((string) App::config('app.timezone', 'America/Sao_Paulo')))->format($format);
    }

    public static function isoUtc(?string $utc): ?string
    {
        return $utc ? (new \DateTimeImmutable($utc, new \DateTimeZone('UTC')))->format(DATE_ATOM) : null;
    }
}

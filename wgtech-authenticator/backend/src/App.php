<?php
declare(strict_types=1);

namespace WgAuth;

use WgAuth\Messaging\MessageSender;
use WgAuth\Messaging\SimulatedSender;
use WgAuth\Messaging\WgTechApiSender;

final class App
{
    private static string $root;
    private static array $config;
    private static ?Db $db = null;
    private static ?MessageSender $sender = null;

    public static function boot(string $root): void
    {
        self::$root = $root;
        $path = getenv('WGA_CONFIG') ?: $root . '/config/config.php';
        if (!is_file($path)) {
            // Ainda não instalado: manda para o instalador pelo navegador, se ele existir.
            if (PHP_SAPI !== 'cli' && is_file($root . '/instalar.php')) {
                header('Location: instalar.php', true, 303);
                exit;
            }
            http_response_code(500);
            exit("Configuração ausente. Copie config/config.example.php para config/config.php.\n");
        }
        self::$config = require $path;
        date_default_timezone_set('UTC');

        $key = self::config('secrets.hmac_key');
        if (!is_string($key) || strlen((string) base64_decode($key, true)) < 32) {
            if (PHP_SAPI !== 'cli') {
                http_response_code(500);
                exit("Chave secreta inválida. Rode: php bin/wgtech.php key:generate\n");
            }
        }
    }

    public static function root(): string
    {
        return self::$root;
    }

    /** Lê uma chave com notação de pontos, ex.: app.env */
    public static function config(string $path, mixed $default = null): mixed
    {
        $node = self::$config;
        foreach (explode('.', $path) as $part) {
            if (!is_array($node) || !array_key_exists($part, $node)) {
                return $default;
            }
            $node = $node[$part];
        }
        return $node;
    }

    public static function isProduction(): bool
    {
        return self::config('app.env') === 'production';
    }

    public static function db(): Db
    {
        return self::$db ??= new Db(
            (string) self::config('db.dsn'),
            (string) self::config('db.user'),
            (string) self::config('db.password')
        );
    }

    public static function hmacKey(): string
    {
        $raw = base64_decode((string) self::config('secrets.hmac_key'), true);
        if ($raw === false || strlen($raw) < 32) {
            throw new \RuntimeException('secrets.hmac_key ausente ou curta.');
        }
        return $raw;
    }

    public static function sender(): MessageSender
    {
        if (self::$sender) {
            return self::$sender;
        }
        $mode = self::config('whatsapp.mode', 'http');
        $w = (array) self::config('whatsapp', []);
        if ($mode === 'simulated') {
            self::$sender = new SimulatedSender(self::$root . '/storage/dev-outbox', !self::isProduction() && self::config('app.env') === 'development');
        } elseif (!empty($w['motors']) && is_array($w['motors'])) {
            // Vários motores/instâncias: tenta em ordem até um aceitar (ex.: WhatsApp #9, reserva #5).
            $list = [];
            foreach ($w['motors'] as $m) {
                $list[(string) ($m['name'] ?? 'motor')] = new WgTechApiSender(array_replace($w, (array) $m));
            }
            self::$sender = new \WgAuth\Messaging\FailoverSender($list);
        } else {
            self::$sender = new WgTechApiSender($w);
        }
        return self::$sender;
    }

    /** Somente para testes. */
    public static function setSender(MessageSender $sender): void
    {
        self::$sender = $sender;
    }

    public static function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }

    public static function nowSql(int $plusSeconds = 0): string
    {
        return gmdate('Y-m-d H:i:s', time() + $plusSeconds);
    }
}

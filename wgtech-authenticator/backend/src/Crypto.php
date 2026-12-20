<?php
declare(strict_types=1);

namespace WgAuth;

final class Crypto
{
    /** Alfabeto sem caracteres ambíguos (sem 0/O, 1/I/L, 5/S, B/8). */
    public const REF_ALPHABET  = 'ACDEFGHJKMNPQRTUVWXY2346789';
    public const CODE_ALPHABET = 'ACDEFGHJKMNPQRTUVWXY2346789';

    /** Gerador de inteiro substituível apenas em testes unitários. */
    public static $intSource = null;

    /** Código numérico de 6 dígitos, preservando zeros à esquerda. */
    public static function sixDigitCode(): string
    {
        $n = self::$intSource ? (self::$intSource)(0, 999999) : random_int(0, 999999);
        return str_pad((string) $n, 6, '0', STR_PAD_LEFT);
    }

    public static function token(int $bytes = 32): string
    {
        return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
    }

    public static function randomString(int $length, string $alphabet): string
    {
        $out = '';
        $max = strlen($alphabet) - 1;
        for ($i = 0; $i < $length; $i++) {
            $out .= $alphabet[random_int(0, $max)];
        }
        return $out;
    }

    public static function ref(): string
    {
        return self::randomString(4, self::REF_ALPHABET);
    }

    public static function hmac(string $purpose, string ...$parts): string
    {
        return hash_hmac('sha256', $purpose . "\x1f" . implode("\x1f", $parts), App::hmacKey());
    }

    /** HMAC do código ligado à solicitação e à geração (reenvio). */
    public static function codeHmac(string $requestPublicId, int $generation, string $code): string
    {
        return self::hmac('otp', $requestPublicId, (string) $generation, $code);
    }

    /** Normaliza códigos alfanuméricos digitados (recuperação / vinculação). */
    public static function normalizeAlnum(string $input): string
    {
        return strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $input) ?? '');
    }

    public static function normalizeDigits(string $input): string
    {
        return preg_replace('/\D/', '', $input) ?? '';
    }
}

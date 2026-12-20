<?php
declare(strict_types=1);

namespace WgAuth;

/**
 * Celulares vinculados.
 *
 * O APK gera um par de chaves EC P-256 dentro do Android Keystore (a chave privada nunca
 * sai do aparelho) e envia só a chave pública na vinculação. Cada chamada à API do aparelho
 * é assinada (SHA256withECDSA) sobre:
 *
 *   WGTA1\n{MÉTODO}\n{CAMINHO}\n{TIMESTAMP}\n{NONCE}\n{SHA256-HEX DO CORPO}
 *
 * com os cabeçalhos X-WGA-Device, X-WGA-Timestamp, X-WGA-Nonce, X-WGA-Signature.
 */
final class Devices
{
    public const PAIR_TTL       = 300;   // QR/código manual vale 5 minutos
    public const ACTIVATION_TTL = 1800;  // aparelho pendente precisa ser ativado em 30 min
    public const CLOCK_SKEW     = 300;

    /* ---------------------------------------------------------- vinculação */

    public static function createPairingCode(int $userId): array
    {
        $db = App::db();
        $code = Crypto::randomString(10, Crypto::CODE_ALPHABET);
        $db->tx(function () use ($db, $userId, $code) {
            // Só um código ativo por vez.
            $db->run('UPDATE wga_pairing_codes SET expires_at = ? WHERE user_id = ? AND used_at IS NULL AND expires_at > ?', [App::nowSql(), $userId, App::nowSql()]);
            $db->run('INSERT INTO wga_pairing_codes (user_id, code_hmac, expires_at, created_at) VALUES (?,?,?,?)', [$userId, Crypto::hmac('pair', $code), App::nowSql(self::PAIR_TTL), App::nowSql()]);
        });
        Audit::log('pairing_code_created', 'ok', $userId);
        $base = rtrim((string) App::config('app.base_url'), '/');
        return [
            'code'       => substr($code, 0, 5) . '-' . substr($code, 5),
            'server'     => $base,
            'qr_payload' => 'wgtechauth://pair?s=' . rawurlencode($base) . '&c=' . $code,
            'expires_in' => self::PAIR_TTL,
        ];
    }

    public static function pair(string $codeInput, string $publicKeyB64, string $name, string $ip): array
    {
        RateLimiter::enforce('pair:ip:' . $ip, 10, 900, 'Muitas tentativas de vinculação. Aguarde 15 minutos.');
        $code = Crypto::normalizeAlnum($codeInput);
        $der = base64_decode($publicKeyB64, true);
        if (strlen($code) !== 10 || $der === false || strlen($der) < 60 || strlen($der) > 200) {
            throw new ApiError(422, 'bad_request', 'Dados de vinculação inválidos.');
        }
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $key = openssl_pkey_get_public($pem);
        $details = $key ? openssl_pkey_get_details($key) : false;
        if (!$details || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_EC || ($details['ec']['curve_name'] ?? '') !== 'prime256v1') {
            throw new ApiError(422, 'bad_key', 'Chave do aparelho inválida (esperado EC P-256).');
        }
        $name = mb_substr(trim(preg_replace('/[\x00-\x1F\x7F]/u', '', $name) ?? ''), 0, 80) ?: 'Celular Android';
        $fpr = hash('sha256', $der);

        $db = App::db();
        $out = $db->tx(function () use ($db, $code, $pem, $fpr, $name) {
            $pc = $db->one('SELECT * FROM wga_pairing_codes WHERE code_hmac = ? FOR UPDATE', [Crypto::hmac('pair', $code)]);
            if (!$pc || $pc['used_at'] !== null || strtotime($pc['expires_at'] . ' UTC') <= time()) {
                return ['error' => new ApiError(410, 'pairing_invalid', 'Código de vinculação inválido, vencido ou já usado. Gere outro no painel.')];
            }
            if ($db->one('SELECT id FROM wga_devices WHERE key_fingerprint = ?', [$fpr])) {
                return ['error' => new ApiError(409, 'key_exists', 'Esta chave já está cadastrada.')];
            }
            $publicId = Crypto::token(16);
            $deviceId = $db->insert(
                'INSERT INTO wga_devices (public_id, user_id, name, public_key_pem, key_fingerprint, status, created_at) VALUES (?,?,?,?,?,?,?)',
                [$publicId, $pc['user_id'], $name, $pem, $fpr, 'pending', App::nowSql()]
            );
            $db->run('UPDATE wga_pairing_codes SET used_at = ?, device_id = ? WHERE id = ?', [App::nowSql(), $deviceId, $pc['id']]);
            return ['device_id' => $deviceId, 'public_id' => $publicId, 'user_id' => (int) $pc['user_id']];
        });
        if (isset($out['error'])) {
            Audit::log('device_pair', 'rejected', null, null, 'app', null, $out['error']->errorCode, $ip);
            throw $out['error'];
        }
        Audit::log('device_pair', 'pending_activation', $out['user_id'], null, 'app', $out['device_id'], $name, $ip);
        $user = Users::find($out['user_id']);
        return [
            'device_id'   => $out['public_id'],
            'status'      => 'pending',
            'fingerprint' => self::shortFingerprint($fpr),
            'technician'  => $user['display_name'] ?? '',
        ];
    }

    public static function shortFingerprint(string $fpr): string
    {
        $f = strtoupper(substr($fpr, 0, 8));
        return substr($f, 0, 4) . '-' . substr($f, 4, 4);
    }

    /* ------------------------------------------------------- administração */

    public static function listForUser(int $userId): array
    {
        return App::db()->all('SELECT id, public_id, name, key_fingerprint, status, created_at, activated_at, revoked_at, revoked_reason, last_seen_at FROM wga_devices WHERE user_id = ? ORDER BY created_at DESC', [$userId]);
    }

    public static function activate(int $deviceId, int $ownerUserId): void
    {
        $db = App::db();
        $res = $db->tx(function () use ($db, $deviceId, $ownerUserId) {
            $d = $db->one('SELECT * FROM wga_devices WHERE id = ? AND user_id = ? FOR UPDATE', [$deviceId, $ownerUserId]);
            if (!$d || $d['status'] !== 'pending') {
                return 'Aparelho não está aguardando ativação.';
            }
            if (strtotime($d['created_at'] . ' UTC') + self::ACTIVATION_TTL <= time()) {
                $db->run("UPDATE wga_devices SET status = 'revoked', revoked_at = ?, revoked_reason = 'ativação expirada' WHERE id = ?", [App::nowSql(), $deviceId]);
                return 'Prazo de ativação expirado. Vincule novamente.';
            }
            $db->run("UPDATE wga_devices SET status = 'active', activated_at = ? WHERE id = ?", [App::nowSql(), $deviceId]);
            return null;
        });
        if ($res !== null) {
            throw new ApiError(409, 'activation_failed', $res);
        }
        Audit::log('device_activated', 'ok', $ownerUserId, null, 'owner', $deviceId);
    }

    public static function revoke(int $deviceId, int $userId, string $reason): void
    {
        $n = App::db()->run(
            "UPDATE wga_devices SET status = 'revoked', revoked_at = ?, revoked_reason = ? WHERE id = ? AND user_id = ? AND status <> 'revoked'",
            [App::nowSql(), mb_substr($reason, 0, 80), $deviceId, $userId]
        )->rowCount();
        if ($n === 1) {
            Audit::log('device_revoked', 'ok', $userId, null, null, $deviceId, $reason);
        }
    }

    /* ---------------------------------------------- autenticação do aparelho */

    /** Valida a assinatura da requisição. Retorna a linha do aparelho. */
    public static function authenticate(string $body, bool $allowPending = false): array
    {
        $publicId  = (string) ($_SERVER['HTTP_X_WGA_DEVICE'] ?? '');
        $ts        = (string) ($_SERVER['HTTP_X_WGA_TIMESTAMP'] ?? '');
        $nonce     = (string) ($_SERVER['HTTP_X_WGA_NONCE'] ?? '');
        $signature = base64_decode((string) ($_SERVER['HTTP_X_WGA_SIGNATURE'] ?? ''), true);
        $method    = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $path      = (string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);

        if (!preg_match('/^[A-Za-z0-9_-]{22}$/', $publicId) || !ctype_digit($ts) || !preg_match('/^[A-Za-z0-9_-]{16,48}$/', $nonce) || !$signature) {
            throw new ApiError(401, 'device_auth', 'Requisição do aplicativo sem assinatura válida.');
        }
        if (abs(time() - (int) $ts) > self::CLOCK_SKEW) {
            throw new ApiError(401, 'clock_skew', 'Relógio do celular fora do horário. Ative a data/hora automática.');
        }
        $db = App::db();
        $device = $db->one('SELECT * FROM wga_devices WHERE public_id = ?', [$publicId]);
        if (!$device) {
            throw new ApiError(401, 'device_unknown', 'Aparelho não reconhecido. Vincule novamente.');
        }
        $canonical = self::canonical($method, $path, $ts, $nonce, $body);
        if (openssl_verify($canonical, $signature, $device['public_key_pem'], OPENSSL_ALGO_SHA256) !== 1) {
            Audit::log('device_auth', 'bad_signature', (int) $device['user_id'], null, 'app', (int) $device['id']);
            throw new ApiError(401, 'device_auth', 'Assinatura inválida.');
        }
        if ($device['status'] === 'revoked') {
            throw new ApiError(403, 'device_revoked', 'Este celular foi revogado. Vincule novamente pelo painel.');
        }
        if ($device['status'] === 'pending' && !$allowPending) {
            throw new ApiError(403, 'device_pending', 'Aguardando ativação pelo proprietário no painel.');
        }
        try {
            $db->run('INSERT INTO wga_device_nonces (device_id, nonce, created_at) VALUES (?,?,?)', [$device['id'], $nonce, App::nowSql()]);
        } catch (\PDOException $e) {
            throw new ApiError(401, 'replay', 'Requisição repetida.');
        }
        $db->run('DELETE FROM wga_device_nonces WHERE device_id = ? AND created_at < ?', [$device['id'], App::nowSql(-2 * self::CLOCK_SKEW - 60)]);
        $db->run('UPDATE wga_devices SET last_seen_at = ? WHERE id = ?', [App::nowSql(), $device['id']]);
        return $device;
    }

    public static function canonical(string $method, string $path, string $ts, string $nonce, string $body): string
    {
        return "WGTA1\n" . strtoupper($method) . "\n" . $path . "\n" . $ts . "\n" . $nonce . "\n" . hash('sha256', $body);
    }
}

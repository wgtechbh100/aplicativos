<?php
declare(strict_types=1);

namespace WgAuth;

/**
 * Núcleo da verificação em duas etapas.
 *
 * Estados: pending → approved (pelo APK) → consumed (navegador original conclui)
 *          pending → consumed (código digitado no navegador ou recuperação)
 *          pending → denied | expired | locked | cancelled   (encerrados para sempre)
 *
 * Toda transição acontece dentro de transação com SELECT ... FOR UPDATE na linha da
 * solicitação, de modo que duas confirmações simultâneas produzem uma única conclusão.
 */
final class TwoFactor
{
    public const CODE_TTL         = 180;  // validade do código: 3 minutos
    public const REQUEST_TTL      = 900;  // validade da pré-sessão/solicitação: 15 minutos
    public const APPROVAL_TTL     = 120;  // tempo para o navegador concluir após aprovação no APK
    public const MAX_ATTEMPTS     = 5;
    public const RESEND_GAP       = 60;
    public const RETRY_GAP_FAILED = 10;   // nova tentativa quando a API falhou
    public const MAX_SENDS        = 6;    // envio inicial + 5 reenvios

    private const CLOSED = ['consumed', 'denied', 'expired', 'locked', 'cancelled'];

    /* ------------------------------------------------------------------ início */

    public static function start(array $user, string $preToken, string $userAgent, string $ip): array
    {
        if (empty($user['phone_e164']) || empty($user['phone_verified_at'])) {
            throw new ApiError(409, 'phone_not_verified', 'O telefone deste técnico ainda não foi verificado. Rode: php bin/wgtech.php phone:verify');
        }
        RateLimiter::enforce('send:user:' . $user['id'], 10, 3600, 'Limite de envios de código atingido para esta conta. Aguarde.');
        RateLimiter::enforce('send:ip:' . $ip, 20, 3600, 'Limite de envios de código atingido para este IP. Aguarde.');

        $db = App::db();
        $publicId = Crypto::token(32);
        $db->insert(
            'INSERT INTO wga_auth_requests
               (public_id, user_id, pre_session_hash, purpose, ref, browser, ip, phone_masked, expires_at, created_at)
             VALUES (?,?,?,?,?,?,?,?,?,?)',
            [
                $publicId,
                $user['id'],
                hash('sha256', $preToken),
                (string) App::config('app.purpose', 'Acesso ao painel de suporte'),
                Crypto::ref(),
                Util::browserSummary($userAgent),
                $ip,
                Util::maskPhone($user['phone_e164']),
                App::nowSql(self::REQUEST_TTL),
                App::nowSql(),
            ]
        );

        [$row, $gen, $code] = $db->tx(function () use ($publicId) {
            $row = self::lock($publicId);
            [$gen, $code] = self::issueCode($row);
            return [$row, $gen, $code];
        });
        Audit::log('login_started', 'pending', (int) $user['id'], $row, 'password', null, null, $ip);
        self::deliver($row, $user, $gen, $code);
        return self::load($publicId);
    }

    /* ------------------------------------------------------------- navegador */

    public static function statusForBrowser(string $publicId, string $preToken): array
    {
        $row = App::db()->tx(function () use ($publicId, $preToken) {
            $row = self::lockOwned($publicId, $preToken);
            self::closeIfDue($row);
            return $row;
        });
        return self::publicView($row);
    }

    public static function resend(string $publicId, string $preToken, string $ip): array
    {
        $user = null;
        $out = App::db()->tx(function () use ($publicId, $preToken, $ip, &$user) {
            $row = self::lockOwned($publicId, $preToken);
            self::closeIfDue($row);
            if ($row['status'] !== 'pending') {
                return ['error' => self::closedError($row)];
            }
            $wait = self::resendWait($row);
            if ($wait > 0) {
                return ['error' => new ApiError(429, 'resend_wait', "Aguarde {$wait} s para reenviar.", ['resend_in' => $wait])];
            }
            if ((int) $row['send_count'] >= self::MAX_SENDS) {
                return ['error' => new ApiError(429, 'resend_limit', 'Limite de reenvios atingido. Faça login novamente.')];
            }
            if (!RateLimiter::hit('send:user:' . $row['user_id'], 10, 3600) || !RateLimiter::hit('send:ip:' . $ip, 20, 3600)) {
                return ['error' => new ApiError(429, 'rate_limited', 'Limite de envios atingido. Aguarde alguns minutos.')];
            }
            [$gen, $code] = self::issueCode($row);
            $user = Users::find((int) $row['user_id']);
            return ['row' => $row, 'gen' => $gen, 'code' => $code];
        });
        if (isset($out['error'])) {
            throw $out['error'];
        }
        Audit::log('code_resent', 'pending', null, $out['row'], null, null, 'geração ' . $out['gen'], $ip);
        self::deliver($out['row'], $user, $out['gen'], $out['code']);
        return self::publicView(self::load($publicId));
    }

    /**
     * Código digitado no navegador. Se o APK já aprovou esta mesma solicitação,
     * apenas conclui. Retorna a linha consumida (para liberar a sessão).
     */
    public static function verifyFromBrowser(string $publicId, string $preToken, string $code, string $ip): array
    {
        RateLimiter::enforce('verify:ip:' . $ip, 30, 900);
        $code = Crypto::normalizeDigits($code);
        if (strlen($code) !== 6) {
            throw new ApiError(422, 'code_format', 'Digite os 6 dígitos do código.');
        }
        $out = App::db()->tx(function () use ($publicId, $preToken, $code) {
            $row = self::lockOwned($publicId, $preToken);
            self::closeIfDue($row);
            if ($row['status'] === 'approved') {
                return ['row' => self::consume($row, (string) $row['approved_via'])];
            }
            if ($row['status'] !== 'pending') {
                return ['error' => self::closedError($row)];
            }
            $check = self::checkCode($row, $code);
            if ($check !== null) {
                return ['error' => $check, 'row' => $row];
            }
            self::markApproved($row, 'browser_code', null);
            return ['row' => self::consume($row, 'browser_code')];
        });
        if (isset($out['error'])) {
            throw $out['error'];
        }
        return $out['row'];
    }

    /** O navegador detectou a aprovação feita no APK e conclui o login. */
    public static function completeAfterApproval(string $publicId, string $preToken): array
    {
        $out = App::db()->tx(function () use ($publicId, $preToken) {
            $row = self::lockOwned($publicId, $preToken);
            self::closeIfDue($row);
            if ($row['status'] === 'approved') {
                return ['row' => self::consume($row, (string) $row['approved_via'])];
            }
            if ($row['status'] === 'pending') {
                return ['error' => new ApiError(409, 'not_approved', 'Ainda aguardando confirmação.')];
            }
            return ['error' => self::closedError($row)];
        });
        if (isset($out['error'])) {
            throw $out['error'];
        }
        return $out['row'];
    }

    public static function useRecoveryCode(string $publicId, string $preToken, string $input, string $ip): array
    {
        RateLimiter::enforce('verify:ip:' . $ip, 30, 900);
        $norm = Crypto::normalizeAlnum($input);
        if (strlen($norm) !== 10) {
            throw new ApiError(422, 'code_format', 'O código de recuperação tem 10 caracteres (ex.: ABCDE-FGHJK).');
        }
        $out = App::db()->tx(function () use ($publicId, $preToken, $norm) {
            $row = self::lockOwned($publicId, $preToken);
            self::closeIfDue($row);
            if ($row['status'] !== 'pending') {
                return ['error' => self::closedError($row)];
            }
            $attempts = (int) $row['attempts'] + 1;
            App::db()->run('UPDATE wga_auth_requests SET attempts = ? WHERE id = ?', [$attempts, $row['id']]);
            $row['attempts'] = $attempts;
            $used = App::db()->run(
                'UPDATE wga_recovery_codes SET used_at = ?, used_request_id = ? WHERE user_id = ? AND code_hmac = ? AND used_at IS NULL',
                [App::nowSql(), $row['id'], $row['user_id'], RecoveryCodes::hmac((int) $row['user_id'], $norm)]
            )->rowCount();
            if ($used === 1) {
                self::markApproved($row, 'recovery', null);
                $row = self::consume($row, 'recovery');
                $left = (int) App::db()->one('SELECT COUNT(*) c FROM wga_recovery_codes WHERE user_id = ? AND used_at IS NULL', [$row['user_id']])['c'];
                Audit::log('recovery_used', 'ok', null, $row, 'recovery', null, "restam {$left} códigos");
                return ['row' => $row];
            }
            return ['error' => self::wrongAttempt($row, 'recovery_invalid')];
        });
        if (isset($out['error'])) {
            throw $out['error'];
        }
        return $out['row'];
    }

    public static function cancel(string $publicId, string $preToken): void
    {
        App::db()->tx(function () use ($publicId, $preToken) {
            $row = self::lockOwned($publicId, $preToken);
            if (in_array($row['status'], ['pending', 'approved'], true)) {
                self::close($row, 'cancelled');
                Audit::log('cancelled', 'cancelled', null, $row, 'browser');
            }
        });
    }

    /* ------------------------------------------------------------------- APK */

    public static function pendingForUser(int $userId): array
    {
        $rows = App::db()->all(
            "SELECT * FROM wga_auth_requests WHERE user_id = ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 10",
            [$userId, App::nowSql()]
        );
        return array_map(static fn(array $r) => self::deviceView($r), $rows);
    }

    public static function respondFromDevice(array $device, string $publicId, string $action, string $code): array
    {
        RateLimiter::enforce('verify:device:' . $device['id'], 30, 900);
        if (!in_array($action, ['confirm', 'deny'], true)) {
            throw new ApiError(422, 'bad_action', 'Ação inválida.');
        }
        $code = Crypto::normalizeDigits($code);
        if ($action === 'confirm' && strlen($code) !== 6) {
            throw new ApiError(422, 'code_format', 'Digite os 6 dígitos do código.');
        }
        $out = App::db()->tx(function () use ($device, $publicId, $action, $code) {
            $row = self::lock($publicId);
            if (!$row || (int) $row['user_id'] !== (int) $device['user_id']) {
                return ['error' => new ApiError(404, 'not_found', 'Solicitação não encontrada.')];
            }
            self::closeIfDue($row);
            if ($row['status'] !== 'pending') {
                return ['error' => self::closedError($row)];
            }
            if ($action === 'deny') {
                self::close($row, 'denied');
                Audit::log('denied', 'denied', null, $row, 'app', (int) $device['id']);
                return ['row' => $row];
            }
            $check = self::checkCode($row, $code, (int) $device['id']);
            if ($check !== null) {
                return ['error' => $check];
            }
            self::markApproved($row, 'app_code', (int) $device['id']);
            Audit::log('approved', 'approved', null, $row, 'app', (int) $device['id']);
            return ['row' => $row];
        });
        if (isset($out['error'])) {
            throw $out['error'];
        }
        return self::deviceView($out['row']);
    }

    /** Histórico recente (APK e área administrativa). */
    public static function history(int $userId, int $limit = 20): array
    {
        $rows = App::db()->all('SELECT * FROM wga_auth_requests WHERE user_id = ? ORDER BY created_at DESC LIMIT ' . max(1, min(100, $limit)), [$userId]);
        return array_map(static function (array $r) {
            $status = self::effectiveStatus($r);
            return [
                'ref'          => $r['ref'],
                'created_at'   => Util::isoUtc($r['created_at']),
                'status'       => $status,
                'status_label' => self::statusLabel($status),
                'via'          => $r['approved_via'],
                'via_label'    => self::viaLabel($r['approved_via']),
                'browser'      => $r['browser'],
                'ip'           => $r['ip'],
                'phone_masked' => $r['phone_masked'],
            ];
        }, $rows);
    }

    /* ------------------------------------------------------------ internos */

    private static function load(string $publicId): array
    {
        $row = App::db()->one('SELECT * FROM wga_auth_requests WHERE public_id = ?', [$publicId]);
        if (!$row) {
            throw new ApiError(404, 'not_found', 'Solicitação não encontrada.');
        }
        return $row;
    }

    private static function lock(string $publicId): ?array
    {
        return App::db()->one('SELECT * FROM wga_auth_requests WHERE public_id = ? FOR UPDATE', [$publicId]);
    }

    /** Somente a pré-sessão que criou a solicitação pode vê-la ou concluí-la. */
    private static function lockOwned(string $publicId, string $preToken): array
    {
        $row = self::lock($publicId);
        if (!$row || !hash_equals((string) $row['pre_session_hash'], hash('sha256', $preToken))) {
            throw new ApiError(404, 'not_found', 'Solicitação não encontrada. Faça login novamente.');
        }
        return $row;
    }

    /** Gera um novo código (invalida o anterior). Deve rodar dentro de transação. */
    private static function issueCode(array &$row): array
    {
        $gen = (int) $row['code_generation'] + 1;
        $code = Crypto::sixDigitCode();
        App::db()->run(
            "UPDATE wga_auth_requests
                SET code_hmac = ?, code_generation = ?, code_expires_at = ?, last_sent_at = ?, send_count = send_count + 1,
                    delivery_status = 'none', delivery_message_id = NULL, delivery_error = NULL
              WHERE id = ?",
            [Crypto::codeHmac($row['public_id'], $gen, $code), $gen, App::nowSql(self::CODE_TTL), App::nowSql(), $row['id']]
        );
        $row['code_generation'] = $gen;
        $row['send_count'] = (int) $row['send_count'] + 1;
        return [$gen, $code];
    }

    /** Envia pela WhatsApp API (fora da transação) e grava apenas o status do envio. */
    private static function deliver(array $row, ?array $user, int $gen, string $code): void
    {
        $text = "WG TECH Remote Pro\n"
            . "Código de acesso: {$code}\n"
            . "Solicitação: {$row['ref']}\n"
            . "Validade: 3 minutos.\n"
            . 'Digite o código somente no painel ou aplicativo WG TECH. Se você não iniciou esse acesso, recuse a solicitação no aplicativo.';
        try {
            $res = App::sender()->send((string) ($user['phone_e164'] ?? ''), $text);
        } catch (\Throwable $e) {
            $res = Messaging\SendResult::failed('Erro inesperado no adaptador de envio.');
        }
        unset($text, $code);
        App::db()->run(
            'UPDATE wga_auth_requests SET delivery_status = ?, delivery_message_id = ?, delivery_error = ? WHERE id = ? AND code_generation = ?',
            [$res->status, $res->messageId, $res->error, $row['id'], $gen]
        );
        Audit::log('code_sent', $res->status, null, $row, 'whatsapp', null, $res->error);
    }

    /** Retorna null se o código conferir; senão, o erro (já com a tentativa contabilizada). */
    private static function checkCode(array &$row, string $code, ?int $deviceId = null): ?ApiError
    {
        if (empty($row['code_hmac']) || (int) $row['code_generation'] === 0) {
            return new ApiError(409, 'no_code', 'Nenhum código ativo. Toque em "Reenviar código".');
        }
        if ((int) $row['attempts'] >= self::MAX_ATTEMPTS) {
            self::close($row, 'locked');
            return self::closedError($row);
        }
        if (strtotime($row['code_expires_at'] . ' UTC') <= time()) {
            return new ApiError(410, 'code_expired', 'Código vencido. Toque em "Reenviar código" para receber outro.');
        }
        $attempts = (int) $row['attempts'] + 1;
        App::db()->run('UPDATE wga_auth_requests SET attempts = ? WHERE id = ?', [$attempts, $row['id']]);
        $row['attempts'] = $attempts;

        $expected = Crypto::codeHmac($row['public_id'], (int) $row['code_generation'], $code);
        if (hash_equals((string) $row['code_hmac'], $expected)) {
            return null;
        }
        return self::wrongAttempt($row, 'code_invalid', $deviceId);
    }

    private static function wrongAttempt(array &$row, string $errorCode, ?int $deviceId = null): ApiError
    {
        $left = self::MAX_ATTEMPTS - (int) $row['attempts'];
        if ($left <= 0) {
            self::close($row, 'locked');
            Audit::log('locked', 'locked', null, $row, $deviceId ? 'app' : 'browser', $deviceId);
            return new ApiError(423, 'locked', 'Limite de 5 tentativas atingido. Esta solicitação foi encerrada; faça login novamente.');
        }
        Audit::log('code_wrong', $errorCode, null, $row, $deviceId ? 'app' : 'browser', $deviceId);
        $msg = $errorCode === 'recovery_invalid' ? 'Código de recuperação inválido ou já usado.' : 'Código incorreto.';
        return new ApiError(422, $errorCode, $msg . ' ' . ($left === 1 ? 'Resta 1 tentativa.' : "Restam {$left} tentativas."), ['attempts_left' => $left]);
    }

    private static function markApproved(array &$row, string $via, ?int $deviceId): void
    {
        App::db()->run(
            "UPDATE wga_auth_requests SET status = 'approved', approved_at = ?, approved_via = ?, approved_device_id = ?, code_hmac = NULL WHERE id = ? AND status = 'pending'",
            [App::nowSql(), $via, $deviceId, $row['id']]
        );
        $row['status'] = 'approved';
        $row['approved_at'] = App::nowSql();
        $row['approved_via'] = $via;
    }

    private static function consume(array $row, string $via): array
    {
        $n = App::db()->run(
            "UPDATE wga_auth_requests SET status = 'consumed', closed_at = ?, code_hmac = NULL WHERE id = ? AND status = 'approved'",
            [App::nowSql(), $row['id']]
        )->rowCount();
        if ($n !== 1) {
            throw new \LogicException('Transição inválida para consumed.');
        }
        $row['status'] = 'consumed';
        Audit::log('login_completed', 'ok', null, $row, $via);
        return $row;
    }

    private static function close(array &$row, string $status): void
    {
        App::db()->run('UPDATE wga_auth_requests SET status = ?, closed_at = ?, code_hmac = NULL WHERE id = ?', [$status, App::nowSql(), $row['id']]);
        $row['status'] = $status;
    }

    private static function closeIfDue(array &$row): void
    {
        $now = time();
        $due = false;
        if ($row['status'] === 'pending' && strtotime($row['expires_at'] . ' UTC') <= $now) {
            $due = true;
        }
        if ($row['status'] === 'approved') {
            $approvedAt = strtotime($row['approved_at'] . ' UTC');
            if ($approvedAt + self::APPROVAL_TTL <= $now || strtotime($row['expires_at'] . ' UTC') + self::APPROVAL_TTL <= $now) {
                $due = true;
            }
        }
        if ($due) {
            self::close($row, 'expired');
            Audit::log('expired', 'expired', null, $row);
        }
    }

    private static function closedError(array $row): ApiError
    {
        $msg = match ($row['status']) {
            'consumed'  => 'Esta solicitação já foi concluída.',
            'denied'    => 'Acesso recusado no aplicativo. Faça login novamente se foi você.',
            'expired'   => 'Solicitação expirada. Faça login novamente.',
            'locked'    => 'Limite de tentativas atingido. Faça login novamente.',
            'cancelled' => 'Solicitação cancelada.',
            default     => 'Solicitação encerrada.',
        };
        return new ApiError(409, 'closed', $msg, ['status' => $row['status']]);
    }

    private static function resendWait(array $row): int
    {
        if (empty($row['last_sent_at'])) {
            return 0;
        }
        $gap = in_array($row['delivery_status'], ['failed', 'not_configured'], true) ? self::RETRY_GAP_FAILED : self::RESEND_GAP;
        return max(0, strtotime($row['last_sent_at'] . ' UTC') + $gap - time());
    }

    private static function effectiveStatus(array $r): string
    {
        if ($r['status'] === 'pending' && strtotime($r['expires_at'] . ' UTC') <= time()) {
            return 'expired';
        }
        return $r['status'];
    }

    public static function statusLabel(string $s): string
    {
        return match ($s) {
            'pending'   => 'Pendente',
            'approved'  => 'Aprovada (aguardando navegador)',
            'consumed'  => 'Acesso liberado',
            'denied'    => 'Recusada',
            'expired'   => 'Expirada',
            'locked'    => 'Bloqueada (tentativas)',
            'cancelled' => 'Cancelada',
            default     => $s,
        };
    }

    public static function viaLabel(?string $v): ?string
    {
        return match ($v) {
            'browser_code' => 'Código no painel',
            'app_code'     => 'Código no aplicativo',
            'recovery'     => 'Código de recuperação',
            default        => null,
        };
    }

    private static function deliveryMessage(string $s): string
    {
        return match ($s) {
            'accepted'       => 'Código enviado para a WhatsApp API.',
            'failed'         => 'A WhatsApp API não respondeu. O acesso continua bloqueado; tente novamente.',
            'not_configured' => 'Envio pelo WhatsApp ainda não configurado no servidor. O acesso continua bloqueado.',
            default          => 'Enviando código…',
        };
    }

    private static function publicView(array $r): array
    {
        $now = time();
        $status = self::effectiveStatus($r);
        return [
            'status'           => $status,
            'ref'              => $r['ref'],
            'purpose'          => $r['purpose'],
            'phone_masked'     => $r['phone_masked'],
            'code_expires_in'  => $r['code_expires_at'] ? max(0, strtotime($r['code_expires_at'] . ' UTC') - $now) : 0,
            'request_expires_in' => max(0, strtotime($r['expires_at'] . ' UTC') - $now),
            'resend_in'        => $status === 'pending' ? self::resendWait($r) : 0,
            'sends_left'       => max(0, self::MAX_SENDS - (int) $r['send_count']),
            'attempts_left'    => max(0, self::MAX_ATTEMPTS - (int) $r['attempts']),
            'delivery_status'  => $r['delivery_status'],
            'delivery_message' => self::deliveryMessage($r['delivery_status']),
        ];
    }

    private static function deviceView(array $r): array
    {
        return [
            'id'              => $r['public_id'],
            'ref'             => $r['ref'],
            'purpose'         => $r['purpose'],
            'browser'         => $r['browser'],
            'ip'              => $r['ip'],
            'created_at'      => Util::isoUtc($r['created_at']),
            'status'          => self::effectiveStatus($r),
            'code_expires_in' => $r['code_expires_at'] ? max(0, strtotime($r['code_expires_at'] . ' UTC') - time()) : 0,
            'attempts_left'   => max(0, self::MAX_ATTEMPTS - (int) $r['attempts']),
            'phone_masked'    => $r['phone_masked'],
        ];
    }
}

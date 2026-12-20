<?php
declare(strict_types=1);

namespace WgAuth\Messaging;

/**
 * Adaptador da WG TECH WhatsApp API: POST {base_url}{endpoint} com cabeçalho X-API-Token.
 *
 * O formato exato do JSON (nomes de campos) e da resposta é configurável em
 * config.php → whatsapp.request / whatsapp.response. Enquanto o contrato real não for
 * conferido (whatsapp.contract_confirmed = false), nada é enviado.
 *
 * Importante: HTTP 2xx significa apenas que a API aceitou o pedido. Isso não comprova
 * a entrega no WhatsApp; por isso o status gravado é "accepted", nunca "delivered".
 */
final class WgTechApiSender implements MessageSender
{
    public function __construct(private array $cfg)
    {
    }

    public function send(string $phoneE164, string $text): SendResult
    {
        if (empty($this->cfg['contract_confirmed'])) {
            return SendResult::notConfigured('Contrato da WhatsApp API ainda não confirmado (whatsapp.contract_confirmed).');
        }
        $base = rtrim((string) ($this->cfg['base_url'] ?? ''), '/');
        $token = (string) ($this->cfg['token'] ?? '');
        if ($base === '' || $token === '') {
            return SendResult::notConfigured('URL ou token da WhatsApp API não configurados.');
        }

        $req = (array) ($this->cfg['request'] ?? []);
        $digits = preg_replace('/\D/', '', $phoneE164);
        $phone = ($req['phone_format'] ?? 'digits') === 'e164' ? '+' . $digits : $digits;
        $payload = (array) ($req['extra'] ?? []);
        $payload[(string) ($req['phone_field'] ?? 'number')] = $phone;
        $payload[(string) ($req['message_field'] ?? 'message')] = $text;

        $url = $base . (string) ($this->cfg['endpoint'] ?? '/api/send');
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => json_encode($payload, JSON_UNESCAPED_UNICODE),
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'Accept: application/json',
                'X-API-Token: ' . $token,
            ],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => (int) ($this->cfg['timeout'] ?? 10),
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $body = curl_exec($ch);
        $errno = curl_errno($ch);
        $http = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        if ($errno !== 0 || $body === false) {
            return SendResult::failed('WhatsApp API indisponível (erro de conexão ' . $errno . ').');
        }
        if ($http < 200 || $http >= 300) {
            return SendResult::failed('WhatsApp API respondeu HTTP ' . $http . '.');
        }
        $json = json_decode((string) $body, true);
        if (!is_array($json)) {
            return SendResult::failed('Resposta da WhatsApp API não é JSON.');
        }

        $resp = (array) ($this->cfg['response'] ?? []);
        if (($resp['success_path'] ?? '') === 'auto') {
            // Formato livre: aceita, a menos que a resposta diga claramente que falhou.
            // A entrega real é confirmada no instalador, quando você digita o código recebido.
            $st = strtolower((string) ($json['status'] ?? ''));
            $failed = ($json['success'] ?? null) === false || ($json['ok'] ?? null) === false
                || !empty($json['error']) || in_array($st, ['error', 'erro', 'fail', 'failed', 'falha'], true);
            if ($failed) {
                return SendResult::failed('WhatsApp API recusou: ' . mb_substr((string) ($json['error'] ?? $json['message'] ?? $json['status'] ?? 'erro'), 0, 100));
            }
            $id = $json['id'] ?? $json['message_id'] ?? $json['messageId'] ?? ($json['data']['id'] ?? null);
            return SendResult::accepted(is_scalar($id) ? (string) $id : null);
        }
        $successPath = (string) ($resp['success_path'] ?? 'success');
        $expected = $resp['success_value'] ?? true;
        $actual = self::path($json, $successPath);
        if ($actual !== $expected) {
            return SendResult::failed('WhatsApp API não confirmou o aceite (campo ' . $successPath . ').');
        }
        $id = self::path($json, (string) ($resp['id_path'] ?? ''));
        return SendResult::accepted(is_scalar($id) ? (string) $id : null);
    }

    private static function path(array $data, string $path): mixed
    {
        if ($path === '') {
            return null;
        }
        foreach (explode('.', $path) as $p) {
            if (!is_array($data) || !array_key_exists($p, $data)) {
                return null;
            }
            $data = $data[$p];
        }
        return $data;
    }
}

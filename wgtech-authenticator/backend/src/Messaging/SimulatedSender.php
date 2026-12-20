<?php
declare(strict_types=1);

namespace WgAuth\Messaging;

/**
 * MODO SIMULADO — somente para desenvolvimento.
 * Grava a mensagem em storage/dev-outbox/outbox.jsonl (fora da pasta pública) para você
 * ler o código durante os testes. Fica bloqueado quando app.env != development.
 */
final class SimulatedSender implements MessageSender
{
    public function __construct(private string $dir, private bool $allowed)
    {
    }

    public function send(string $phoneE164, string $text): SendResult
    {
        if (!$this->allowed) {
            return SendResult::notConfigured('Modo simulado bloqueado fora de desenvolvimento.');
        }
        if (!is_dir($this->dir) && !mkdir($this->dir, 0700, true) && !is_dir($this->dir)) {
            return SendResult::failed('Não foi possível criar a caixa de saída simulada.');
        }
        $line = json_encode(['at' => gmdate(DATE_ATOM), 'to' => $phoneE164, 'text' => $text], JSON_UNESCAPED_UNICODE) . "\n";
        file_put_contents($this->dir . '/outbox.jsonl', $line, FILE_APPEND | LOCK_EX);
        return SendResult::accepted('sim-' . bin2hex(random_bytes(6)));
    }
}

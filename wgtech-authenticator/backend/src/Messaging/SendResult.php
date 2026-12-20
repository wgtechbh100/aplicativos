<?php
declare(strict_types=1);

namespace WgAuth\Messaging;

/**
 * Resultado de envio.
 *  - accepted: a API aceitou a mensagem (NÃO comprova entrega no WhatsApp).
 *  - failed: falha de rede, HTTP ou resposta sem confirmação de aceite.
 *  - not_configured: adaptador sem contrato confirmado ou modo simulado em produção.
 */
final class SendResult
{
    private function __construct(
        public readonly string $status,
        public readonly ?string $messageId,
        public readonly ?string $error
    ) {
    }

    public static function accepted(?string $messageId): self
    {
        return new self('accepted', $messageId !== null ? mb_substr($messageId, 0, 128) : null, null);
    }

    public static function failed(string $error): self
    {
        return new self('failed', null, mb_substr($error, 0, 160));
    }

    public static function notConfigured(string $error): self
    {
        return new self('not_configured', null, mb_substr($error, 0, 160));
    }

    public function isAccepted(): bool
    {
        return $this->status === 'accepted';
    }
}

<?php
declare(strict_types=1);

namespace WgAuth\Messaging;

/** Tenta cada motor/instância em ordem; usa o primeiro que aceitar. */
final class FailoverSender implements MessageSender
{
    /** @param array<string, MessageSender> $senders */
    public function __construct(private array $senders)
    {
    }

    public function send(string $phoneE164, string $text): SendResult
    {
        $errors = [];
        foreach ($this->senders as $name => $s) {
            $r = $s->send($phoneE164, $text);
            if ($r->isAccepted()) {
                return $r;
            }
            $errors[] = $name . ': ' . $r->error;
            if ($r->status === 'not_configured') {
                return $r;
            }
        }
        return SendResult::failed(implode(' | ', $errors));
    }
}

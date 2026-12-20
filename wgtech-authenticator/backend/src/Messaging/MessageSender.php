<?php
declare(strict_types=1);

namespace WgAuth\Messaging;

/**
 * Adaptador isolado de envio. Toda chamada à WG TECH WhatsApp API passa por aqui,
 * sempre a partir do servidor. Navegador e APK nunca recebem o token.
 */
interface MessageSender
{
    public function send(string $phoneE164, string $text): SendResult;
}

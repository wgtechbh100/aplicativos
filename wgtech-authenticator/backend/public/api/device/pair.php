<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Devices, Http, Util};

// Vinculação: recebe o código de uso único (QR ou manual) e a chave PÚBLICA do aparelho.
Http::handle(function () {
    Http::requireMethod('POST');
    $b = Http::jsonBody();
    return Devices::pair((string) ($b['code'] ?? ''), (string) ($b['public_key'] ?? ''), (string) ($b['device_name'] ?? ''), Util::clientIp());
});

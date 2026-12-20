<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Devices, Http};

// O próprio aparelho se desvincula (a chave local é apagada pelo app).
Http::handle(function () {
    Http::requireMethod('POST');
    $raw = (string) file_get_contents('php://input', false, null, 0, 16384);
    $d = Devices::authenticate($raw, true);
    Devices::revoke((int) $d['id'], (int) $d['user_id'], 'desvinculado no aparelho');
    return ['status' => 'revoked'];
});

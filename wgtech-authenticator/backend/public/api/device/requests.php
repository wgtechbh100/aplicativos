<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Devices, Http, TwoFactor};

// Somente as solicitações pendentes do técnico vinculado a este aparelho.
Http::handle(function () {
    Http::requireMethod('GET');
    $d = Devices::authenticate('');
    return ['requests' => TwoFactor::pendingForUser((int) $d['user_id']), 'server_time' => time()];
});

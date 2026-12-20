<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Devices, Http, TwoFactor};

Http::handle(function () {
    Http::requireMethod('GET');
    $d = Devices::authenticate('');
    return ['history' => TwoFactor::history((int) $d['user_id'], 30)];
});

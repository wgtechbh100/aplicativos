<?php
declare(strict_types=1);
require __DIR__ . '/../../_boot.php';

use WgAuth\{Devices, Http, Users};

Http::handle(function () {
    Http::requireMethod('GET');
    $d = Devices::authenticate('', true);
    $u = Users::find((int) $d['user_id']);
    return [
        'status'      => $d['status'],
        'device_name' => $d['name'],
        'technician'  => $u['display_name'] ?? '',
        'phone_masked'=> \WgAuth\Util::maskPhone($u['phone_e164'] ?? null),
        'fingerprint' => Devices::shortFingerprint($d['key_fingerprint']),
        'server_time' => time(),
    ];
});
